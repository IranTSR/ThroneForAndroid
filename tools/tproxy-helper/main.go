// Command throne-tproxy is the root helper for Throne's TPROXY service mode.
//
// The app process is unprivileged and cannot open IP_TRANSPARENT sockets, so this
// helper runs as root (started through su by bg.RootTproxy), owns the transparent
// TCP/UDP sockets that iptables TPROXY diverts the phone's traffic into, and relays
// every flow over SOCKS5 into the core's loopback mixed inbound with its original
// destination intact. Replies leave from sockets bound to the original destination,
// so clients see answers from the address they dialed.
//
// All helper sockets carry SO_MARK 2; the mangle chain bypasses that mark, which
// keeps the helper's own traffic out of the capture. Standard library only, so CI
// builds it with a plain `go build` per ABI into jniLibs as libthrone_tproxy.so.
package main

import (
	"context"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"unsafe"
	"time"
)

const (
	solSocket   = 1
	soReuseAddr = 2
	soMark      = 36

	solIP               = 0
	ipTransparent       = 19
	ipRecvOrigDstAddr   = 20
	solIPv6             = 41
	ipv6Transparent     = 75
	ipv6RecvOrigDstAddr = 74

	helperMark = 2
)

var socksAddr string

func main() {
	listen := flag.String("listen", "127.0.0.1:1536", "transparent IPv4 listen address")
	listen6 := flag.String("listen6", "[::1]:1536", "transparent IPv6 listen address (best effort)")
	socks := flag.String("socks", "127.0.0.1:1537", "core mixed inbound SOCKS5 address")
	flag.Parse()
	socksAddr = *socks
	log.SetFlags(log.LstdFlags | log.Lmsgprefix)
	log.SetPrefix("throne-tproxy: ")

	if err := serve(*listen); err != nil {
		log.Fatalf("ipv4 listen %s: %v", *listen, err)
	}
	if *listen6 != "" {
		if err := serve(*listen6); err != nil {
			log.Printf("ipv6 listen %s unavailable, continuing IPv4-only: %v", *listen6, err)
		}
	}
	log.Printf("capturing on %s, relaying to socks5 %s", *listen, socksAddr)

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGTERM, syscall.SIGINT)
	<-sig
	log.Printf("stopping")
}

// serve starts the transparent TCP and UDP listeners on addr; the UDP side is
// best-effort only when the address family is IPv6 (the caller logs and continues).
func serve(addr string) error {
	is6 := false
	if host, _, err := net.SplitHostPort(addr); err == nil {
		if ip := net.ParseIP(host); ip != nil && ip.To4() == nil {
			is6 = true
		}
	}
	lc := net.ListenConfig{Control: transparentControl(is6, false)}
	tcpListener, err := lc.Listen(context.Background(), "tcp", addr)
	if err != nil {
		return err
	}
	go acceptLoop(tcpListener)

	pc := net.ListenConfig{Control: transparentControl(is6, true)}
	packetConn, err := pc.ListenPacket(context.Background(), "udp", addr)
	if err != nil {
		tcpListener.Close()
		return err
	}
	go udpLoop(packetConn.(*net.UDPConn), is6)
	return nil
}

// transparentControl sets IP_TRANSPARENT (and, for UDP, IP_RECVORIGDSTADDR) plus the
// bypass mark on a socket before it is bound.
func transparentControl(is6, udp bool) func(network, address string, c syscall.RawConn) error {
	return func(network, address string, c syscall.RawConn) error {
		var opErr error
		err := c.Control(func(fd uintptr) {
			f := int(fd)
			set := func(level, name, value int) {
				if opErr == nil {
					opErr = syscall.SetsockoptInt(f, level, name, value)
				}
			}
			set(solSocket, soReuseAddr, 1)
			set(solSocket, soMark, helperMark)
			if is6 {
				set(solIPv6, ipv6Transparent, 1)
				if udp {
					set(solIPv6, ipv6RecvOrigDstAddr, 1)
				}
			} else {
				set(solIP, ipTransparent, 1)
				if udp {
					set(solIP, ipRecvOrigDstAddr, 1)
				}
			}
		})
		if err != nil {
			return err
		}
		return opErr
	}
}

func markConn(conn net.Conn) {
	if sc, ok := conn.(syscall.Conn); ok {
		if raw, err := sc.SyscallConn(); err == nil {
			_ = raw.Control(func(fd uintptr) {
				_ = syscall.SetsockoptInt(int(fd), solSocket, soMark, helperMark)
			})
		}
	}
}

// ---- TCP ----

func acceptLoop(listener net.Listener) {
	for {
		conn, err := listener.Accept()
		if err != nil {
			log.Printf("accept: %v", err)
			return
		}
		go handleTCP(conn)
	}
}

func handleTCP(client net.Conn) {
	defer client.Close()
	markConn(client)
	// On a transparent socket the local address is the original destination.
	dst, ok := client.LocalAddr().(*net.TCPAddr)
	if !ok {
		return
	}
	upstream, err := socksConnect(dst.IP, dst.Port)
	if err != nil {
		log.Printf("tcp %s -> %s: %v", client.RemoteAddr(), dst, err)
		return
	}
	defer upstream.Close()
	relay(client, upstream)
}

func relay(a, b net.Conn) {
	done := make(chan struct{}, 2)
	copyAndHalfClose := func(dst, src net.Conn) {
		_, _ = io.Copy(dst, src)
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
		done <- struct{}{}
	}
	go copyAndHalfClose(a, b)
	go copyAndHalfClose(b, a)
	<-done
	// One direction ended; give the other a brief chance to flush, then close both.
	_ = a.SetDeadline(time.Now().Add(5 * time.Second))
	_ = b.SetDeadline(time.Now().Add(5 * time.Second))
	<-done
}

// ---- UDP ----

type udpSession struct {
	client   *net.UDPAddr
	dst      *net.UDPAddr
	control  net.Conn // SOCKS5 UDP ASSOCIATE control connection, held open
	relay    *net.UDPConn
	reply    *net.UDPConn // transparent, bound to dst; shared per destination
	lastSeen time.Time
}

var (
	sessionsMu sync.Mutex
	sessions   = map[string]*udpSession{}
	replyConns = map[string]*net.UDPConn{}
	replyRefs  = map[string]int{}
)

func udpLoop(conn *net.UDPConn, is6 bool) {
	go sessionCleaner()
	buf := make([]byte, 65535)
	oob := make([]byte, 256)
	raw, err := conn.SyscallConn()
	if err != nil {
		log.Printf("udp raw conn: %v", err)
		return
	}
	for {
		var n, oobn int
		var from syscall.Sockaddr
		var recvErr error
		err := raw.Read(func(fd uintptr) bool {
			n, oobn, _, from, recvErr = syscall.Recvmsg(int(fd), buf, oob, 0)
			return recvErr != syscall.EAGAIN
		})
		if err != nil || recvErr != nil {
			log.Printf("udp recvmsg: %v %v", err, recvErr)
			return
		}
		client := sockaddrToUDPAddr(from)
		dst := origDstFromOOB(oob[:oobn], is6)
		if client == nil || dst == nil {
			continue
		}
		payload := make([]byte, n)
		copy(payload, buf[:n])
		go handleUDP(client, dst, payload)
	}
}

func handleUDP(client, dst *net.UDPAddr, payload []byte) {
	key := client.String() + "|" + dst.String()
	sessionsMu.Lock()
	session := sessions[key]
	if session == nil {
		var err error
		session, err = newUDPSession(client, dst)
		if err != nil {
			sessionsMu.Unlock()
			log.Printf("udp %s -> %s: %v", client, dst, err)
			return
		}
		sessions[key] = session
		go session.readReplies(key)
	}
	session.lastSeen = time.Now()
	sessionsMu.Unlock()

	packet := socksUDPHeader(dst)
	packet = append(packet, payload...)
	_, _ = session.relay.Write(packet)
}

func newUDPSession(client, dst *net.UDPAddr) (*udpSession, error) {
	control, relayAddr, err := socksUDPAssociate()
	if err != nil {
		return nil, err
	}
	relay, err := net.DialUDP("udp", nil, relayAddr)
	if err != nil {
		control.Close()
		return nil, err
	}
	markConn(relay)

	replyKey := dst.String()
	reply, ok := replyConns[replyKey]
	if !ok {
		is6 := dst.IP.To4() == nil
		lc := net.ListenConfig{Control: transparentControl(is6, false)}
		pc, err := lc.ListenPacket(context.Background(), "udp", dst.String())
		if err != nil {
			control.Close()
			relay.Close()
			return nil, fmt.Errorf("bind reply socket %s: %w", dst, err)
		}
		reply = pc.(*net.UDPConn)
		replyConns[replyKey] = reply
	}
	replyRefs[replyKey]++

	return &udpSession{
		client:   client,
		dst:      dst,
		control:  control,
		relay:    relay,
		reply:    reply,
		lastSeen: time.Now(),
	}, nil
}

// readReplies forwards SOCKS5 UDP replies back to the client from the socket bound
// to the original destination, so the source address matches what the client dialed.
func (s *udpSession) readReplies(key string) {
	buf := make([]byte, 65535)
	for {
		_ = s.relay.SetReadDeadline(time.Now().Add(30 * time.Second))
		n, err := s.relay.Read(buf)
		if err != nil {
			s.close(key)
			return
		}
		payload, ok := stripSocksUDPHeader(buf[:n])
		if !ok {
			continue
		}
		sessionsMu.Lock()
		s.lastSeen = time.Now()
		sessionsMu.Unlock()
		_, _ = s.reply.WriteToUDP(payload, s.client)
	}
}

func (s *udpSession) close(key string) {
	sessionsMu.Lock()
	defer sessionsMu.Unlock()
	if sessions[key] != s {
		return
	}
	delete(sessions, key)
	s.control.Close()
	s.relay.Close()
	replyKey := s.dst.String()
	replyRefs[replyKey]--
	if replyRefs[replyKey] <= 0 {
		if reply, ok := replyConns[replyKey]; ok {
			reply.Close()
			delete(replyConns, replyKey)
		}
		delete(replyRefs, replyKey)
	}
}

func sessionCleaner() {
	for range time.Tick(30 * time.Second) {
		cutoff := time.Now().Add(-2 * time.Minute)
		sessionsMu.Lock()
		var stale []string
		for key, session := range sessions {
			if session.lastSeen.Before(cutoff) {
				stale = append(stale, key)
			}
		}
		sessionsMu.Unlock()
		for _, key := range stale {
			sessionsMu.Lock()
			session := sessions[key]
			sessionsMu.Unlock()
			if session != nil {
				session.relay.Close() // readReplies observes the error and closes the session
			}
		}
	}
}

// ---- SOCKS5 client (no auth, loopback core inbound) ----

func socksHandshake() (net.Conn, error) {
	conn, err := net.DialTimeout("tcp", socksAddr, 5*time.Second)
	if err != nil {
		return nil, err
	}
	markConn(conn)
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		conn.Close()
		return nil, err
	}
	reply := make([]byte, 2)
	if _, err := io.ReadFull(conn, reply); err != nil {
		conn.Close()
		return nil, err
	}
	if reply[0] != 0x05 || reply[1] != 0x00 {
		conn.Close()
		return nil, errors.New("socks5: no acceptable auth method")
	}
	return conn, nil
}

func socksRequest(conn net.Conn, command byte, ip net.IP, port int) (*net.UDPAddr, error) {
	req := []byte{0x05, command, 0x00}
	req = append(req, socksAddrBytes(ip, port)...)
	if _, err := conn.Write(req); err != nil {
		return nil, err
	}
	head := make([]byte, 4)
	if _, err := io.ReadFull(conn, head); err != nil {
		return nil, err
	}
	if head[1] != 0x00 {
		return nil, fmt.Errorf("socks5: request rejected, code %d", head[1])
	}
	boundIP, boundPort, err := readSocksAddr(conn, head[3])
	if err != nil {
		return nil, err
	}
	if boundIP.IsUnspecified() {
		if host, _, err := net.SplitHostPort(socksAddr); err == nil {
			boundIP = net.ParseIP(host)
		}
	}
	return &net.UDPAddr{IP: boundIP, Port: boundPort}, nil
}

func socksConnect(ip net.IP, port int) (net.Conn, error) {
	conn, err := socksHandshake()
	if err != nil {
		return nil, err
	}
	if _, err := socksRequest(conn, 0x01, ip, port); err != nil {
		conn.Close()
		return nil, err
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

func socksUDPAssociate() (net.Conn, *net.UDPAddr, error) {
	conn, err := socksHandshake()
	if err != nil {
		return nil, nil, err
	}
	relayAddr, err := socksRequest(conn, 0x03, net.IPv4zero, 0)
	if err != nil {
		conn.Close()
		return nil, nil, err
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, relayAddr, nil
}

func socksAddrBytes(ip net.IP, port int) []byte {
	var out []byte
	if ip4 := ip.To4(); ip4 != nil {
		out = append(out, 0x01)
		out = append(out, ip4...)
	} else {
		out = append(out, 0x04)
		out = append(out, ip.To16()...)
	}
	return append(out, byte(port>>8), byte(port))
}

func readSocksAddr(r io.Reader, atyp byte) (net.IP, int, error) {
	var ipLen int
	switch atyp {
	case 0x01:
		ipLen = 4
	case 0x04:
		ipLen = 16
	case 0x03:
		lenByte := make([]byte, 1)
		if _, err := io.ReadFull(r, lenByte); err != nil {
			return nil, 0, err
		}
		ipLen = int(lenByte[0])
	default:
		return nil, 0, fmt.Errorf("socks5: unknown address type %d", atyp)
	}
	buf := make([]byte, ipLen+2)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, 0, err
	}
	port := int(binary.BigEndian.Uint16(buf[ipLen:]))
	if atyp == 0x03 {
		ip := net.ParseIP(string(buf[:ipLen]))
		if ip == nil {
			return nil, 0, errors.New("socks5: domain bound address not supported")
		}
		return ip, port, nil
	}
	return net.IP(buf[:ipLen]), port, nil
}

func socksUDPHeader(dst *net.UDPAddr) []byte {
	header := []byte{0x00, 0x00, 0x00}
	return append(header, socksAddrBytes(dst.IP, dst.Port)...)
}

func stripSocksUDPHeader(packet []byte) ([]byte, bool) {
	if len(packet) < 4 || packet[2] != 0x00 { // RSV + FRAG (fragmentation unsupported)
		return nil, false
	}
	var headerLen int
	switch packet[3] {
	case 0x01:
		headerLen = 4 + 4 + 2
	case 0x04:
		headerLen = 4 + 16 + 2
	case 0x03:
		if len(packet) < 5 {
			return nil, false
		}
		headerLen = 4 + 1 + int(packet[4]) + 2
	default:
		return nil, false
	}
	if len(packet) < headerLen {
		return nil, false
	}
	return packet[headerLen:], true
}

// ---- original destination recovery ----

func sockaddrToUDPAddr(from syscall.Sockaddr) *net.UDPAddr {
	switch addr := from.(type) {
	case *syscall.SockaddrInet4:
		return &net.UDPAddr{IP: net.IPv4(addr.Addr[0], addr.Addr[1], addr.Addr[2], addr.Addr[3]), Port: addr.Port}
	case *syscall.SockaddrInet6:
		ip := make(net.IP, 16)
		copy(ip, addr.Addr[:])
		return &net.UDPAddr{IP: ip, Port: addr.Port, Zone: zoneName(addr.ZoneId)}
	}
	return nil
}

func zoneName(zoneID uint32) string {
	if zoneID == 0 {
		return ""
	}
	if iface, err := net.InterfaceByIndex(int(zoneID)); err == nil {
		return iface.Name
	}
	return fmt.Sprint(zoneID)
}

// origDstFromOOB extracts IP_ORIGDSTADDR / IPV6_ORIGDSTADDR from recvmsg control data.
// struct cmsghdr: size_t len; int level; int type; then data, size_t-aligned.
func origDstFromOOB(oob []byte, is6 bool) *net.UDPAddr {
	word := int(unsafe.Sizeof(uintptr(0))) // 8 on arm64/amd64, 4 on arm
	header := word + 8
	for len(oob) >= header {
		var length int
		if word == 8 {
			length = int(binary.LittleEndian.Uint64(oob[0:8]))
		} else {
			length = int(binary.LittleEndian.Uint32(oob[0:4]))
		}
		if length < header || length > len(oob) {
			return nil
		}
		level := int(int32(binary.LittleEndian.Uint32(oob[word : word+4])))
		typ := int(int32(binary.LittleEndian.Uint32(oob[word+4 : word+8])))
		data := oob[header:length]
		if !is6 && level == solIP && typ == ipRecvOrigDstAddr && len(data) >= 16 {
			// struct sockaddr_in
			port := int(binary.BigEndian.Uint16(data[2:4]))
			return &net.UDPAddr{IP: net.IPv4(data[4], data[5], data[6], data[7]), Port: port}
		}
		if is6 && level == solIPv6 && typ == ipv6RecvOrigDstAddr && len(data) >= 28 {
			// struct sockaddr_in6
			port := int(binary.BigEndian.Uint16(data[2:4]))
			ip := make(net.IP, 16)
			copy(ip, data[8:24])
			return &net.UDPAddr{IP: ip, Port: port}
		}
		aligned := (length + word - 1) &^ (word - 1)
		if aligned >= len(oob) {
			return nil
		}
		oob = oob[aligned:]
	}
	return nil
}
