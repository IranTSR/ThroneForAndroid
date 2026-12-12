package io.nekohasekai.sagernet.bg

import android.content.Context
import io.nekohasekai.sagernet.ktx.Logs
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File
import java.util.concurrent.TimeUnit

/**
 * Root TPROXY capture for the whole phone (service mode "tproxy").
 *
 * The core runs unprivileged in this process, so it cannot open the IP_TRANSPARENT sockets a TPROXY
 * inbound needs. Instead a small root helper (tools/tproxy-helper, shipped as libthrone_tproxy.so)
 * owns the transparent TCP/UDP sockets on [TPROXY_PORT] and relays every captured flow over SOCKS5
 * into the core's loopback mixed inbound "tproxy-in" on [SOCKS_PORT], original destinations intact.
 * This object installs and removes the netfilter side through `su`:
 *
 *  - mangle chain THRONE_TPROXY hooked from OUTPUT: bypass the helper's own marked sockets, loopback
 *    and this app's uid (the core's outbound traffic must leave directly, or it would loop), then
 *    TPROXY everything else, TCP and UDP, to the helper. DNS (udp/53) is captured like any other UDP
 *    and lands in the core's dns hijack rule.
 *  - fwmark 0x1 policy routing to lo so diverted packets reach the transparent sockets.
 *  - the same for IPv6 on a best-effort basis (a kernel without ip6tables TPROXY only logs).
 *
 * Only OUTPUT is hooked: the phone's own traffic, not hotspot/LAN forwarding. Setup starts the helper
 * before hooking OUTPUT and verifies it stayed up; any failure rolls the rules back. Teardown removes
 * the hook first, then the helper, then the chain and routes, and is safe to run when nothing is up.
 */
object RootTproxy {

    /** Transparent listen port of the root helper; iptables TPROXY targets it. */
    const val TPROXY_PORT = 1536

    /** Loopback mixed inbound of the core the helper relays into (GeneratorSettings.tproxyPort). */
    const val SOCKS_PORT = 1537

    private const val CHAIN = "THRONE_TPROXY"
    private const val MARK = "0x1/0x1" // diverted packets, policy-routed to lo
    private const val HELPER_MARK = "0x2/0x2" // the helper's own sockets, bypassed
    private const val TABLE = "100"
    private const val PREF = "1000"

    @Volatile
    var running = false
        private set

    class RootException(message: String) : Exception(message), BaseService.ExpectedException

    /** Installs the rules and starts the helper. Throws (after rolling back) when root or setup fails. */
    suspend fun start(context: Context) = withContext(Dispatchers.IO) {
        val helper = File(context.applicationInfo.nativeLibraryDir, "libthrone_tproxy.so")
        if (!helper.exists()) {
            throw RootException("TPROXY helper is missing from this build (libthrone_tproxy.so)")
        }
        val uid = context.applicationInfo.uid
        val log = File(context.filesDir, "tproxy-helper.log").absolutePath
        val pidFile = File(context.filesDir, "tproxy-helper.pid").absolutePath
        val script = """
            ${cleanupScript(pidFile)}
            ip rule add fwmark $MARK table $TABLE pref $PREF || exit 11
            ip route replace local 0.0.0.0/0 dev lo table $TABLE || exit 12
            iptables -t mangle -N $CHAIN || exit 13
            iptables -t mangle -A $CHAIN -m mark --mark $HELPER_MARK -j RETURN || exit 14
            iptables -t mangle -A $CHAIN -d 127.0.0.0/8 -j RETURN || exit 15
            iptables -t mangle -A $CHAIN -d 224.0.0.0/4 -j RETURN
            iptables -t mangle -A $CHAIN -d 255.255.255.255/32 -j RETURN
            iptables -t mangle -A $CHAIN -p udp --dport 67 -j RETURN
            iptables -t mangle -A $CHAIN -m owner --uid-owner $uid -j RETURN || exit 16
            iptables -t mangle -A $CHAIN -p tcp -j TPROXY --on-ip 127.0.0.1 --on-port $TPROXY_PORT --tproxy-mark $MARK || exit 17
            iptables -t mangle -A $CHAIN -p udp -j TPROXY --on-ip 127.0.0.1 --on-port $TPROXY_PORT --tproxy-mark $MARK || exit 18
            chmod 755 '${helper.absolutePath}' 2>/dev/null
            : > '$log'
            nohup '${helper.absolutePath}' -listen 127.0.0.1:$TPROXY_PORT -listen6 '[::1]:$TPROXY_PORT' -socks 127.0.0.1:$SOCKS_PORT >>'$log' 2>&1 &
            echo ${'$'}! > '$pidFile'
            sleep 1
            kill -0 "$(cat '$pidFile')" 2>/dev/null || exit 19
            iptables -t mangle -A OUTPUT -j $CHAIN || exit 20
            if grep -q "ipv6 listen" '$log' 2>/dev/null; then
              echo "tproxy: IPv6 capture unavailable, IPv4 only"
            else
            (
              ip -6 rule add fwmark $MARK table $TABLE pref $PREF &&
              ip -6 route replace local ::/0 dev lo table $TABLE &&
              ip6tables -t mangle -N $CHAIN &&
              ip6tables -t mangle -A $CHAIN -m mark --mark $HELPER_MARK -j RETURN &&
              ip6tables -t mangle -A $CHAIN -d ::1/128 -j RETURN &&
              ip6tables -t mangle -A $CHAIN -m owner --uid-owner $uid -j RETURN &&
              ip6tables -t mangle -A $CHAIN -p tcp -j TPROXY --on-ip ::1 --on-port $TPROXY_PORT --tproxy-mark $MARK &&
              ip6tables -t mangle -A $CHAIN -p udp -j TPROXY --on-ip ::1 --on-port $TPROXY_PORT --tproxy-mark $MARK &&
              ip6tables -t mangle -A OUTPUT -j $CHAIN
            ) 2>/dev/null || echo "tproxy: IPv6 capture unavailable, IPv4 only"
            fi
            echo TPROXY_OK
        """.trimIndent()
        val (code, output) = runRoot(script)
        if (code != 0 || !output.contains("TPROXY_OK")) {
            Logs.w("tproxy start failed (exit $code): $output")
            runCatching { runRoot(cleanupScript(pidFile)) }
            running = false
            throw RootException(
                when (code) {
                    19 -> "TPROXY helper did not stay up; see tproxy-helper.log"
                    in 11..18, 20 -> "TPROXY iptables setup failed (exit $code); is TPROXY supported by this kernel?"
                    else -> "TPROXY root setup failed (exit $code): ${output.lineSequence().lastOrNull().orEmpty()}"
                }
            )
        }
        if (output.contains("IPv6 capture unavailable")) {
            Logs.w("tproxy: IPv6 capture unavailable on this kernel; IPv6 traffic is not captured")
        }
        running = true
        Logs.i("tproxy: capture up (helper on $TPROXY_PORT, core inbound on $SOCKS_PORT)")
    }

    /** Removes hook, helper, chain and routes. Idempotent; returns the failure instead of throwing. */
    suspend fun stop(context: Context): Throwable? = withContext(Dispatchers.IO) {
        val pidFile = File(context.filesDir, "tproxy-helper.pid").absolutePath
        try {
            val (code, output) = runRoot(cleanupScript(pidFile))
            if (code != 0) Logs.w("tproxy stop exit $code: $output")
            running = false
            Logs.i("tproxy: capture down")
            null
        } catch (e: Throwable) {
            running = false
            e
        }
    }

    /** Every removal tolerates the rule or process already being gone. */
    private fun cleanupScript(pidFile: String): String = """
        iptables -t mangle -D OUTPUT -j $CHAIN 2>/dev/null
        ip6tables -t mangle -D OUTPUT -j $CHAIN 2>/dev/null
        if [ -f '$pidFile' ]; then kill "$(cat '$pidFile')" 2>/dev/null; rm -f '$pidFile'; fi
        pkill -f libthrone_tproxy.so 2>/dev/null
        iptables -t mangle -F $CHAIN 2>/dev/null
        iptables -t mangle -X $CHAIN 2>/dev/null
        ip6tables -t mangle -F $CHAIN 2>/dev/null
        ip6tables -t mangle -X $CHAIN 2>/dev/null
        ip rule del fwmark $MARK table $TABLE pref $PREF 2>/dev/null
        ip route del local 0.0.0.0/0 dev lo table $TABLE 2>/dev/null
        ip -6 rule del fwmark $MARK table $TABLE pref $PREF 2>/dev/null
        ip -6 route del local ::/0 dev lo table $TABLE 2>/dev/null
        true
    """.trimIndent()

    /** Runs [script] in a root shell; the exit code and combined output come back. */
    private fun runRoot(script: String): Pair<Int, String> {
        val process = try {
            ProcessBuilder("su").redirectErrorStream(true).start()
        } catch (e: Exception) {
            throw RootException("TPROXY needs root, but no su was found: ${e.message}")
        }
        process.outputStream.bufferedWriter().use { writer ->
            writer.write("id\n")
            writer.write(script)
            writer.write("\nexit\n")
        }
        val output = StringBuilder()
        val reader = Thread {
            process.inputStream.bufferedReader().forEachLine { line ->
                synchronized(output) { output.appendLine(line) }
            }
        }.apply { isDaemon = true; start() }
        // The root prompt itself can take a while; the script after it is fast.
        if (!process.waitFor(60, TimeUnit.SECONDS)) {
            process.destroyForcibly()
            throw RootException("TPROXY root shell timed out; was the root request approved?")
        }
        reader.join(2000)
        val text = synchronized(output) { output.toString() }
        if (!text.contains("uid=0")) {
            throw RootException("TPROXY needs root; the su request was denied or not granted")
        }
        return process.exitValue() to text
    }
}
