package io.nekohasekai.sagernet.bg

import android.app.Service
import android.content.Intent

/**
 * Root TPROXY mode: no VpnService and no tun. The core runs like in proxy mode, then [RootTproxy]
 * captures the phone's traffic into its loopback mixed inbound. Capture goes up only after the core
 * is listening, and comes down before the core stops, so traffic is never diverted into a dead port.
 */
class TproxyService : Service(), BaseService.Interface {
    override val data = BaseService.Data(this)
    override val tag: String get() = "SagerNetTproxyService"
    override fun createNotification(profileName: String): ServiceNotification =
        ServiceNotification(this, profileName, "service-proxy", true)

    override var upstreamInterfaceName: String? = null

    override suspend fun startProcesses() {
        super.startProcesses() // launch proxy instance first: the helper relays into its inbound
        try {
            RootTproxy.start(this)
        } catch (e: Throwable) {
            // Nothing may stay diverted when the start fails.
            RootTproxy.stop(this)
            throw e
        }
    }

    override suspend fun killProcesses(): Throwable? {
        val captureError = RootTproxy.stop(this)
        val coreError = super.killProcesses()
        return captureError ?: coreError
    }

    override fun onBind(intent: Intent) = super.onBind(intent)
    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int =
        super<BaseService.Interface>.onStartCommand(intent, flags, startId)
}
