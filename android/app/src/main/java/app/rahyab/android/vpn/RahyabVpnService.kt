// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

package app.rahyab.android.vpn

import android.app.Notification
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.VpnService
import android.os.Build
import android.util.Log
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import androidx.core.content.ContextCompat
import app.rahyab.android.R
import app.rahyab.android.RahyabApp
import app.rahyab.android.core.CoreHolder
import app.rahyab.android.core.CoreStatus
import app.rahyab.android.core.NetworkInfo
import app.rahyab.android.data.AppsMode
import app.rahyab.android.data.Protocol
import app.rahyab.android.data.Settings
import app.rahyab.android.ui.MainActivity
import app.rahyab.android.ui.formatBytes
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import org.json.JSONArray
import org.json.JSONObject

/** Connection state shared with the UI and the Quick Settings tile. */
sealed interface VpnState {
    data object Idle : VpnState
    data class Working(val phase: Phase, val detail: String = "") : VpnState
    data class Connected(
        val strategy: String,
        val transport: String,
        val endpoint: String,
        val connectedAt: Long,
        val rx: Long = 0,
        val tx: Long = 0,
        val rxRate: Long = 0,
        val txRate: Long = 0,
    ) : VpnState
    data class Failed(val message: String) : VpnState

    enum class Phase { PREPARING, REGISTERING, CONNECTING, RECONNECTING }

    val busy: Boolean get() = this is Working || this is Connected
}

class RahyabVpnService : VpnService() {

    companion object {
        private const val TAG = "RahyabVpn"
        private const val ACTION_START = "app.rahyab.action.START"
        private const val ACTION_STOP = "app.rahyab.action.STOP"
        private const val NOTIF_ID = 1
        /** Android handles a few hundred routes well; more slows establish(). */
        private const val MAX_ROUTES = 600L

        private val _state = MutableStateFlow<VpnState>(VpnState.Idle)
        val state: StateFlow<VpnState> = _state

        fun start(context: Context) {
            val i = Intent(context, RahyabVpnService::class.java).setAction(ACTION_START)
            ContextCompat.startForegroundService(context, i)
        }

        fun stop(context: Context) {
            if (_state.value == VpnState.Idle || _state.value is VpnState.Failed) {
                _state.value = VpnState.Idle
                return
            }
            context.startService(Intent(context, RahyabVpnService::class.java).setAction(ACTION_STOP))
        }

        fun clearError() {
            if (_state.value is VpnState.Failed) _state.value = VpnState.Idle
        }
    }

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var connectJob: Job? = null
    private var monitorJob: Job? = null
    private var netCallback: ConnectivityManager.NetworkCallback? = null
    @Volatile private var stopping = false

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            shutdown(null)
            return START_NOT_STICKY
        }
        // ACTION_START, always-on VPN (SERVICE_INTERFACE) or a sticky restart.
        goForeground(buildNotification(getString(R.string.notif_connecting), null))
        if (connectJob?.isActive != true && _state.value !is VpnState.Connected) {
            stopping = false
            connectJob = scope.launch { connect() }
        }
        return START_STICKY
    }

    private suspend fun connect() {
        _state.value = VpnState.Working(VpnState.Phase.PREPARING)
        CoreHolder.vpnService = this
        try {
            val s: Settings = (application as RahyabApp).settings.flow.first()
            val core = CoreHolder.get()
            core.setNetwork(NetworkInfo.current(this).id)

            _state.value = VpnState.Working(VpnState.Phase.REGISTERING)
            core.register(s.protocol.family)

            // MASQUE and WireGuard devices get different addresses; failover
            // across both only works if they happen to match.
            var transports = s.protocol.transports
            val addrs = JSONArray(core.addresses(s.protocol.family))
            if (s.protocol == Protocol.AUTO) {
                val wg = runCatching { JSONArray(core.addresses("wireguard")) }.getOrNull()
                if (wg != null && wg.toString() == addrs.toString()) transports += ",wireguard"
            }

            core.setSplit(s.split.core, s.customRules)
            val routes = JSONObject(core.tunRoutes(MAX_ROUTES, "", !s.ipv6))

            val b = Builder()
                .setSession(getString(R.string.app_name))
                .setMtu(1280)
                .setConfigureIntent(openAppIntent())
            for (i in 0 until addrs.length()) {
                val a = addrs.getString(i)
                if (a.contains(':')) {
                    if (s.ipv6) b.addAddress(a, 128)
                } else {
                    b.addAddress(a, 32)
                }
            }
            routes.getJSONArray("v4").forEachPrefix { addr, bits -> b.addRoute(addr, bits) }
            if (s.ipv6) routes.getJSONArray("v6").forEachPrefix { addr, bits -> b.addRoute(addr, bits) }
            // Without an IPv6 address/route Android blocks IPv6 for VPN apps: no leaks.
            b.addDnsServer("1.1.1.1").addDnsServer("1.0.0.1")
            if (s.ipv6) b.addDnsServer("2606:4700:4700::1111")
            applyPerApp(b, s)
            if (Build.VERSION.SDK_INT >= 29) b.setMetered(false)

            _state.value = VpnState.Working(VpnState.Phase.CONNECTING)
            val pfd = b.establish() ?: throw IllegalStateException(getString(R.string.error_other_vpn))
            watchNetwork()
            // Ownership of the fd moves to the core (closed on stop).
            core.startTUN(pfd.detachFd().toLong(), s.strategy, transports)
            if (stopping) return
            val st = CoreStatus.parse(core.status())
            _state.value = VpnState.Connected(st.strategy, st.transport, st.endpoint, System.currentTimeMillis())
            monitorJob = scope.launch { monitor() }
        } catch (e: CancellationException) {
            throw e
        } catch (e: Throwable) {
            Log.w(TAG, "connect failed", e)
            if (!stopping) shutdown(e.message ?: e.javaClass.simpleName)
        }
    }

    private fun applyPerApp(b: Builder, s: Settings) {
        val selected = s.apps - packageName
        if (s.appsMode == AppsMode.INCLUDE && selected.isNotEmpty()) {
            for (p in selected) runCatching { b.addAllowedApplication(p) }
            return
        }
        // The app itself always bypasses (its sockets are also protected).
        runCatching { b.addDisallowedApplication(packageName) }
        if (s.appsMode == AppsMode.EXCLUDE) {
            for (p in selected) {
                try {
                    b.addDisallowedApplication(p)
                } catch (_: PackageManager.NameNotFoundException) {
                }
            }
        }
    }

    /** Polls the core for state/traffic and keeps the notification fresh. */
    private suspend fun monitor() {
        var lastRx = 0L
        var lastTx = 0L
        var lastT = System.currentTimeMillis()
        var stoppedFor = 0
        while (scope.isActive && !stopping) {
            delay(1000)
            val st = runCatching { CoreStatus.parse(CoreHolder.get().status()) }.getOrNull() ?: continue
            val cur = _state.value
            when (st.state) {
                "connected" -> {
                    stoppedFor = 0
                    val now = System.currentTimeMillis()
                    val dt = (now - lastT).coerceAtLeast(1)
                    val rxRate = ((st.rx - lastRx).coerceAtLeast(0) * 1000 / dt)
                    val txRate = ((st.tx - lastTx).coerceAtLeast(0) * 1000 / dt)
                    lastRx = st.rx; lastTx = st.tx; lastT = now
                    val since = (cur as? VpnState.Connected)?.connectedAt ?: now
                    _state.value = VpnState.Connected(st.strategy, st.transport, st.endpoint, since, st.rx, st.tx, rxRate, txRate)
                    updateNotification(
                        getString(R.string.notif_connected, st.strategy),
                        getString(R.string.notif_speed, formatBytes(rxRate), formatBytes(txRate)),
                    )
                }
                "connecting", "reconnecting" -> {
                    _state.value = VpnState.Working(VpnState.Phase.RECONNECTING, st.strategy)
                    updateNotification(getString(R.string.state_reconnecting), st.strategy)
                }
                else -> {
                    // The session ended on its own (all strategies failed).
                    if (++stoppedFor >= 3) {
                        shutdown(getString(R.string.state_error))
                        return
                    }
                }
            }
        }
    }

    private fun watchNetwork() {
        val cm = getSystemService(ConnectivityManager::class.java)
        val cb = object : ConnectivityManager.NetworkCallback() {
            override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) {
                if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) return
                setUnderlyingNetworks(arrayOf(network))
                val id = NetworkInfo.of(this@RahyabVpnService, network).id
                scope.launch { runCatching { CoreHolder.get().setNetwork(id) } }
            }
        }
        // The app is excluded from its own VPN, so its default network is the real one.
        runCatching { cm.registerDefaultNetworkCallback(cb) }.onSuccess { netCallback = cb }
    }

    @Synchronized
    private fun shutdown(error: String?) {
        if (stopping && error == null && _state.value == VpnState.Idle) return
        stopping = true
        monitorJob?.cancel()
        netCallback?.let { cb -> runCatching { getSystemService(ConnectivityManager::class.java).unregisterNetworkCallback(cb) } }
        netCallback = null
        // Stop aborts a connect in progress too; run it off the main thread.
        scope.launch {
            runCatching { CoreHolder.get().stop() }
            connectJob?.cancel()
        }
        CoreHolder.vpnService = null
        _state.value = if (error != null) VpnState.Failed(error) else VpnState.Idle
        ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    override fun onRevoke() {
        // Another VPN took over or the user revoked permission.
        shutdown(getString(R.string.error_other_vpn))
    }

    override fun onDestroy() {
        if (!stopping) shutdown(null)
        scope.launch { runCatching { CoreHolder.get().stop() } }.invokeOnCompletion { scope.cancel() }
        super.onDestroy()
    }

    // --- notification ---

    private fun openAppIntent(): PendingIntent = PendingIntent.getActivity(
        this, 0, Intent(this, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP),
        PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
    )

    private fun buildNotification(title: String, text: String?): Notification {
        val stop = PendingIntent.getService(
            this, 1, Intent(this, RahyabVpnService::class.java).setAction(ACTION_STOP),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        return NotificationCompat.Builder(this, RahyabApp.CHANNEL_VPN)
            .setSmallIcon(R.drawable.ic_notification)
            .setContentTitle(title)
            .setContentText(text)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setSilent(true)
            .setShowWhen(false)
            .setCategory(NotificationCompat.CATEGORY_SERVICE)
            .setColor(ContextCompat.getColor(this, R.color.brand_turquoise))
            .setContentIntent(openAppIntent())
            .addAction(0, getString(R.string.disconnect), stop)
            .build()
    }

    private fun updateNotification(title: String, text: String?) {
        if (stopping) return
        val nm = getSystemService(android.app.NotificationManager::class.java)
        runCatching { nm.notify(NOTIF_ID, buildNotification(title, text)) }
    }

    private fun goForeground(n: Notification) {
        if (Build.VERSION.SDK_INT >= 34) {
            try {
                ServiceCompat.startForeground(this, NOTIF_ID, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_SYSTEM_EXEMPTED)
                return
            } catch (e: Exception) {
                Log.i(TAG, "systemExempted refused, using specialUse: $e")
            }
            ServiceCompat.startForeground(this, NOTIF_ID, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        } else {
            startForeground(NOTIF_ID, n)
        }
    }
}

private inline fun JSONArray.forEachPrefix(f: (String, Int) -> Unit) {
    for (i in 0 until length()) {
        val p = getString(i)
        val slash = p.indexOf('/')
        if (slash > 0) f(p.substring(0, slash), p.substring(slash + 1).toInt())
    }
}
