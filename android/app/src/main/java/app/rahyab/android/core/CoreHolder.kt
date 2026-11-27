// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

package app.rahyab.android.core

import android.content.Context
import android.net.VpnService
import android.util.Log
import app.rahyab.android.BuildConfig
import app.rahyab.mobile.Callback
import app.rahyab.mobile.Core
import app.rahyab.mobile.Mobile
import app.rahyab.mobile.Protector
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.io.File

/**
 * Process-wide owner of the Go core. All calls into the core block, so use
 * [call] (IO dispatcher) from coroutines.
 */
object CoreHolder {
    private const val TAG = "RahyabCore"
    private lateinit var appContext: Context
    private val lock = Any()

    @Volatile private var core: Core? = null

    /** Set by the VPN service while it runs: core sockets must bypass the VPN. */
    @Volatile private var vpnRef: java.lang.ref.WeakReference<VpnService>? = null
    var vpnService: VpnService?
        get() = vpnRef?.get()
        set(v) { vpnRef = v?.let { java.lang.ref.WeakReference(it) } }

    private val _events = MutableSharedFlow<CoreEvent>(extraBufferCapacity = 512)
    val events: SharedFlow<CoreEvent> = _events

    private val logLines = ArrayDeque<String>()

    fun init(context: Context) {
        appContext = context.applicationContext
    }

    val customFile: File get() = File(appContext.filesDir, "custom_strategies.txt")

    private val protector = Protector { fd ->
        val svc = vpnService
        // Without our VPN running there is nothing to escape from.
        svc?.protect(fd.toInt()) ?: true
    }

    private val callback = object : Callback {
        override fun onEvent(eventJSON: String) {
            CoreEvent.parse(eventJSON)?.let { _events.tryEmit(it) }
        }

        override fun onState(state: String, detail: String) {
            _events.tryEmit(CoreEvent(type = "state", message = "$state $detail".trim(), state = state))
        }

        override fun log(line: String) {
            if (BuildConfig.DEBUG) Log.d(TAG, line)
            synchronized(logLines) {
                logLines.addLast(line)
                while (logLines.size > 400) logLines.removeFirst()
            }
        }
    }

    fun logs(): List<String> = synchronized(logLines) { logLines.toList() }

    /** Returns the core, creating it on first use (blocking; not on the main thread). */
    fun get(): Core {
        core?.let { return it }
        synchronized(lock) {
            core?.let { return it }
            val c = create()
            core = c
            return c
        }
    }

    private fun create(): Core {
        val custom = runCatching { customFile.readText() }.getOrDefault("")
        val opts = JSONObject()
            .put("data_dir", File(appContext.filesDir, "core").absolutePath)
            .put("network_id", NetworkInfo.current(appContext).id)
            .put("custom", custom)
            .put("no_raw", true) // no root engine inside an Android app
            .put("device_name", "rahyab-android")
            .put("update_keys", JSONArray(BuildConfig.UPDATE_KEYS.csv()))
            .put("update_urls", JSONArray(BuildConfig.UPDATE_URLS.csv()))
        return Mobile.newCoreWithOptions(opts.toString(), protector, callback)
    }

    /** Recreate the core (e.g. after custom strategies changed). Stops a running session. */
    fun recreate() {
        synchronized(lock) {
            core?.stop()
            core = null
        }
    }

    val updatesConfigured: Boolean get() = BuildConfig.UPDATE_URLS.csv().isNotEmpty()

    suspend fun <T> call(block: (Core) -> T): T = withContext(Dispatchers.IO) { block(get()) }
}

private fun String.csv() = split(',').map { it.trim() }.filter { it.isNotEmpty() }
