// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

package app.rahyab.android.ui

import android.app.Application
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import androidx.appcompat.app.AppCompatDelegate
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asImageBitmap
import androidx.core.graphics.drawable.toBitmap
import androidx.core.os.LocaleListCompat
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import app.rahyab.android.R
import app.rahyab.android.RahyabApp
import app.rahyab.android.core.AccountInfo
import app.rahyab.android.core.CoreEvent
import app.rahyab.android.core.CoreHolder
import app.rahyab.android.core.DiagReport
import app.rahyab.android.core.NetworkInfo
import app.rahyab.android.core.Results
import app.rahyab.android.core.StrategyInfo
import app.rahyab.android.core.StrategyList
import app.rahyab.android.core.StrategyRecord
import app.rahyab.android.core.parseScan
import app.rahyab.android.data.AppsMode
import app.rahyab.android.data.Protocol
import app.rahyab.android.data.Settings
import app.rahyab.android.data.SplitMode
import app.rahyab.android.data.ThemeMode
import app.rahyab.android.nightMode
import app.rahyab.android.vpn.RahyabVpnService
import app.rahyab.android.vpn.VpnState
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject

enum class LiveStatus { TESTING, OK, FAIL }

data class LiveResult(val status: LiveStatus, val latencyMs: Int? = null, val confirmed: Boolean = false, val error: String = "")

data class StrategyRow(val info: StrategyInfo, val record: StrategyRecord?, val live: LiveResult?)

data class ScanUi(
    val running: Boolean = false,
    val quick: Boolean = true,
    val total: Int = 0,
    val tested: Int = 0,
    val okCount: Int = 0,
    val current: String? = null,
    val finished: Boolean = false,
)

sealed interface RegUi {
    data object Idle : RegUi
    data object Busy : RegUi
    data class Error(val message: String) : RegUi
}

sealed interface DiagUi {
    data object Idle : DiagUi
    data object Running : DiagUi
    data class Done(val report: DiagReport) : DiagUi
    data class Error(val message: String) : DiagUi
}

data class AppEntry(val pkg: String, val label: String, val system: Boolean, val icon: ImageBitmap?)

class MainViewModel(app: Application) : AndroidViewModel(app) {
    private val store = (app as RahyabApp).settings

    val settings: StateFlow<Settings?> = store.flow.stateIn(viewModelScope, SharingStarted.Eagerly, null)
    val vpn: StateFlow<VpnState> = RahyabVpnService.state

    private val _network = MutableStateFlow(NetworkInfo.current(app))
    val network: StateFlow<NetworkInfo> = _network

    private val _strategies = MutableStateFlow<StrategyList?>(null)
    private val _results = MutableStateFlow<Results?>(null)
    private val _live = MutableStateFlow<Map<String, LiveResult>>(emptyMap())

    val rows: StateFlow<List<StrategyRow>> = combine(_strategies, _results, _live) { s, r, live ->
        s?.runnable?.map { StrategyRow(it, r?.records?.get(it.id), live[it.id]) } ?: emptyList()
    }.stateIn(viewModelScope, SharingStarted.Eagerly, emptyList())

    val skipped: StateFlow<Map<String, String>> = combine(_strategies, _results) { s, _ -> s?.skipped ?: emptyMap() }
        .stateIn(viewModelScope, SharingStarted.Eagerly, emptyMap())

    /** Best known strategy ids on this network, best first. */
    val bestOrder: StateFlow<List<String>> = combine(_results, _strategies) { r, _ -> r?.order ?: emptyList() }
        .stateIn(viewModelScope, SharingStarted.Eagerly, emptyList())

    private val _scan = MutableStateFlow(ScanUi())
    val scan: StateFlow<ScanUi> = _scan
    private var scanJob: Job? = null

    private val _account = MutableStateFlow<AccountInfo?>(null)
    val account: StateFlow<AccountInfo?> = _account

    private val _catalog = MutableStateFlow(0L)
    val catalogVersion: StateFlow<Long> = _catalog

    private val _coreVersion = MutableStateFlow("")
    val coreVersion: StateFlow<String> = _coreVersion

    private val _reg = MutableStateFlow<RegUi>(RegUi.Idle)
    val registration: StateFlow<RegUi> = _reg

    private val _diag = MutableStateFlow<DiagUi>(DiagUi.Idle)
    val diag: StateFlow<DiagUi> = _diag

    private val _apps = MutableStateFlow<List<AppEntry>?>(null)
    val apps: StateFlow<List<AppEntry>?> = _apps

    private val _custom = MutableStateFlow("")
    val customStrategies: StateFlow<String> = _custom

    private val _messages = MutableSharedFlow<UiText>(extraBufferCapacity = 8)
    val messages: SharedFlow<UiText> = _messages

    private val netCallback = object : ConnectivityManager.NetworkCallback() {
        override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) {
            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) return
            val info = NetworkInfo.of(getApplication(), network)
            if (info.id != _network.value.id) {
                _network.value = info
                _live.value = emptyMap()
                viewModelScope.launch {
                    runCatching { CoreHolder.call { it.setNetwork(info.id) } }
                    refresh()
                }
            }
        }
    }

    init {
        viewModelScope.launch { CoreHolder.events.collect { onEvent(it) } }
        runCatching {
            app.getSystemService(ConnectivityManager::class.java).registerDefaultNetworkCallback(netCallback)
        }
        viewModelScope.launch {
            _custom.value = withContext(Dispatchers.IO) { runCatching { CoreHolder.customFile.readText() }.getOrDefault("") }
        }
        refresh()
    }

    override fun onCleared() {
        runCatching { getApplication<Application>().getSystemService(ConnectivityManager::class.java).unregisterNetworkCallback(netCallback) }
        super.onCleared()
    }

    fun message(t: UiText) {
        _messages.tryEmit(t)
    }

    private fun fail(e: Throwable) = message(UiText.Raw(e.message ?: e.javaClass.simpleName))

    fun refresh() {
        viewModelScope.launch {
            runCatching {
                CoreHolder.call { c ->
                    c.setNetwork(_network.value.id)
                    arrayOf(c.strategies(), c.results(), c.account(), c.catalogVersion().toString(), c.version())
                }
            }.onSuccess { (s, r, a, v, cv) ->
                _strategies.value = StrategyList.parse(s)
                _results.value = Results.parse(r)
                _account.value = AccountInfo.parse(a)
                _catalog.value = v.toLong()
                _coreVersion.value = cv
            }.onFailure(::fail)
        }
    }

    private fun onEvent(e: CoreEvent) {
        val id = e.strategy
        when (e.type) {
            "test_start" -> {
                _live.value = _live.value + (id to LiveResult(LiveStatus.TESTING))
                _scan.value = _scan.value.copy(current = id)
            }
            "test_ok" -> {
                _live.value = _live.value + (id to LiveResult(LiveStatus.OK, e.latencyMs, e.confirmed))
                val s = _scan.value
                _scan.value = s.copy(tested = (s.tested + 1).coerceAtMost(maxOf(s.total, s.tested + 1)), okCount = s.okCount + 1)
            }
            "test_fail" -> {
                _live.value = _live.value + (id to LiveResult(LiveStatus.FAIL, error = e.message))
                val s = _scan.value
                _scan.value = s.copy(tested = (s.tested + 1).coerceAtMost(maxOf(s.total, s.tested + 1)))
            }
            "catalog", "register" -> refresh()
        }
    }

    // --- onboarding ---

    fun acceptAndRegister() {
        if (_reg.value == RegUi.Busy) return
        _reg.value = RegUi.Busy
        viewModelScope.launch {
            runCatching { CoreHolder.call { it.register("all") } }
                .onSuccess {
                    store.setTos(true)
                    _reg.value = RegUi.Idle
                    refresh()
                }
                .onFailure { _reg.value = RegUi.Error(it.message ?: "error") }
        }
    }

    // --- connection ---

    fun startVpn() {
        RahyabVpnService.clearError()
        RahyabVpnService.start(getApplication())
    }

    fun stopVpn() = RahyabVpnService.stop(getApplication())

    fun dismissError() = RahyabVpnService.clearError()

    fun setProtocol(p: Protocol) = viewModelScope.launch {
        store.setProtocol(p)
        // A pinned strategy of another transport no longer fits.
        val cur = settings.value?.strategy ?: "auto"
        val s = _strategies.value?.runnable?.firstOrNull { it.id == cur }
        if (s != null && !p.transports.split(',').contains(s.transport)) store.setStrategy("auto")
    }

    fun selectStrategy(id: String) = viewModelScope.launch {
        store.setStrategy(id)
        if (vpn.value.busy) message(text(R.string.split_saved))
    }

    // --- scan ---

    fun startScan(quick: Boolean, ids: List<String>? = null) {
        if (_scan.value.running) return
        if (vpn.value.busy) {
            message(text(R.string.scan_disconnect_first))
            return
        }
        val s = settings.value ?: return
        val transports = s.protocol.transports.split(',')
        val total = ids?.size ?: rows.value.count { it.info.transport in transports }
        _live.value = if (ids == null) emptyMap() else _live.value - ids.toSet()
        _scan.value = ScanUi(running = true, quick = quick && ids == null, total = total)
        scanJob = viewModelScope.launch {
            val opts = JSONObject().put("transports", JSONArray(transports))
            if (ids != null) {
                opts.put("ids", JSONArray(ids)).put("confirm", true)
            } else if (quick) {
                opts.put("quick", true).put("want", 3)
            } else {
                opts.put("confirm", true).put("timeout_ms", 12000)
            }
            val res = runCatching { CoreHolder.call { it.scan(opts.toString()) } }
            val list = parseScan(res.getOrDefault("[]"))
            _scan.value = _scan.value.copy(running = false, finished = true, current = null, okCount = list.count { it.ok })
            res.exceptionOrNull()?.let { if (it.message?.contains("cancel", true) != true) fail(it) }
            refresh()
        }
    }

    fun stopScan() {
        viewModelScope.launch { runCatching { CoreHolder.call { it.cancelScan() } } }
    }

    fun saveCustomStrategies(textValue: String) {
        if (vpn.value.busy) {
            message(text(R.string.scan_disconnect_first))
            return
        }
        viewModelScope.launch {
            withContext(Dispatchers.IO) {
                CoreHolder.customFile.writeText(textValue)
                CoreHolder.recreate()
            }
            _custom.value = textValue
            refresh()
        }
    }

    // --- split routing ---

    fun saveSplit(mode: SplitMode, rules: String?) = viewModelScope.launch {
        if (mode == SplitMode.CUSTOM) {
            val err = runCatching { CoreHolder.call { it.setSplit("custom", rules.orEmpty()) } }.exceptionOrNull()
            if (err != null) {
                fail(err)
                return@launch
            }
        }
        store.setSplit(mode, rules)
        message(text(R.string.split_saved))
    }

    suspend fun defaultRules(): String = runCatching { CoreHolder.call { it.defaultRules() } }.getOrDefault("")

    suspend fun decide(mode: SplitMode, rules: String, host: String): String? = runCatching {
        CoreHolder.call { c ->
            c.setSplit(mode.core, rules)
            c.decide(host.trim())
        }
    }.onFailure(::fail).getOrNull()

    // --- apps ---

    fun loadApps() {
        if (_apps.value != null) return
        viewModelScope.launch(Dispatchers.IO) {
            val pm = getApplication<Application>().packageManager
            val intent = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER)
            val own = getApplication<Application>().packageName
            val list = pm.queryIntentActivities(intent, 0)
                .map { it.activityInfo.applicationInfo }
                .distinctBy { it.packageName }
                .filter { it.packageName != own }
                .map { ai ->
                    val icon = runCatching { pm.getApplicationIcon(ai).toBitmap(96, 96).asImageBitmap() }.getOrNull()
                    AppEntry(ai.packageName, pm.getApplicationLabel(ai).toString(), (ai.flags and ApplicationInfo.FLAG_SYSTEM) != 0, icon)
                }
                .sortedBy { it.label.lowercase() }
            _apps.value = list
        }
    }

    fun setAppsMode(m: AppsMode) = viewModelScope.launch { store.setAppsMode(m) }

    fun toggleApp(pkg: String) = viewModelScope.launch {
        val cur = settings.value?.apps ?: emptySet()
        store.setApps(if (pkg in cur) cur - pkg else cur + pkg)
    }

    fun setIpv6(v: Boolean) = viewModelScope.launch { store.setIpv6(v) }

    // --- appearance ---

    fun setTheme(t: ThemeMode) = viewModelScope.launch {
        store.setTheme(t)
        AppCompatDelegate.setDefaultNightMode(t.nightMode())
    }

    fun setLanguage(tag: String) {
        AppCompatDelegate.setApplicationLocales(LocaleListCompat.forLanguageTags(tag))
    }

    // --- account ---

    fun applyLicense(key: String) = viewModelScope.launch {
        runCatching { CoreHolder.call { it.setLicense(key.trim()) } }
            .onSuccess { message(text(R.string.settings_license_ok)); refresh() }
            .onFailure(::fail)
    }

    fun resetAll() = viewModelScope.launch {
        stopVpn()
        runCatching {
            CoreHolder.call { c ->
                c.resetAccount("all")
                c.clearResults(true)
            }
        }.onFailure(::fail)
        store.setTos(false)
        _live.value = emptyMap()
        refresh()
    }

    // --- catalog updates ---

    fun checkUpdate() = viewModelScope.launch {
        if (!CoreHolder.updatesConfigured) {
            message(text(R.string.settings_update_not_configured))
            return@launch
        }
        runCatching { CoreHolder.call { it.updateCatalog() } }
            .onSuccess { reportCatalog(it) }
            .onFailure(::fail)
    }

    fun importBundle(content: String) = viewModelScope.launch {
        runCatching { CoreHolder.call { it.importCatalog(content) } }
            .onSuccess { reportCatalog(it) }
            .onFailure(::fail)
    }

    private fun reportCatalog(json: String) {
        val o = JSONObject(json)
        if (o.optBoolean("updated")) {
            message(text(R.string.settings_update_ok, o.optLong("version").toInt(), o.optInt("strategies")))
        } else {
            message(text(R.string.settings_update_latest))
        }
        refresh()
    }

    // --- diagnostics ---

    fun runDiagnostics() {
        if (_diag.value == DiagUi.Running) return
        _diag.value = DiagUi.Running
        viewModelScope.launch {
            _diag.value = runCatching { CoreHolder.call { it.diagnose() } }
                .map { DiagUi.Done(DiagReport.parse(it)) }
                .getOrElse { DiagUi.Error(it.message ?: "error") }
        }
    }

    suspend fun awaitSettings(): Settings = settings.value ?: store.flow.first()
}
