// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

package app.rahyab.android.ui

import android.Manifest
import android.app.Activity
import android.content.Intent
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.appcompat.app.AppCompatActivity
import androidx.appcompat.app.AppCompatDelegate
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Home
import androidx.compose.material.icons.rounded.Radar
import androidx.compose.material.icons.rounded.Settings
import androidx.compose.material3.Icon
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.core.content.ContextCompat
import androidx.core.content.edit
import androidx.core.os.LocaleListCompat
import androidx.core.splashscreen.SplashScreen.Companion.installSplashScreen
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.navigation.NavGraph.Companion.findStartDestination
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.currentBackStackEntryAsState
import androidx.navigation.compose.rememberNavController
import app.rahyab.android.R
import app.rahyab.android.data.Settings
import app.rahyab.android.ui.screens.AboutScreen
import app.rahyab.android.ui.screens.AppsScreen
import app.rahyab.android.ui.screens.DiagnosticsScreen
import app.rahyab.android.ui.screens.HomeScreen
import app.rahyab.android.ui.screens.OnboardingScreen
import app.rahyab.android.ui.screens.SettingsScreen
import app.rahyab.android.ui.screens.SplitScreen
import app.rahyab.android.ui.screens.StrategiesScreen
import app.rahyab.android.ui.theme.RahyabTheme
import kotlinx.coroutines.flow.collectLatest

class MainActivity : AppCompatActivity() {
    private val vm: MainViewModel by viewModels()

    override fun onCreate(savedInstanceState: Bundle?) {
        val splash = installSplashScreen()
        ensureDefaultLanguage()
        enableEdgeToEdge()
        super.onCreate(savedInstanceState)
        splash.setKeepOnScreenCondition { vm.settings.value == null }
        handleIntent(intent)
        setContent {
            val settings by vm.settings.collectAsStateWithLifecycle()
            // null only while DataStore loads; the splash screen stays up meanwhile.
            settings?.let { s ->
                RahyabTheme(s.theme) {
                    if (!s.tosAccepted) OnboardingScreen(vm) else RahyabApp(vm, s)
                }
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        handleIntent(intent)
    }

    /** A signed catalog bundle opened from a messenger / file manager. */
    private fun handleIntent(intent: Intent?) {
        val uri = intent?.takeIf { it.action == Intent.ACTION_VIEW }?.data ?: return
        runCatching { contentResolver.openInputStream(uri)?.use { it.readBytes().decodeToString() } }
            .getOrNull()?.let(vm::importBundle)
    }

    /** Persian is the default UI language unless the user picked another. */
    private fun ensureDefaultLanguage() {
        val prefs = getSharedPreferences("ui", MODE_PRIVATE)
        if (!prefs.getBoolean("lang_init", false)) {
            prefs.edit { putBoolean("lang_init", true) }
            if (AppCompatDelegate.getApplicationLocales().isEmpty) {
                AppCompatDelegate.setApplicationLocales(LocaleListCompat.forLanguageTags("fa"))
            }
        }
    }
}

private object Routes {
    const val HOME = "home"
    const val STRATEGIES = "strategies"
    const val SETTINGS = "settings"
    const val SPLIT = "split"
    const val APPS = "apps"
    const val DIAG = "diag"
    const val ABOUT = "about"
    val top = setOf(HOME, STRATEGIES, SETTINGS)
}

@Composable
private fun RahyabApp(vm: MainViewModel, settings: Settings) {
    val nav = rememberNavController()
    val snackbar = remember { SnackbarHostState() }
    val context = LocalContext.current
    val backStack by nav.currentBackStackEntryAsState()
    val route = backStack?.destination?.route

    // Resolve messages in the UI so they follow the in-app language.
    val messages = vm.messages
    val resources = context.resources
    LaunchedEffect(messages) {
        messages.collectLatest { m ->
            val textValue = when (m) {
                is UiText.Raw -> m.text
                is UiText.Res -> resources.getString(m.id, *m.args.toTypedArray())
            }
            snackbar.showSnackbar(textValue)
        }
    }

    val notifPermission = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { }
    val vpnPermission = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) { r ->
        if (r.resultCode == Activity.RESULT_OK) vm.startVpn() else vm.message(text(R.string.vpn_permission_denied))
    }
    val connect: () -> Unit = {
        if (Build.VERSION.SDK_INT >= 33 &&
            ContextCompat.checkSelfPermission(context, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) {
            notifPermission.launch(Manifest.permission.POST_NOTIFICATIONS)
        }
        val consent = VpnService.prepare(context)
        if (consent != null) vpnPermission.launch(consent) else vm.startVpn()
    }

    fun goTop(r: String) = nav.navigate(r) {
        popUpTo(nav.graph.findStartDestination().id) { saveState = true }
        launchSingleTop = true
        restoreState = true
    }

    Scaffold(
        contentWindowInsets = WindowInsets(0),
        snackbarHost = { SnackbarHost(snackbar) },
        bottomBar = {
            if (route in Routes.top) {
                NavigationBar {
                    NavigationBarItem(
                        selected = route == Routes.HOME, onClick = { goTop(Routes.HOME) },
                        icon = { Icon(Icons.Rounded.Home, null) }, label = { Text(stringResource(R.string.nav_home)) },
                    )
                    NavigationBarItem(
                        selected = route == Routes.STRATEGIES, onClick = { goTop(Routes.STRATEGIES) },
                        icon = { Icon(Icons.Rounded.Radar, null) }, label = { Text(stringResource(R.string.nav_strategies)) },
                    )
                    NavigationBarItem(
                        selected = route == Routes.SETTINGS, onClick = { goTop(Routes.SETTINGS) },
                        icon = { Icon(Icons.Rounded.Settings, null) }, label = { Text(stringResource(R.string.nav_settings)) },
                    )
                }
            }
        },
    ) { pad ->
        NavHost(nav, startDestination = Routes.HOME, modifier = Modifier.padding(pad)) {
            composable(Routes.HOME) {
                HomeScreen(vm, settings, onConnect = connect, onOpenScan = {
                    goTop(Routes.STRATEGIES)
                    vm.startScan(quick = true)
                })
            }
            composable(Routes.STRATEGIES) { StrategiesScreen(vm, settings) }
            composable(Routes.SETTINGS) {
                SettingsScreen(
                    vm, settings,
                    onSplit = { nav.navigate(Routes.SPLIT) },
                    onApps = { nav.navigate(Routes.APPS) },
                    onDiagnostics = { nav.navigate(Routes.DIAG) },
                    onAbout = { nav.navigate(Routes.ABOUT) },
                )
            }
            composable(Routes.SPLIT) { SplitScreen(vm, settings, onBack = { nav.popBackStack() }) }
            composable(Routes.APPS) { AppsScreen(vm, settings, onBack = { nav.popBackStack() }) }
            composable(Routes.DIAG) { DiagnosticsScreen(vm, onBack = { nav.popBackStack() }) }
            composable(Routes.ABOUT) { AboutScreen(vm, onBack = { nav.popBackStack() }) }
        }
    }
}
