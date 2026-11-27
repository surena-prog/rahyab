// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

package app.rahyab.android.data

import android.content.Context
import androidx.datastore.preferences.core.MutablePreferences
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.preferences.core.booleanPreferencesKey
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.stringPreferencesKey
import androidx.datastore.preferences.core.stringSetPreferencesKey
import androidx.datastore.preferences.preferencesDataStore
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.map

/** Which WARP transports a connection may use. */
enum class Protocol(val transports: String, val family: String) {
    AUTO("masque-h3,masque-h2", "masque"),
    H3("masque-h3", "masque"),
    H2("masque-h2", "masque"),
    WG("wireguard", "wireguard"),
}

enum class ThemeMode { SYSTEM, LIGHT, DARK }

enum class SplitMode(val core: String) { NONE("none"), IR("ir"), CUSTOM("custom") }

enum class AppsMode { ALL, INCLUDE, EXCLUDE }

data class Settings(
    val tosAccepted: Boolean = false,
    val protocol: Protocol = Protocol.AUTO,
    val strategy: String = "auto",
    val split: SplitMode = SplitMode.IR,
    val customRules: String = "",
    val appsMode: AppsMode = AppsMode.ALL,
    val apps: Set<String> = emptySet(),
    val ipv6: Boolean = true,
    val theme: ThemeMode = ThemeMode.SYSTEM,
)

private val Context.dataStore by preferencesDataStore(name = "settings")

class SettingsStore(private val context: Context) {
    private object K {
        val tos = booleanPreferencesKey("tos_accepted")
        val protocol = stringPreferencesKey("protocol")
        val strategy = stringPreferencesKey("strategy")
        val split = stringPreferencesKey("split")
        val rules = stringPreferencesKey("custom_rules")
        val appsMode = stringPreferencesKey("apps_mode")
        val apps = stringSetPreferencesKey("apps")
        val ipv6 = booleanPreferencesKey("ipv6")
        val theme = stringPreferencesKey("theme")
    }

    val flow: Flow<Settings> = context.dataStore.data.map { it.toSettings() }

    private fun Preferences.toSettings() = Settings(
        tosAccepted = this[K.tos] ?: false,
        protocol = enumOr(this[K.protocol], Protocol.AUTO),
        strategy = this[K.strategy] ?: "auto",
        split = enumOr(this[K.split], SplitMode.IR),
        customRules = this[K.rules] ?: "",
        appsMode = enumOr(this[K.appsMode], AppsMode.ALL),
        apps = this[K.apps] ?: emptySet(),
        ipv6 = this[K.ipv6] ?: true,
        theme = enumOr(this[K.theme], ThemeMode.SYSTEM),
    )

    private suspend fun edit(block: (MutablePreferences) -> Unit) {
        context.dataStore.edit { block(it) }
    }

    suspend fun setTos(v: Boolean) = edit { it[K.tos] = v }
    suspend fun setProtocol(v: Protocol) = edit { it[K.protocol] = v.name }
    suspend fun setStrategy(v: String) = edit { it[K.strategy] = v }
    suspend fun setSplit(mode: SplitMode, rules: String? = null) = edit {
        it[K.split] = mode.name
        if (rules != null) it[K.rules] = rules
    }
    suspend fun setAppsMode(v: AppsMode) = edit { it[K.appsMode] = v.name }
    suspend fun setApps(v: Set<String>) = edit { it[K.apps] = v }
    suspend fun setIpv6(v: Boolean) = edit { it[K.ipv6] = v }
    suspend fun setTheme(v: ThemeMode) = edit { it[K.theme] = v.name }
}

private inline fun <reified T : Enum<T>> enumOr(name: String?, def: T): T =
    name?.let { n -> enumValues<T>().firstOrNull { it.name == n } } ?: def
