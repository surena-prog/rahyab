// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

package app.rahyab.android.ui.screens

import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatDelegate
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Apps
import androidx.compose.material.icons.rounded.Cable
import androidx.compose.material.icons.rounded.CloudDownload
import androidx.compose.material.icons.rounded.DarkMode
import androidx.compose.material.icons.rounded.DeleteForever
import androidx.compose.material.icons.rounded.Info
import androidx.compose.material.icons.rounded.Key
import androidx.compose.material.icons.rounded.Language
import androidx.compose.material.icons.rounded.MonitorHeart
import androidx.compose.material.icons.rounded.Numbers
import androidx.compose.material.icons.rounded.Router
import androidx.compose.material.icons.rounded.Smartphone
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RadioButton
import androidx.compose.material3.SegmentedButton
import androidx.compose.material3.SegmentedButtonDefaults
import androidx.compose.material3.SingleChoiceSegmentedButtonRow
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import app.rahyab.android.R
import app.rahyab.android.data.AppsMode
import app.rahyab.android.data.Protocol
import app.rahyab.android.data.Settings
import app.rahyab.android.data.SplitMode
import app.rahyab.android.data.ThemeMode
import app.rahyab.android.ui.MainViewModel
import app.rahyab.android.ui.components.Group
import app.rahyab.android.ui.components.SectionHeader
import app.rahyab.android.ui.components.SettingRow
import app.rahyab.android.ui.currentLocale
import app.rahyab.android.ui.formatNumber

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun SettingsScreen(
    vm: MainViewModel,
    settings: Settings,
    onSplit: () -> Unit,
    onApps: () -> Unit,
    onDiagnostics: () -> Unit,
    onAbout: () -> Unit,
) {
    val account by vm.account.collectAsStateWithLifecycle()
    val catalog by vm.catalogVersion.collectAsStateWithLifecycle()
    val context = LocalContext.current
    val locale = currentLocale()
    var protoDialog by remember { mutableStateOf(false) }
    var licenseDialog by remember { mutableStateOf(false) }
    var resetDialog by remember { mutableStateOf(false) }

    val importer = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) {
            runCatching { context.contentResolver.openInputStream(uri)?.use { it.readBytes().decodeToString() } }
                .getOrNull()?.let(vm::importBundle)
        }
    }

    Column(Modifier.fillMaxSize()) {
        TopAppBar(title = { Text(stringResource(R.string.settings_title)) })
        Column(Modifier.verticalScroll(rememberScrollState()).padding(bottom = 24.dp)) {
            SectionHeader(stringResource(R.string.settings_connection))
            Group {
                SettingRow(stringResource(R.string.settings_protocol), protocolLabel(settings.protocol), Icons.Rounded.Router, onClick = { protoDialog = true })
                SettingRow(
                    stringResource(R.string.settings_split),
                    when (settings.split) {
                        SplitMode.NONE -> stringResource(R.string.split_none)
                        SplitMode.IR -> stringResource(R.string.split_ir)
                        SplitMode.CUSTOM -> stringResource(R.string.split_custom)
                    },
                    Icons.Rounded.Cable, onClick = onSplit,
                )
                SettingRow(
                    stringResource(R.string.settings_apps),
                    when (settings.appsMode) {
                        AppsMode.ALL -> stringResource(R.string.apps_mode_all)
                        AppsMode.INCLUDE -> stringResource(R.string.apps_mode_include)
                        AppsMode.EXCLUDE -> stringResource(R.string.apps_mode_exclude)
                    },
                    Icons.Rounded.Apps, onClick = onApps,
                )
                SettingRow(
                    stringResource(R.string.settings_ipv6), stringResource(R.string.settings_ipv6_desc), Icons.Rounded.Numbers,
                    onClick = { vm.setIpv6(!settings.ipv6) },
                    trailing = { Switch(checked = settings.ipv6, onCheckedChange = vm::setIpv6) },
                )
            }

            SectionHeader(stringResource(R.string.settings_appearance))
            Group {
                Column(Modifier.padding(16.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        app.rahyab.android.ui.components.IconBadge(Icons.Rounded.DarkMode)
                        Spacer(Modifier.padding(start = 14.dp))
                        Text(stringResource(R.string.settings_theme), style = MaterialTheme.typography.bodyLarge)
                    }
                    Spacer(Modifier.height(12.dp))
                    val themes = listOf(
                        ThemeMode.SYSTEM to R.string.theme_system,
                        ThemeMode.LIGHT to R.string.theme_light,
                        ThemeMode.DARK to R.string.theme_dark,
                    )
                    SingleChoiceSegmentedButtonRow(Modifier.fillMaxWidth()) {
                        themes.forEachIndexed { i, (t, label) ->
                            SegmentedButton(
                                selected = settings.theme == t, onClick = { vm.setTheme(t) },
                                shape = SegmentedButtonDefaults.itemShape(i, themes.size),
                            ) { Text(stringResource(label), maxLines = 1) }
                        }
                    }
                    Spacer(Modifier.height(18.dp))
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        app.rahyab.android.ui.components.IconBadge(Icons.Rounded.Language)
                        Spacer(Modifier.padding(start = 14.dp))
                        Text(stringResource(R.string.settings_language), style = MaterialTheme.typography.bodyLarge)
                    }
                    Spacer(Modifier.height(12.dp))
                    val current = AppCompatDelegate.getApplicationLocales().toLanguageTags().ifEmpty { locale.language }
                    val langs = listOf("fa" to R.string.lang_fa, "en" to R.string.lang_en)
                    SingleChoiceSegmentedButtonRow(Modifier.fillMaxWidth()) {
                        langs.forEachIndexed { i, (tag, label) ->
                            SegmentedButton(
                                selected = current.startsWith(tag), onClick = { vm.setLanguage(tag) },
                                shape = SegmentedButtonDefaults.itemShape(i, langs.size),
                            ) { Text(stringResource(label), maxLines = 1) }
                        }
                    }
                }
            }

            SectionHeader(stringResource(R.string.settings_account))
            Group {
                SettingRow(
                    stringResource(R.string.settings_device),
                    account?.let { a ->
                        listOfNotNull(a.masqueId?.let { "MASQUE: ${it.take(8)}…" }, a.wgId?.let { "WireGuard: ${it.take(8)}…" })
                            .joinToString("\n").ifEmpty { null }
                    } ?: stringResource(R.string.settings_not_registered),
                    Icons.Rounded.Smartphone,
                )
                SettingRow(stringResource(R.string.settings_license), stringResource(R.string.settings_license_desc), Icons.Rounded.Key, onClick = { licenseDialog = true })
            }

            SectionHeader(stringResource(R.string.settings_tools))
            Group {
                Column(Modifier.padding(16.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        app.rahyab.android.ui.components.IconBadge(Icons.Rounded.CloudDownload)
                        Spacer(Modifier.padding(start = 14.dp))
                        Column {
                            Text(stringResource(R.string.settings_update), style = MaterialTheme.typography.bodyLarge)
                            Text(
                                stringResource(
                                    R.string.settings_update_desc,
                                    if (catalog == 0L) stringResource(R.string.settings_update_builtin) else formatNumber(catalog, locale),
                                ),
                                style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                    }
                    Spacer(Modifier.height(12.dp))
                    Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                        OutlinedButton(onClick = vm::checkUpdate) { Text(stringResource(R.string.settings_update_check)) }
                        OutlinedButton(onClick = { importer.launch(arrayOf("application/json", "text/plain", "application/octet-stream")) }) {
                            Text(stringResource(R.string.settings_update_import))
                        }
                    }
                }
                SettingRow(stringResource(R.string.settings_diag), stringResource(R.string.settings_diag_desc), Icons.Rounded.MonitorHeart, onClick = onDiagnostics)
                SettingRow(stringResource(R.string.settings_about), null, Icons.Rounded.Info, onClick = onAbout)
                SettingRow(stringResource(R.string.settings_reset), null, Icons.Rounded.DeleteForever, onClick = { resetDialog = true })
            }
        }
    }

    if (protoDialog) {
        AlertDialog(
            onDismissRequest = { protoDialog = false },
            title = { Text(stringResource(R.string.settings_protocol)) },
            text = {
                Column {
                    Protocol.entries.forEach { p ->
                        Row(
                            Modifier.fillMaxWidth().padding(vertical = 4.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            RadioButton(selected = settings.protocol == p, onClick = { vm.setProtocol(p); protoDialog = false })
                            Column {
                                Text(protocolLabel(p), style = MaterialTheme.typography.bodyLarge)
                                Text(protocolDesc(p), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                            }
                        }
                    }
                }
            },
            confirmButton = { TextButton(onClick = { protoDialog = false }) { Text(stringResource(R.string.ok)) } },
        )
    }

    if (licenseDialog) {
        var key by remember { mutableStateOf("") }
        AlertDialog(
            onDismissRequest = { licenseDialog = false },
            title = { Text(stringResource(R.string.settings_license)) },
            text = {
                OutlinedTextField(
                    value = key, onValueChange = { key = it.trim() }, singleLine = true,
                    placeholder = { Text("xxxxxxxx-xxxxxxxx-xxxxxxxx") },
                )
            },
            confirmButton = {
                TextButton(onClick = { vm.applyLicense(key); licenseDialog = false }, enabled = key.length >= 26) {
                    Text(stringResource(R.string.settings_license_apply))
                }
            },
            dismissButton = { TextButton(onClick = { licenseDialog = false }) { Text(stringResource(R.string.cancel)) } },
        )
    }

    if (resetDialog) {
        AlertDialog(
            onDismissRequest = { resetDialog = false },
            title = { Text(stringResource(R.string.settings_reset)) },
            text = { Text(stringResource(R.string.confirm_reset)) },
            confirmButton = {
                TextButton(onClick = { vm.resetAll(); resetDialog = false }) {
                    Text(stringResource(R.string.delete), color = MaterialTheme.colorScheme.error)
                }
            },
            dismissButton = { TextButton(onClick = { resetDialog = false }) { Text(stringResource(R.string.cancel)) } },
        )
    }
}

@Composable
fun protocolLabel(p: Protocol) = stringResource(
    when (p) {
        Protocol.AUTO -> R.string.proto_auto
        Protocol.H3 -> R.string.proto_h3
        Protocol.H2 -> R.string.proto_h2
        Protocol.WG -> R.string.proto_wg
    }
)

@Composable
fun protocolDesc(p: Protocol) = stringResource(
    when (p) {
        Protocol.AUTO -> R.string.proto_auto_desc
        Protocol.H3 -> R.string.proto_h3_desc
        Protocol.H2 -> R.string.proto_h2_desc
        Protocol.WG -> R.string.proto_wg_desc
    }
)
