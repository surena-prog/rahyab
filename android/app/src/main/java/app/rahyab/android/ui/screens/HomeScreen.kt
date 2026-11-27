// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

package app.rahyab.android.ui.screens

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Apps
import androidx.compose.material.icons.rounded.ArrowDownward
import androidx.compose.material.icons.rounded.ArrowUpward
import androidx.compose.material.icons.rounded.Bolt
import androidx.compose.material.icons.rounded.Cable
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.ErrorOutline
import androidx.compose.material.icons.rounded.Public
import androidx.compose.material.icons.rounded.Radar
import androidx.compose.material.icons.rounded.SignalCellularAlt
import androidx.compose.material.icons.rounded.Timer
import androidx.compose.material.icons.rounded.Wifi
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.SegmentedButton
import androidx.compose.material3.SegmentedButtonDefaults
import androidx.compose.material3.SingleChoiceSegmentedButtonRow
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import app.rahyab.android.R
import app.rahyab.android.core.NetworkInfo
import app.rahyab.android.data.AppsMode
import app.rahyab.android.data.Protocol
import app.rahyab.android.data.Settings
import app.rahyab.android.data.SplitMode
import app.rahyab.android.ui.MainViewModel
import app.rahyab.android.ui.components.ConnectVisual
import app.rahyab.android.ui.components.KhatamConnectButton
import app.rahyab.android.ui.components.KhatamMark
import app.rahyab.android.ui.components.Pill
import app.rahyab.android.ui.currentLocale
import app.rahyab.android.ui.formatBytes
import app.rahyab.android.ui.formatDuration
import app.rahyab.android.vpn.VpnState
import kotlinx.coroutines.delay

@OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class)
@Composable
fun HomeScreen(vm: MainViewModel, settings: Settings, onConnect: () -> Unit, onOpenScan: () -> Unit) {
    val state by vm.vpn.collectAsStateWithLifecycle()
    val network by vm.network.collectAsStateWithLifecycle()
    val best by vm.bestOrder.collectAsStateWithLifecycle()
    val locale = currentLocale()

    val visual = when (state) {
        is VpnState.Connected -> ConnectVisual.ON
        is VpnState.Working -> ConnectVisual.BUSY
        is VpnState.Failed -> ConnectVisual.ERROR
        VpnState.Idle -> ConnectVisual.OFF
    }

    Column(
        Modifier
            .fillMaxSize()
            .statusBarsPadding()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 20.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        // Header: logo + network
        Row(Modifier.fillMaxWidth().padding(top = 12.dp), verticalAlignment = Alignment.CenterVertically) {
            KhatamMark(size = 28.dp)
            Spacer(Modifier.width(10.dp))
            Column(Modifier.weight(1f)) {
                Text(stringResource(R.string.app_name), style = MaterialTheme.typography.titleLarge)
                Text(
                    stringResource(R.string.app_tagline), style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            NetworkChip(network)
        }

        Spacer(Modifier.height(28.dp))
        KhatamConnectButton(
            visual = visual,
            onClick = { if (state.busy) vm.stopVpn() else onConnect() },
            contentDescription = stringResource(if (state.busy) R.string.disconnect else R.string.connect),
        )
        Spacer(Modifier.height(16.dp))

        Text(
            stateTitle(state), style = MaterialTheme.typography.headlineSmall, textAlign = TextAlign.Center,
            color = if (state is VpnState.Connected) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurface,
        )
        Text(
            when (val s = state) {
                is VpnState.Connected -> s.strategy
                is VpnState.Working -> s.detail.ifEmpty { stringResource(R.string.tap_to_disconnect) }
                else -> stringResource(R.string.tap_to_connect)
            },
            style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant,
            maxLines = 1, overflow = TextOverflow.Ellipsis,
        )

        Spacer(Modifier.height(20.dp))

        AnimatedVisibility(state is VpnState.Failed, enter = fadeIn(), exit = fadeOut()) {
            val msg = (state as? VpnState.Failed)?.message.orEmpty()
            Card(
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.errorContainer),
                modifier = Modifier.fillMaxWidth().padding(bottom = 12.dp),
            ) {
                Row(Modifier.padding(start = 16.dp, top = 8.dp, bottom = 8.dp, end = 4.dp), verticalAlignment = Alignment.CenterVertically) {
                    Icon(Icons.Rounded.ErrorOutline, null, tint = MaterialTheme.colorScheme.onErrorContainer)
                    Spacer(Modifier.width(12.dp))
                    Text(msg, Modifier.weight(1f), color = MaterialTheme.colorScheme.onErrorContainer, style = MaterialTheme.typography.bodyMedium)
                    IconButton(onClick = vm::dismissError) {
                        Icon(Icons.Rounded.Close, stringResource(R.string.ok), tint = MaterialTheme.colorScheme.onErrorContainer)
                    }
                }
            }
        }

        val connected = state as? VpnState.Connected
        AnimatedVisibility(connected != null, enter = fadeIn(), exit = fadeOut()) {
            var now by remember { mutableLongStateOf(System.currentTimeMillis()) }
            LaunchedEffect(Unit) {
                while (true) { now = System.currentTimeMillis(); delay(1000) }
            }
            val c = connected ?: return@AnimatedVisibility
            Card(
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainerLow),
                shape = RoundedCornerShape(24.dp),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Row(Modifier.fillMaxWidth().padding(vertical = 16.dp), horizontalArrangement = Arrangement.SpaceEvenly) {
                    Stat(Icons.Rounded.ArrowDownward, stringResource(R.string.home_download), formatBytes(c.rxRate, locale) + "/s", formatBytes(c.rx, locale))
                    Stat(Icons.Rounded.ArrowUpward, stringResource(R.string.home_upload), formatBytes(c.txRate, locale) + "/s", formatBytes(c.tx, locale))
                    Stat(Icons.Rounded.Timer, stringResource(R.string.home_uptime), formatDuration(now - c.connectedAt, locale), null)
                }
                Row(Modifier.padding(start = 16.dp, end = 16.dp, bottom = 16.dp), verticalAlignment = Alignment.CenterVertically) {
                    Icon(Icons.Rounded.Public, null, Modifier.size(16.dp), tint = MaterialTheme.colorScheme.onSurfaceVariant)
                    Spacer(Modifier.width(6.dp))
                    Text(
                        "${stringResource(R.string.home_endpoint)}: ${c.endpoint}",
                        style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
        }

        Spacer(Modifier.height(16.dp))

        // Protocol selector
        Text(
            stringResource(R.string.home_protocol), style = MaterialTheme.typography.labelLarge,
            color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.fillMaxWidth().padding(bottom = 8.dp),
        )
        val protos = listOf(
            Protocol.AUTO to stringResource(R.string.home_auto),
            Protocol.H3 to "H3", Protocol.H2 to "H2", Protocol.WG to "WG",
        )
        SingleChoiceSegmentedButtonRow(Modifier.fillMaxWidth()) {
            protos.forEachIndexed { i, (p, label) ->
                SegmentedButton(
                    selected = settings.protocol == p,
                    onClick = { vm.setProtocol(p) },
                    enabled = !state.busy,
                    shape = SegmentedButtonDefaults.itemShape(i, protos.size),
                ) { Text(label, maxLines = 1) }
            }
        }

        Spacer(Modifier.height(14.dp))
        FlowRow(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            val cs = MaterialTheme.colorScheme
            Pill(
                if (settings.strategy == "auto") stringResource(R.string.strategy_auto) else settings.strategy,
                cs.secondaryContainer, cs.onSecondaryContainer, icon = Icons.Rounded.Bolt,
            )
            if (settings.split != SplitMode.NONE) Pill(stringResource(R.string.home_split_on), cs.tertiaryContainer, cs.onTertiaryContainer, icon = Icons.Rounded.Cable)
            if (settings.appsMode != AppsMode.ALL && settings.apps.isNotEmpty()) {
                Pill(
                    stringResource(if (settings.appsMode == AppsMode.INCLUDE) R.string.home_per_app_on else R.string.home_per_app_except),
                    cs.surfaceContainerHighest, cs.onSurface, icon = Icons.Rounded.Apps,
                )
            }
        }

        // Scan hint
        if (!state.busy) {
            Spacer(Modifier.height(16.dp))
            Card(
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.45f)),
                shape = RoundedCornerShape(20.dp),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Column(Modifier.padding(16.dp)) {
                    Text(
                        if (best.isEmpty()) stringResource(R.string.home_no_results)
                        else stringResource(R.string.home_best_known, best.first()),
                        style = MaterialTheme.typography.bodyMedium,
                    )
                    Spacer(Modifier.height(10.dp))
                    FilledTonalButton(onClick = onOpenScan) {
                        Icon(Icons.Rounded.Radar, null, Modifier.size(18.dp))
                        Spacer(Modifier.width(8.dp))
                        Text(stringResource(R.string.home_scan_hint))
                    }
                }
            }
        }
        Spacer(Modifier.height(24.dp))
    }
}

@Composable
private fun stateTitle(s: VpnState): String = stringResource(
    when (s) {
        VpnState.Idle -> R.string.state_disconnected
        is VpnState.Failed -> R.string.state_error
        is VpnState.Connected -> R.string.state_connected
        is VpnState.Working -> when (s.phase) {
            VpnState.Phase.PREPARING -> R.string.state_preparing
            VpnState.Phase.REGISTERING -> R.string.state_registering
            VpnState.Phase.CONNECTING -> R.string.state_connecting
            VpnState.Phase.RECONNECTING -> R.string.state_reconnecting
        }
    }
)

@Composable
private fun NetworkChip(n: NetworkInfo) {
    Surface(shape = RoundedCornerShape(50), color = MaterialTheme.colorScheme.surfaceContainerHigh) {
        Row(Modifier.padding(horizontal = 12.dp, vertical = 6.dp), verticalAlignment = Alignment.CenterVertically) {
            Icon(
                when (n.kind) {
                    NetworkInfo.Kind.WIFI -> Icons.Rounded.Wifi
                    NetworkInfo.Kind.CELL -> Icons.Rounded.SignalCellularAlt
                    else -> Icons.Rounded.Public
                }, null, Modifier.size(16.dp), tint = MaterialTheme.colorScheme.primary,
            )
            Spacer(Modifier.width(6.dp))
            Text(n.label, style = MaterialTheme.typography.labelMedium, maxLines = 1, overflow = TextOverflow.Ellipsis, modifier = Modifier.widthIn(max = 120.dp))
        }
    }
}

@Composable
private fun Stat(icon: ImageVector, label: String, value: String, sub: String?) {
    Column(horizontalAlignment = Alignment.CenterHorizontally) {
        Box(contentAlignment = Alignment.Center) {
            Icon(icon, null, tint = MaterialTheme.colorScheme.primary, modifier = Modifier.size(18.dp))
        }
        Text(label, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        Text(value, style = MaterialTheme.typography.titleSmall)
        if (sub != null) Text(sub, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
    }
}
