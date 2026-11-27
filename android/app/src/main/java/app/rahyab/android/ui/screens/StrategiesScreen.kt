// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

package app.rahyab.android.ui.screens

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Bolt
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.Edit
import androidx.compose.material.icons.rounded.ExpandLess
import androidx.compose.material.icons.rounded.ExpandMore
import androidx.compose.material.icons.rounded.HighlightOff
import androidx.compose.material.icons.rounded.PlayArrow
import androidx.compose.material.icons.rounded.Radar
import androidx.compose.material.icons.rounded.Stop
import androidx.compose.material.icons.rounded.Verified
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import app.rahyab.android.R
import app.rahyab.android.data.Settings
import app.rahyab.android.ui.LiveStatus
import app.rahyab.android.ui.MainViewModel
import app.rahyab.android.ui.StrategyRow
import app.rahyab.android.ui.components.Pill
import app.rahyab.android.ui.theme.successColor
import app.rahyab.android.vpn.VpnState

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun StrategiesScreen(vm: MainViewModel, settings: Settings) {
    val rows by vm.rows.collectAsStateWithLifecycle()
    val skipped by vm.skipped.collectAsStateWithLifecycle()
    val scan by vm.scan.collectAsStateWithLifecycle()
    val vpn by vm.vpn.collectAsStateWithLifecycle()
    val best by vm.bestOrder.collectAsStateWithLifecycle()
    var filter by rememberSaveable { mutableStateOf("all") }
    var showSkipped by rememberSaveable { mutableStateOf(false) }
    var editCustom by remember { mutableStateOf(false) }

    val allowed = settings.protocol.transports.split(',')
    // Known-good first (by score), then catalog order.
    val ordered = remember(rows, best) {
        val rank = best.withIndex().associate { it.value to it.index }
        rows.sortedWith(compareBy { rank[it.info.id] ?: (1000 + rows.indexOf(it)) })
    }
    val visible = ordered.filter { filter == "all" || it.info.transport == filter }

    Column(Modifier.fillMaxSize()) {
        TopAppBar(
            title = { Text(stringResource(R.string.strategies_title)) },
            actions = {
                IconButton(onClick = { editCustom = true }) {
                    Icon(Icons.Rounded.Edit, stringResource(R.string.strategies_custom_title))
                }
            },
        )
        val allLabel = stringResource(R.string.filter_all)
        val chips = listOf("all" to allLabel, "masque-h3" to "H3", "masque-h2" to "H2", "wireguard" to "WireGuard")
        LazyColumn(contentPadding = PaddingValues(bottom = 24.dp)) {
            item { ScanCard(scan, vpn, vm) }
            item {
                LazyRow(
                    contentPadding = PaddingValues(horizontal = 16.dp),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    modifier = Modifier.padding(vertical = 8.dp),
                ) {
                    items(chips) { (k, label) ->
                        FilterChip(selected = filter == k, onClick = { filter = k }, label = { Text(label) })
                    }
                }
            }
            item {
                AutoRow(selected = settings.strategy == "auto") { vm.selectStrategy("auto") }
            }
            items(visible, key = { it.info.id }) { row ->
                StrategyItem(
                    row = row,
                    selected = settings.strategy == row.info.id,
                    enabledForProtocol = row.info.transport in allowed,
                    onSelect = { vm.selectStrategy(row.info.id) },
                    onTest = { vm.startScan(quick = false, ids = listOf(row.info.id)) },
                    canTest = !scan.running && !vpn.busy,
                )
            }
            if (skipped.isNotEmpty()) {
                item {
                    Row(
                        Modifier.fillMaxWidth().clickable { showSkipped = !showSkipped }.padding(horizontal = 20.dp, vertical = 14.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text(
                            "${stringResource(R.string.strategy_unsupported)} (${skipped.size})",
                            style = MaterialTheme.typography.labelLarge, color = MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.weight(1f),
                        )
                        Icon(if (showSkipped) Icons.Rounded.ExpandLess else Icons.Rounded.ExpandMore, null)
                    }
                }
                if (showSkipped) {
                    items(skipped.entries.toList(), key = { "skip-" + it.key }) { (id, why) ->
                        Column(Modifier.fillMaxWidth().padding(horizontal = 24.dp, vertical = 6.dp)) {
                            Text(id, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                            Text(why, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.outline)
                        }
                    }
                }
            }
        }
    }

    if (editCustom) {
        val current by vm.customStrategies.collectAsStateWithLifecycle()
        CustomStrategiesDialog(current, onDismiss = { editCustom = false }) {
            vm.saveCustomStrategies(it)
            editCustom = false
        }
    }
}

@Composable
private fun ScanCard(scan: app.rahyab.android.ui.ScanUi, vpn: VpnState, vm: MainViewModel) {
    Card(
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.5f)),
        shape = RoundedCornerShape(24.dp),
        modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 4.dp),
    ) {
        Column(Modifier.padding(18.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Icon(Icons.Rounded.Radar, null, tint = MaterialTheme.colorScheme.primary)
                Spacer(Modifier.width(10.dp))
                Text(
                    when {
                        scan.running -> stringResource(R.string.scan_running, minOf(scan.tested + 1, maxOf(scan.total, 1)), scan.total)
                        scan.finished && scan.okCount == 0 -> stringResource(R.string.scan_none_ok)
                        scan.finished -> stringResource(R.string.scan_done, scan.okCount)
                        else -> stringResource(R.string.scan_quick_desc)
                    },
                    style = MaterialTheme.typography.bodyMedium, modifier = Modifier.weight(1f),
                )
            }
            if (scan.running) {
                Spacer(Modifier.height(12.dp))
                if (scan.total > 0 && !scan.quick) {
                    LinearProgressIndicator(
                        progress = { scan.tested.toFloat() / scan.total },
                        modifier = Modifier.fillMaxWidth(),
                    )
                } else {
                    LinearProgressIndicator(Modifier.fillMaxWidth())
                }
                scan.current?.let {
                    Text(it, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.padding(top = 6.dp))
                }
            }
            if (vpn.busy && !scan.running) {
                Text(
                    stringResource(R.string.scan_disconnect_first), style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.padding(top = 8.dp),
                )
            }
            Spacer(Modifier.height(12.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                if (scan.running) {
                    OutlinedButton(onClick = vm::stopScan) {
                        Icon(Icons.Rounded.Stop, null, Modifier.size(18.dp)); Spacer(Modifier.width(6.dp))
                        Text(stringResource(R.string.scan_stop))
                    }
                } else {
                    Button(onClick = { vm.startScan(quick = true) }, enabled = !vpn.busy) {
                        Icon(Icons.Rounded.Bolt, null, Modifier.size(18.dp)); Spacer(Modifier.width(6.dp))
                        Text(stringResource(R.string.scan_quick))
                    }
                    OutlinedButton(onClick = { vm.startScan(quick = false) }, enabled = !vpn.busy) {
                        Text(stringResource(R.string.scan_full))
                    }
                }
            }
        }
    }
}

@Composable
private fun AutoRow(selected: Boolean, onClick: () -> Unit) {
    Row(
        Modifier.fillMaxWidth().clickable(onClick = onClick).padding(horizontal = 12.dp, vertical = 8.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        RadioButton(selected = selected, onClick = onClick)
        Column(Modifier.weight(1f)) {
            Text(stringResource(R.string.strategy_auto), style = MaterialTheme.typography.titleSmall)
            Text(stringResource(R.string.strategy_auto_desc), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
    }
}

@Composable
private fun StrategyItem(
    row: StrategyRow,
    selected: Boolean,
    enabledForProtocol: Boolean,
    onSelect: () -> Unit,
    onTest: () -> Unit,
    canTest: Boolean,
) {
    val cs = MaterialTheme.colorScheme
    val alpha = if (enabledForProtocol) 1f else 0.45f
    Row(
        Modifier
            .fillMaxWidth()
            .clickable(enabled = enabledForProtocol, onClick = onSelect)
            .padding(start = 12.dp, end = 8.dp, top = 6.dp, bottom = 6.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        RadioButton(selected = selected, onClick = onSelect, enabled = enabledForProtocol)
        Column(Modifier.weight(1f)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(
                    row.info.id, style = MaterialTheme.typography.titleSmall, color = cs.onSurface.copy(alpha = alpha),
                    maxLines = 1, overflow = TextOverflow.Ellipsis, modifier = Modifier.weight(1f, fill = false),
                )
                Spacer(Modifier.width(6.dp))
                Pill(transportLabel(row.info.transport), cs.surfaceContainerHighest, cs.onSurfaceVariant)
                if (row.info.custom) {
                    Spacer(Modifier.width(4.dp))
                    Pill(stringResource(R.string.strategy_custom), cs.tertiaryContainer, cs.onTertiaryContainer)
                }
            }
            // Catalog names are technical English; keep them LTR.
            CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
                Text(
                    row.info.name, style = MaterialTheme.typography.bodySmall, color = cs.onSurfaceVariant.copy(alpha = alpha),
                    maxLines = 1, overflow = TextOverflow.Ellipsis, modifier = Modifier.fillMaxWidth(),
                )
            }
            StatusLine(row)
        }
        IconButton(onClick = onTest, enabled = canTest && enabledForProtocol) {
            if (row.live?.status == LiveStatus.TESTING) {
                CircularProgressIndicator(Modifier.size(20.dp), strokeWidth = 2.dp)
            } else {
                Icon(Icons.Rounded.PlayArrow, stringResource(R.string.strategy_test))
            }
        }
    }
}

@Composable
private fun StatusLine(row: StrategyRow) {
    val cs = MaterialTheme.colorScheme
    val ok = successColor()
    val live = row.live
    val rec = row.record
    val (icon, color, label) = when {
        live?.status == LiveStatus.TESTING -> Triple(null, cs.primary, stringResource(R.string.strategy_testing))
        live?.status == LiveStatus.OK -> Triple(
            if (live.confirmed) Icons.Rounded.Verified else Icons.Rounded.CheckCircle, ok,
            stringResource(R.string.strategy_works, live.latencyMs ?: 0),
        )
        live?.status == LiveStatus.FAIL -> Triple(Icons.Rounded.HighlightOff, cs.error, stringResource(R.string.strategy_failed))
        rec != null && rec.ok > 0 && rec.ok >= rec.fail -> Triple(
            if (rec.confirmed) Icons.Rounded.Verified else Icons.Rounded.CheckCircle, ok,
            stringResource(R.string.strategy_works, rec.avgMs.toInt()),
        )
        rec != null && rec.fail > 0 -> Triple(Icons.Rounded.HighlightOff, cs.error, stringResource(R.string.strategy_failed))
        else -> Triple(null, cs.outline, stringResource(R.string.strategy_untested))
    }
    Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.padding(top = 2.dp)) {
        if (icon != null) {
            Icon(icon, null, tint = color, modifier = Modifier.size(14.dp))
            Spacer(Modifier.width(4.dp))
        }
        Text(label, style = MaterialTheme.typography.labelSmall, color = color)
        val confirmed = live?.confirmed == true || (live == null && rec?.confirmed == true)
        if (confirmed) {
            Text(" · " + stringResource(R.string.strategy_confirmed), style = MaterialTheme.typography.labelSmall, color = color)
        }
    }
}

fun transportLabel(t: String) = when (t) {
    "masque-h3" -> "H3"
    "masque-h2" -> "H2"
    "wireguard" -> "WG"
    else -> t
}

@Composable
private fun CustomStrategiesDialog(initial: String, onDismiss: () -> Unit, onSave: (String) -> Unit) {
    var value by remember { mutableStateOf(initial) }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(stringResource(R.string.strategies_custom_title)) },
        text = {
            Column {
                Text(stringResource(R.string.strategies_custom_hint), style = MaterialTheme.typography.bodySmall)
                Spacer(Modifier.height(8.dp))
                CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
                    OutlinedTextField(
                        value = value, onValueChange = { value = it },
                        textStyle = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
                        placeholder = { Text("my-h2 | H2 split | h2 | split:pos=1,midsld | ir", style = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace)) },
                        modifier = Modifier.fillMaxWidth().heightIn(min = 160.dp),
                    )
                }
            }
        },
        confirmButton = { TextButton(onClick = { onSave(value) }) { Text(stringResource(R.string.split_save)) } },
        dismissButton = { TextButton(onClick = onDismiss) { Text(stringResource(R.string.cancel)) } },
    )
}

