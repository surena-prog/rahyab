// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

package app.rahyab.android.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Info
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material3.Button
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import app.rahyab.android.R
import app.rahyab.android.data.Settings
import app.rahyab.android.data.SplitMode
import app.rahyab.android.ui.MainViewModel
import app.rahyab.android.ui.components.BackTopBar
import app.rahyab.android.ui.components.Pill
import app.rahyab.android.ui.theme.successColor
import kotlinx.coroutines.launch

@Composable
fun SplitScreen(vm: MainViewModel, settings: Settings, onBack: () -> Unit) {
    var mode by rememberSaveable { mutableStateOf(settings.split) }
    var rules by rememberSaveable { mutableStateOf(settings.customRules) }
    var probe by rememberSaveable { mutableStateOf("") }
    var verdict by rememberSaveable { mutableStateOf<String?>(null) }
    val scope = rememberCoroutineScope()

    // Prefill the editor with the Iran rules as a starting point.
    LaunchedEffect(Unit) {
        if (rules.isBlank()) rules = vm.defaultRules()
    }

    Scaffold(topBar = { BackTopBar(stringResource(R.string.split_title), onBack) }) { pad ->
        Column(
            Modifier.padding(pad).imePadding().verticalScroll(rememberScrollState()).padding(16.dp),
        ) {
            ModeCard(mode == SplitMode.NONE, stringResource(R.string.split_none), stringResource(R.string.split_none_desc)) { mode = SplitMode.NONE }
            ModeCard(mode == SplitMode.IR, stringResource(R.string.split_ir), stringResource(R.string.split_ir_desc)) { mode = SplitMode.IR }
            ModeCard(mode == SplitMode.CUSTOM, stringResource(R.string.split_custom), stringResource(R.string.split_custom_desc)) { mode = SplitMode.CUSTOM }

            if (mode == SplitMode.CUSTOM) {
                Spacer(Modifier.height(8.dp))
                Text(stringResource(R.string.split_rules), style = MaterialTheme.typography.titleSmall)
                Text(stringResource(R.string.split_rules_help), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                Spacer(Modifier.height(8.dp))
                CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
                    OutlinedTextField(
                        value = rules, onValueChange = { rules = it },
                        textStyle = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
                        modifier = Modifier.fillMaxWidth().heightIn(min = 180.dp, max = 360.dp),
                    )
                }
            }

            Spacer(Modifier.height(12.dp))
            Button(
                onClick = { vm.saveSplit(mode, if (mode == SplitMode.CUSTOM) rules else null) },
                modifier = Modifier.fillMaxWidth(),
            ) { Text(stringResource(R.string.split_save)) }

            Spacer(Modifier.height(24.dp))
            Text(stringResource(R.string.split_test), style = MaterialTheme.typography.titleSmall)
            Spacer(Modifier.height(8.dp))
            val runProbe = {
                scope.launch { verdict = vm.decide(mode, rules, probe) }
                Unit
            }
            CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
                OutlinedTextField(
                    value = probe, onValueChange = { probe = it; verdict = null }, singleLine = true,
                    placeholder = { Text(stringResource(R.string.split_test_hint)) },
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri, imeAction = ImeAction.Search),
                    keyboardActions = KeyboardActions(onSearch = { runProbe() }),
                    trailingIcon = { IconButton(onClick = runProbe, enabled = probe.isNotBlank()) { Icon(Icons.Rounded.Search, null) } },
                    modifier = Modifier.fillMaxWidth(),
                )
            }
            verdict?.let { v ->
                Spacer(Modifier.height(8.dp))
                val cs = MaterialTheme.colorScheme
                when (v) {
                    "direct" -> Pill(stringResource(R.string.split_result_direct), cs.tertiaryContainer, cs.onTertiaryContainer)
                    "block" -> Pill(stringResource(R.string.split_result_block), cs.errorContainer, cs.onErrorContainer)
                    else -> Pill(stringResource(R.string.split_result_proxy), successColor().copy(alpha = 0.18f), cs.onSurface)
                }
            }

            Spacer(Modifier.height(24.dp))
            Surface(color = MaterialTheme.colorScheme.surfaceContainerLow, shape = RoundedCornerShape(16.dp)) {
                Row(Modifier.padding(14.dp)) {
                    Icon(Icons.Rounded.Info, null, tint = MaterialTheme.colorScheme.primary)
                    Spacer(Modifier.width(10.dp))
                    Text(stringResource(R.string.split_tun_note), style = MaterialTheme.typography.bodySmall)
                }
            }
        }
    }
}

@Composable
private fun ModeCard(selected: Boolean, title: String, desc: String, onClick: () -> Unit) {
    val cs = MaterialTheme.colorScheme
    Surface(
        onClick = onClick,
        shape = RoundedCornerShape(20.dp),
        color = if (selected) cs.primaryContainer.copy(alpha = 0.55f) else cs.surfaceContainerLow,
        border = if (selected) BorderStroke(1.5.dp, cs.primary) else null,
        modifier = Modifier.fillMaxWidth().padding(vertical = 5.dp),
    ) {
        Row(Modifier.padding(12.dp), verticalAlignment = Alignment.CenterVertically) {
            RadioButton(selected = selected, onClick = onClick)
            Column(Modifier.padding(start = 4.dp)) {
                Text(title, style = MaterialTheme.typography.titleSmall)
                Text(desc, style = MaterialTheme.typography.bodySmall, color = cs.onSurfaceVariant)
            }
        }
    }
}
