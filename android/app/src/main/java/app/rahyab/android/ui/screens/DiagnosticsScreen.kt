// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

package app.rahyab.android.ui.screens

import android.content.Intent
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.HighlightOff
import androidx.compose.material.icons.rounded.Lightbulb
import androidx.compose.material.icons.rounded.MonitorHeart
import androidx.compose.material.icons.rounded.Share
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import app.rahyab.android.R
import app.rahyab.android.core.Check
import app.rahyab.android.ui.DiagUi
import app.rahyab.android.ui.MainViewModel
import app.rahyab.android.ui.components.BackTopBar
import app.rahyab.android.ui.components.Pill
import app.rahyab.android.ui.currentLocale
import app.rahyab.android.ui.theme.successColor

@Composable
fun DiagnosticsScreen(vm: MainViewModel, onBack: () -> Unit) {
    val diag by vm.diag.collectAsStateWithLifecycle()
    val context = LocalContext.current
    val locale = currentLocale()

    Scaffold(topBar = {
        BackTopBar(stringResource(R.string.diag_title), onBack) {
            val d = diag
            if (d is DiagUi.Done) {
                IconButton(onClick = {
                    val send = Intent(Intent.ACTION_SEND).setType("text/plain")
                        .putExtra(Intent.EXTRA_SUBJECT, "Rahyab network report")
                        .putExtra(Intent.EXTRA_TEXT, d.report.json)
                    context.startActivity(Intent.createChooser(send, null))
                }) { Icon(Icons.Rounded.Share, stringResource(R.string.diag_share)) }
            }
        }
    }) { pad ->
        Column(Modifier.padding(pad).verticalScroll(rememberScrollState()).padding(16.dp)) {
            Text(stringResource(R.string.diag_intro), style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
            Spacer(Modifier.height(12.dp))
            Button(onClick = vm::runDiagnostics, enabled = diag != DiagUi.Running, modifier = Modifier.fillMaxWidth()) {
                Icon(Icons.Rounded.MonitorHeart, null, Modifier.size(18.dp)); Spacer(Modifier.width(8.dp))
                Text(stringResource(if (diag == DiagUi.Running) R.string.diag_running else R.string.diag_run))
            }
            if (diag == DiagUi.Running) {
                Spacer(Modifier.height(12.dp)); LinearProgressIndicator(Modifier.fillMaxWidth())
            }
            when (val d = diag) {
                is DiagUi.Error -> Text(d.message, color = MaterialTheme.colorScheme.error, modifier = Modifier.padding(top = 12.dp))
                is DiagUi.Done -> {
                    Spacer(Modifier.height(16.dp))
                    Card(
                        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.tertiaryContainer.copy(alpha = 0.6f)),
                        shape = RoundedCornerShape(20.dp),
                    ) {
                        Column(Modifier.padding(16.dp)) {
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Icon(Icons.Rounded.Lightbulb, null, tint = MaterialTheme.colorScheme.tertiary)
                                Spacer(Modifier.width(8.dp))
                                Text(stringResource(R.string.diag_summary), style = MaterialTheme.typography.titleSmall)
                            }
                            Spacer(Modifier.height(6.dp))
                            // The core writes the summary in English; keep it LTR.
                            CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
                                Column {
                                    d.report.summary.forEach {
                                        Text("• $it", style = MaterialTheme.typography.bodyMedium, modifier = Modifier.padding(vertical = 2.dp))
                                    }
                                }
                            }
                        }
                    }
                    Spacer(Modifier.height(16.dp))
                    Text(stringResource(R.string.diag_checks), style = MaterialTheme.typography.titleSmall)
                    Spacer(Modifier.height(6.dp))
                    d.report.checks.forEach { CheckRow(it, locale) }
                }
                else -> {}
            }
        }
    }
}

@Composable
private fun CheckRow(c: Check, locale: java.util.Locale) {
    val cs = MaterialTheme.colorScheme
    val ok = successColor()
    Row(Modifier.fillMaxWidth().padding(vertical = 8.dp), verticalAlignment = Alignment.CenterVertically) {
        Icon(if (c.ok) Icons.Rounded.CheckCircle else Icons.Rounded.HighlightOff, null, tint = if (c.ok) ok else cs.error)
        Spacer(Modifier.width(12.dp))
        Column(Modifier.weight(1f)) {
            Text(checkName(c.name), style = MaterialTheme.typography.bodyLarge)
            CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
                Text(
                    c.target + if (!c.ok && c.detail.isNotEmpty()) "\n" + c.detail else "",
                    style = MaterialTheme.typography.bodySmall, color = cs.onSurfaceVariant, maxLines = 3, overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.fillMaxWidth(),
                )
            }
        }
        Spacer(Modifier.width(8.dp))
        Column(horizontalAlignment = Alignment.End) {
            Pill(
                if (c.ok) stringResource(R.string.diag_ok) else (c.verdict.ifEmpty { stringResource(R.string.diag_fail) }),
                if (c.ok) ok.copy(alpha = 0.16f) else cs.errorContainer, if (c.ok) cs.onSurface else cs.onErrorContainer,
            )
            if (c.ok && c.ms > 0) Text(String.format(locale, "%d ms", c.ms), style = MaterialTheme.typography.labelSmall, color = cs.onSurfaceVariant)
        }
    }
}

@Composable
private fun checkName(n: String) = when (n) {
    "dns" -> stringResource(R.string.check_dns)
    "tls_api" -> stringResource(R.string.check_tls_api)
    "tls_masque_h2" -> stringResource(R.string.check_tls_masque_h2)
    "quic" -> stringResource(R.string.check_quic)
    "wireguard" -> stringResource(R.string.check_wireguard)
    else -> n
}
