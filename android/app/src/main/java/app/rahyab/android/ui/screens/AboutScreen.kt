// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

package app.rahyab.android.ui.screens

import android.content.ActivityNotFoundException
import android.content.Intent
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.OpenInNew
import androidx.compose.material.icons.rounded.Code
import androidx.compose.material.icons.rounded.Gavel
import androidx.compose.material.icons.automirrored.rounded.LibraryBooks
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import androidx.core.net.toUri
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import app.rahyab.android.BuildConfig
import app.rahyab.android.R
import app.rahyab.android.ui.MainViewModel
import app.rahyab.android.ui.components.BackTopBar
import app.rahyab.android.ui.components.Group
import app.rahyab.android.ui.components.KhatamMark
import app.rahyab.android.ui.components.SettingRow
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/** Bundled by the copyLegalAssets Gradle task from the repository root. */
private enum class LegalDoc(val asset: String) {
    LICENSE("licenses/LICENSE"),
    THIRD_PARTY("licenses/THIRD_PARTY_LICENSES.txt"),
}

@Composable
fun AboutScreen(vm: MainViewModel, onBack: () -> Unit) {
    val core by vm.coreVersion.collectAsStateWithLifecycle()
    val context = LocalContext.current
    var open by rememberSaveable { mutableStateOf<LegalDoc?>(null) }

    Scaffold(topBar = { BackTopBar(stringResource(R.string.about_title), onBack) }) { pad ->
        Column(
            Modifier.padding(pad).verticalScroll(rememberScrollState()).padding(horizontal = 16.dp, vertical = 24.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            KhatamMark(size = 88.dp)
            Spacer(Modifier.height(16.dp))
            Text(stringResource(R.string.app_name), style = MaterialTheme.typography.headlineMedium)
            Text(stringResource(R.string.app_tagline), color = MaterialTheme.colorScheme.onSurfaceVariant)
            Spacer(Modifier.height(8.dp))
            Text(
                stringResource(R.string.about_version, BuildConfig.VERSION_NAME, core),
                style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.outline,
            )
            Spacer(Modifier.height(24.dp))
            Text(
                stringResource(R.string.about_body), style = MaterialTheme.typography.bodyLarge,
                textAlign = TextAlign.Center, modifier = Modifier.padding(horizontal = 8.dp),
            )
            Spacer(Modifier.height(24.dp))

            // GPL-3.0 §0/§5(d) "Appropriate Legal Notices": copyright, no warranty, how to view the license.
            Surface(
                shape = RoundedCornerShape(20.dp),
                color = MaterialTheme.colorScheme.surfaceContainerLow,
                modifier = Modifier.fillMaxWidth(),
            ) {
                Column(Modifier.padding(16.dp)) {
                    Text(stringResource(R.string.about_copyright), style = MaterialTheme.typography.titleSmall)
                    Spacer(Modifier.height(6.dp))
                    Text(
                        stringResource(R.string.about_gpl_notice),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
            Spacer(Modifier.height(12.dp))
            Group {
                if (BuildConfig.SOURCE_URL.isNotEmpty()) {
                    SettingRow(
                        stringResource(R.string.about_source), BuildConfig.SOURCE_URL, Icons.Rounded.Code,
                        onClick = {
                            try {
                                context.startActivity(Intent(Intent.ACTION_VIEW, BuildConfig.SOURCE_URL.toUri()))
                            } catch (_: ActivityNotFoundException) {
                            }
                        },
                        trailing = { Icon(Icons.AutoMirrored.Rounded.OpenInNew, null) },
                    )
                }
                SettingRow(
                    stringResource(R.string.about_license), "GNU GPL v3.0", Icons.Rounded.Gavel,
                    onClick = { open = LegalDoc.LICENSE },
                )
                SettingRow(
                    stringResource(R.string.about_third_party), stringResource(R.string.about_third_party_desc),
                    Icons.AutoMirrored.Rounded.LibraryBooks, onClick = { open = LegalDoc.THIRD_PARTY },
                )
            }
            Spacer(Modifier.height(12.dp))
            Text(
                stringResource(R.string.about_not_affiliated),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.outline,
                textAlign = TextAlign.Center,
                modifier = Modifier.padding(horizontal = 8.dp),
            )
        }
    }

    open?.let { doc ->
        LegalTextDialog(
            title = stringResource(if (doc == LegalDoc.LICENSE) R.string.about_license else R.string.about_third_party),
            asset = doc.asset,
            onDismiss = { open = null },
        )
    }
}

/** Full-screen viewer for a bundled plain-text legal document (always LTR, monospace). */
@Composable
private fun LegalTextDialog(title: String, asset: String, onDismiss: () -> Unit) {
    val context = LocalContext.current
    val paragraphs by produceState<List<String>?>(null, asset) {
        value = withContext(Dispatchers.IO) {
            runCatching { context.assets.open(asset).bufferedReader().use { it.readText() } }
                .getOrDefault("")
                .split(Regex("\n\\s*\n"))
        }
    }
    Dialog(onDismissRequest = onDismiss, properties = DialogProperties(usePlatformDefaultWidth = false)) {
        Scaffold(topBar = { BackTopBar(title, onDismiss) }) { pad ->
            val list = paragraphs
            if (list == null) {
                Column(Modifier.fillMaxSize().padding(pad), horizontalAlignment = Alignment.CenterHorizontally) {
                    Spacer(Modifier.height(48.dp))
                    CircularProgressIndicator()
                }
            } else {
                CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
                    SelectionContainer {
                        LazyColumn(
                            Modifier.fillMaxSize().padding(pad),
                            contentPadding = PaddingValues(16.dp),
                        ) {
                            items(list) { p ->
                                Text(
                                    p.trimEnd(),
                                    style = MaterialTheme.typography.bodySmall,
                                    fontFamily = FontFamily.Monospace,
                                    modifier = Modifier.padding(bottom = 12.dp),
                                )
                            }
                        }
                    }
                }
            }
        }
    }
}
