// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

package app.rahyab.android.ui.screens

import android.content.Intent
import androidx.core.net.toUri
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Cable
import androidx.compose.material.icons.rounded.Radar
import androidx.compose.material.icons.rounded.RocketLaunch
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import app.rahyab.android.R
import app.rahyab.android.ui.MainViewModel
import app.rahyab.android.ui.RegUi
import app.rahyab.android.ui.components.IconBadge
import app.rahyab.android.ui.components.KhatamMark

@Composable
fun OnboardingScreen(vm: MainViewModel) {
    val reg by vm.registration.collectAsStateWithLifecycle()
    val context = LocalContext.current
    Surface(Modifier.fillMaxSize(), color = MaterialTheme.colorScheme.background) {
        Column(
            Modifier.fillMaxSize().statusBarsPadding().navigationBarsPadding().verticalScroll(rememberScrollState()).padding(24.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.End) {
                TextButton(onClick = { vm.setLanguage("fa") }) { Text("فارسی") }
                TextButton(onClick = { vm.setLanguage("en") }) { Text("English") }
            }
            Spacer(Modifier.height(24.dp))
            Box(contentAlignment = Alignment.Center) {
                KhatamMark(size = 120.dp)
            }
            Spacer(Modifier.height(24.dp))
            Text(stringResource(R.string.onb_title), style = MaterialTheme.typography.headlineMedium, textAlign = TextAlign.Center)
            Spacer(Modifier.height(12.dp))
            Text(
                stringResource(R.string.onb_body), style = MaterialTheme.typography.bodyLarge, textAlign = TextAlign.Center,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Spacer(Modifier.height(24.dp))
            Point(Icons.Rounded.RocketLaunch, stringResource(R.string.onb_point1))
            Point(Icons.Rounded.Radar, stringResource(R.string.onb_point2))
            Point(Icons.Rounded.Cable, stringResource(R.string.onb_point3))
            Spacer(Modifier.height(28.dp))
            Text(stringResource(R.string.onb_tos), style = MaterialTheme.typography.bodySmall, textAlign = TextAlign.Center, color = MaterialTheme.colorScheme.onSurfaceVariant)
            TextButton(onClick = {
                context.startActivity(Intent(Intent.ACTION_VIEW, "https://www.cloudflare.com/application/terms/".toUri()))
            }) { Text(stringResource(R.string.onb_tos_link)) }
            Spacer(Modifier.height(8.dp))
            when (val r = reg) {
                RegUi.Busy -> Row(verticalAlignment = Alignment.CenterVertically) {
                    CircularProgressIndicator(Modifier.size(22.dp), strokeWidth = 2.5.dp)
                    Spacer(Modifier.width(12.dp))
                    Text(stringResource(R.string.onb_registering))
                }
                is RegUi.Error -> {
                    Text(stringResource(R.string.onb_register_failed, r.message), color = MaterialTheme.colorScheme.error, textAlign = TextAlign.Center)
                    Spacer(Modifier.height(12.dp))
                    Button(onClick = vm::acceptAndRegister, modifier = Modifier.fillMaxWidth().height(52.dp)) { Text(stringResource(R.string.onb_retry)) }
                }
                RegUi.Idle -> Button(onClick = vm::acceptAndRegister, modifier = Modifier.fillMaxWidth().height(52.dp)) {
                    Text(stringResource(R.string.onb_accept))
                }
            }
        }
    }
}

@Composable
private fun Point(icon: ImageVector, text: String) {
    Row(Modifier.fillMaxWidth().padding(vertical = 6.dp), verticalAlignment = Alignment.CenterVertically) {
        IconBadge(icon)
        Spacer(Modifier.width(14.dp))
        Text(text, style = MaterialTheme.typography.bodyLarge)
    }
}
