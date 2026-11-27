// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

package app.rahyab.android.ui

import androidx.annotation.StringRes
import androidx.compose.runtime.Composable
import androidx.compose.runtime.ReadOnlyComposable
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.res.stringResource
import androidx.core.os.ConfigurationCompat
import java.util.Locale

/** Text that is resolved in the UI, so it follows the in-app language. */
sealed interface UiText {
    data class Res(@StringRes val id: Int, val args: List<Any> = emptyList()) : UiText
    data class Raw(val text: String) : UiText

    @Composable
    fun resolve(): String = when (this) {
        is Res -> stringResource(id, *args.toTypedArray())
        is Raw -> text
    }
}

fun text(@StringRes id: Int, vararg args: Any): UiText = UiText.Res(id, args.toList())

@Composable
@ReadOnlyComposable
fun currentLocale(): Locale =
    ConfigurationCompat.getLocales(LocalConfiguration.current)[0] ?: Locale.getDefault()

/** "12.4 MB" with locale digits (Persian digits in Persian). */
fun formatBytes(bytes: Long, locale: Locale = Locale.getDefault()): String {
    val units = arrayOf("B", "KB", "MB", "GB", "TB")
    var v = bytes.toDouble()
    var u = 0
    while (v >= 1024 && u < units.size - 1) {
        v /= 1024; u++
    }
    return if (u == 0) String.format(locale, "%d %s", bytes, units[0])
    else String.format(locale, if (v >= 100) "%.0f %s" else "%.1f %s", v, units[u])
}

fun formatDuration(ms: Long, locale: Locale = Locale.getDefault()): String {
    val s = (ms / 1000).coerceAtLeast(0)
    return if (s >= 3600) String.format(locale, "%d:%02d:%02d", s / 3600, (s / 60) % 60, s % 60)
    else String.format(locale, "%02d:%02d", s / 60, s % 60)
}

fun formatNumber(n: Number, locale: Locale = Locale.getDefault()): String = String.format(locale, "%d", n.toLong())
