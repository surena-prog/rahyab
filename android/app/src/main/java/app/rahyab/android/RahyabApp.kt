// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

package app.rahyab.android

import android.app.Application
import android.app.NotificationChannel
import android.app.NotificationManager
import android.os.Build
import androidx.appcompat.app.AppCompatDelegate
import app.rahyab.android.core.CoreHolder
import app.rahyab.android.data.SettingsStore
import app.rahyab.android.data.ThemeMode
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking

class RahyabApp : Application() {
    lateinit var settings: SettingsStore
        private set

    override fun onCreate() {
        super.onCreate()
        instance = this
        settings = SettingsStore(this)
        CoreHolder.init(this)
        // Apply the stored theme before the first activity draws (tiny file).
        val theme = runBlocking { settings.flow.first().theme }
        AppCompatDelegate.setDefaultNightMode(theme.nightMode())
        if (Build.VERSION.SDK_INT >= 26) {
            val nm = getSystemService(NotificationManager::class.java)
            nm.createNotificationChannel(
                NotificationChannel(CHANNEL_VPN, getString(R.string.notif_channel), NotificationManager.IMPORTANCE_LOW).apply {
                    setShowBadge(false)
                }
            )
        }
    }

    companion object {
        const val CHANNEL_VPN = "vpn"
        lateinit var instance: RahyabApp
            private set
    }
}

fun ThemeMode.nightMode() = when (this) {
    ThemeMode.SYSTEM -> AppCompatDelegate.MODE_NIGHT_FOLLOW_SYSTEM
    ThemeMode.LIGHT -> AppCompatDelegate.MODE_NIGHT_NO
    ThemeMode.DARK -> AppCompatDelegate.MODE_NIGHT_YES
}
