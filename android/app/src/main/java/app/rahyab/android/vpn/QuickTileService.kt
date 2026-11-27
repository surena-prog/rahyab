// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

package app.rahyab.android.vpn

import android.app.PendingIntent
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import app.rahyab.android.R
import app.rahyab.android.ui.MainActivity
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch

class QuickTileService : TileService() {
    private var job: Job? = null

    override fun onStartListening() {
        super.onStartListening()
        job = CoroutineScope(Dispatchers.Main).launch {
            RahyabVpnService.state.collect { render(it) }
        }
    }

    override fun onStopListening() {
        job?.cancel()
        job = null
        super.onStopListening()
    }

    private fun render(s: VpnState) {
        val tile = qsTile ?: return
        tile.state = when (s) {
            is VpnState.Connected -> Tile.STATE_ACTIVE
            is VpnState.Working -> Tile.STATE_ACTIVE
            else -> Tile.STATE_INACTIVE
        }
        tile.label = getString(R.string.tile_label)
        if (Build.VERSION.SDK_INT >= 29) {
            tile.subtitle = when (s) {
                is VpnState.Connected -> s.strategy
                is VpnState.Working -> getString(R.string.state_connecting)
                else -> getString(R.string.state_disconnected)
            }
        }
        tile.updateTile()
    }

    override fun onClick() {
        super.onClick()
        if (RahyabVpnService.state.value.busy) {
            RahyabVpnService.stop(this)
            return
        }
        if (VpnService.prepare(this) == null) {
            runCatching { RahyabVpnService.start(this) }.onFailure { openApp() }
        } else {
            openApp() // needs the VPN consent dialog
        }
    }

    private fun openApp() {
        val i = Intent(this, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        if (Build.VERSION.SDK_INT >= 34) {
            startActivityAndCollapse(PendingIntent.getActivity(this, 0, i, PendingIntent.FLAG_IMMUTABLE))
        } else {
            @Suppress("DEPRECATION", "StartActivityAndCollapseDeprecated")
            startActivityAndCollapse(i)
        }
    }
}
