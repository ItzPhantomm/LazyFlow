package com.lazyflow.security.vpn

import android.content.Intent
import android.net.VpnService
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import androidx.core.content.ContextCompat
import com.lazyflow.security.MainActivity
import com.lazyflow.security.data.SecurityStore

/**
 * Quick Settings Tile for instant one-tap toggling of LazyFlow's Local DNS Shield.
 */
class LazyFlowTileService : TileService() {
    override fun onStartListening() {
        super.onStartListening()
        refreshTile()
    }

    override fun onClick() {
        super.onClick()
        val store = SecurityStore(applicationContext)
        if (LocalDnsShieldService.isRunning.get()) {
            store.setDnsShieldDesired(false)
            startService(Intent(applicationContext, LocalDnsShieldService::class.java).apply {
                action = LocalDnsShieldService.ACTION_STOP
            })
        } else {
            val prepare = VpnService.prepare(applicationContext)
            if (prepare != null) {
                // First-time VPN consent requires opening the app UI.
                val launch = Intent(applicationContext, MainActivity::class.java).apply {
                    addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                }
                if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                    val pi = android.app.PendingIntent.getActivity(
                        applicationContext,
                        401,
                        launch,
                        android.app.PendingIntent.FLAG_IMMUTABLE or android.app.PendingIntent.FLAG_UPDATE_CURRENT
                    )
                    startActivityAndCollapse(pi)
                } else {
                    @Suppress("DEPRECATION")
                    startActivityAndCollapse(launch)
                }
                return
            }
            store.setDnsShieldDesired(true)
            ContextCompat.startForegroundService(
                applicationContext,
                Intent(applicationContext, LocalDnsShieldService::class.java)
            )
        }
        refreshTile()
    }

    private fun refreshTile() {
        val tile = qsTile ?: return
        val active = LocalDnsShieldService.isRunning.get()
        tile.state = if (active) Tile.STATE_ACTIVE else Tile.STATE_INACTIVE
        tile.label = if (active) "LazyFlow On" else "LazyFlow DNS"
        tile.updateTile()
    }
}
