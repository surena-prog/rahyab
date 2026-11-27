// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

package app.rahyab.android.core

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.wifi.WifiInfo
import android.os.Build
import android.telephony.TelephonyManager
import java.security.MessageDigest

/**
 * Identifies the current network so scan results are remembered per network
 * (each Iranian carrier filters differently).
 */
data class NetworkInfo(val id: String, val kind: Kind, val label: String) {
    enum class Kind { WIFI, CELL, ETHERNET, OTHER, NONE }

    companion object {
        /** Known Iranian carriers by MCC-MNC. */
        private val carriers = mapOf(
            "43211" to "همراه اول · MCI",
            "43235" to "ایرانسل · Irancell",
            "43220" to "رایتل · RighTel",
            "43232" to "تالیا · Taliya",
            "43214" to "کیش · TKC",
            "43219" to "اسپادان · MTCE",
        )

        fun current(context: Context): NetworkInfo {
            val cm = context.getSystemService(ConnectivityManager::class.java)
            // Our own VPN may be the active network: look at the underlying one.
            @Suppress("DEPRECATION")
            val net = cm.activeNetwork?.takeUnless { cm.getNetworkCapabilities(it)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true }
                ?: cm.allNetworks.firstOrNull {
                    val c = cm.getNetworkCapabilities(it)
                    c != null && !c.hasTransport(NetworkCapabilities.TRANSPORT_VPN) &&
                        c.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                }
            return of(context, net)
        }

        fun of(context: Context, net: Network?): NetworkInfo {
            val cm = context.getSystemService(ConnectivityManager::class.java)
            val caps = net?.let { cm.getNetworkCapabilities(it) } ?: return NetworkInfo("default", Kind.NONE, "—")
            return when {
                caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> {
                    // The SSID needs location permission; without it all Wi-Fi share one id.
                    val ssid = if (Build.VERSION.SDK_INT >= 29) {
                        (caps.transportInfo as? WifiInfo)?.ssid?.trim('"')?.takeIf { it.isNotEmpty() && it != "<unknown ssid>" }
                    } else null
                    NetworkInfo(if (ssid != null) "wifi:" + hash(ssid) else "wifi", Kind.WIFI, ssid ?: "Wi-Fi")
                }
                caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> {
                    val tm = context.getSystemService(TelephonyManager::class.java)
                    val op = tm?.networkOperator.orEmpty()
                    val name = carriers[op] ?: tm?.networkOperatorName?.takeIf { it.isNotBlank() } ?: "Mobile"
                    NetworkInfo(if (op.isNotEmpty()) "cell:$op" else "cell", Kind.CELL, name)
                }
                caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> NetworkInfo("ethernet", Kind.ETHERNET, "Ethernet")
                else -> NetworkInfo("other", Kind.OTHER, "—")
            }
        }

        private fun hash(s: String): String =
            MessageDigest.getInstance("SHA-256").digest(s.toByteArray()).take(6).joinToString("") { "%02x".format(it) }
    }
}
