package io.unom.punktfunk.kit.cast

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.util.Log

private const val TAG = "pf-cast-net"

/**
 * Tracks the active local non-VPN network (Wi-Fi or Ethernet) so Cast V2 TLS and Cast RTP/RTCP
 * sockets can bind directly to the LAN via `android_setsocknetwork` while the Punktfunk QUIC
 * session remains routed over a VPN such as Tailscale or WireGuard.
 */
class CastNetwork private constructor(context: Context) {
    private val cm = context.applicationContext.getSystemService(ConnectivityManager::class.java)
    private val networks = LinkedHashSet<Network>()

    /** Android `Network.getNetworkHandle()` for the active local non-VPN link, or `0L` if none. */
    val netHandle: Long
        get() {
            synchronized(networks) {
                networks.lastOrNull()?.let { return it.networkHandle }
            }
            // Fallback query if the callback has not fired yet.
            val active = runCatching { cm?.activeNetwork }.getOrNull() ?: return 0L
            val caps = runCatching { cm?.getNetworkCapabilities(active) }.getOrNull() ?: return 0L
            val local = caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN) &&
                (
                    caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) ||
                        caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)
                    )
            return if (local) active.networkHandle else 0L
        }

    private fun newCallback() = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) {
            synchronized(networks) { networks.add(network) }
        }

        override fun onLost(network: Network) {
            synchronized(networks) { networks.remove(network) }
        }
    }

    private val wifiCallback = newCallback()
    private val ethernetCallback = newCallback()

    init {
        val wifiRequest = NetworkRequest.Builder()
            .addTransportType(NetworkCapabilities.TRANSPORT_WIFI)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()
        val ethernetRequest = NetworkRequest.Builder()
            .addTransportType(NetworkCapabilities.TRANSPORT_ETHERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()
        runCatching { cm?.registerNetworkCallback(wifiRequest, wifiCallback) }
            .onFailure { Log.w(TAG, "local non-VPN Wi-Fi watch unavailable", it) }
        runCatching { cm?.registerNetworkCallback(ethernetRequest, ethernetCallback) }
            .onFailure { Log.w(TAG, "local non-VPN Ethernet watch unavailable", it) }
    }

    companion object {
        @Volatile
        private var instance: CastNetwork? = null

        fun shared(context: Context): CastNetwork =
            instance ?: synchronized(this) {
                instance ?: CastNetwork(context).also { instance = it }
            }
    }
}
