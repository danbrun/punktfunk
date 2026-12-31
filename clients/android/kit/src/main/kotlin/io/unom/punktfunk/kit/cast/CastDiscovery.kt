package io.unom.punktfunk.kit.cast

import android.content.Context
import android.net.wifi.WifiManager
import android.os.Handler
import android.os.Looper
import android.util.Log
import io.unom.punktfunk.kit.NativeBridge
import io.unom.punktfunk.kit.nameOrder
import org.json.JSONArray
import org.json.JSONObject

private const val TAG = "pf-cast-mdns"
private const val PREFS_MANUAL = "punktfunk_cast_manual"
private const val KEY_LIST = "targets"

/**
 * Browses `_googlecast._tcp` via the shared native `mdns-sd` daemon while the Cast picker sheet
 * is open, and persists manually added Cast receiver IP addresses for networks that block mDNS.
 */
class CastDiscovery private constructor(context: Context) {
    private val appCtx = context.applicationContext
    private val handler = Handler(Looper.getMainLooper())
    private val listeners = mutableListOf<(List<CastTarget>) -> Unit>()

    private var multicastLock: WifiManager.MulticastLock? = null
    private var nativeHandle = 0L
    private var running = false
    private var last: List<CastTarget> = emptyList()

    private val poll = object : Runnable {
        override fun run() {
            if (!running) return
            val merged = mergedSnapshot()
            if (merged != last) {
                last = merged
                listeners.toList().forEach { it(merged) }
            }
            handler.postDelayed(this, POLL_MS)
        }
    }

    /** Subscribe to live Cast receivers while the picker UI is visible. Main thread. */
    fun addListener(listener: (List<CastTarget>) -> Unit) {
        if (listeners.any { it === listener }) return
        listeners += listener
        if (listeners.size == 1) start()
        listener(mergedSnapshot().also { last = it })
    }

    /** Unsubscribe; stops the browse immediately when the last picker closes. Main thread. */
    fun removeListener(listener: (List<CastTarget>) -> Unit) {
        listeners.removeAll { it === listener }
        if (listeners.isEmpty()) stop()
    }

    /** Re-issue a PTR query for `_googlecast._tcp`. */
    fun rescan() {
        val h = nativeHandle
        if (!running || h == 0L) {
            stop()
            if (listeners.isNotEmpty()) start()
            return
        }
        runCatching { NativeBridge.nativeCastDiscoveryRescan(h) }
            .onFailure { Log.w(TAG, "nativeCastDiscoveryRescan threw", it) }
    }

    /** Save a manually typed Cast receiver IP address (`port` defaults to `8009`) and return it. */
    fun addManual(rawAddress: String, displayName: String): CastTarget? {
        val trimmed = rawAddress.trim()
        if (trimmed.isEmpty()) return null
        val (host, port) = parseHostPort(trimmed) ?: return null
        val label = displayName.trim().ifEmpty { host }
        val target = CastTarget(
            id = "manual:$host:$port",
            name = label,
            model = "$host:$port",
            host = host,
            port = port,
            caps = 1,
            manual = true,
        )
        val updated = (manualTargets().filterNot { it.host.equals(host, ignoreCase = true) && it.port == port } + target)
            .takeLast(MAX_MANUAL)
        saveManual(updated)
        publishNow()
        return target
    }

    /** Remove a saved manual Cast target by id. */
    fun removeManual(id: String) {
        saveManual(manualTargets().filterNot { it.id == id })
        publishNow()
    }

    fun manualTargets(): List<CastTarget> {
        val raw = appCtx.getSharedPreferences(PREFS_MANUAL, Context.MODE_PRIVATE)
            .getString(KEY_LIST, null) ?: return emptyList()
        val arr = runCatching { JSONArray(raw) }.getOrNull() ?: return emptyList()
        return buildList {
            for (i in 0 until arr.length()) {
                val o = arr.optJSONObject(i) ?: continue
                val host = o.optString("host", "").trim()
                val port = o.optInt("port", 8009)
                if (host.isEmpty() || port !in 1..65535) continue
                val name = o.optString("name", "").ifBlank { host }
                add(
                    CastTarget(
                        id = o.optString("id", "manual:$host:$port"),
                        name = name,
                        model = "$host:$port",
                        host = host,
                        port = port,
                        caps = 1,
                        manual = true,
                    ),
                )
            }
        }
    }

    private fun saveManual(list: List<CastTarget>) {
        val arr = JSONArray()
        for (t in list) {
            arr.put(
                JSONObject()
                    .put("id", t.id)
                    .put("name", t.name)
                    .put("host", t.host)
                    .put("port", t.port),
            )
        }
        appCtx.getSharedPreferences(PREFS_MANUAL, Context.MODE_PRIVATE)
            .edit()
            .putString(KEY_LIST, arr.toString())
            .apply()
    }

    private fun publishNow() {
        val merged = mergedSnapshot()
        last = merged
        listeners.toList().forEach { it(merged) }
    }

    private fun start() {
        if (running) return
        acquireMulticastLock()
        val h = runCatching { NativeBridge.nativeCastDiscoveryStart() }
            .onFailure { Log.w(TAG, "nativeCastDiscoveryStart threw", it) }
            .getOrDefault(0L)
        if (h == 0L) {
            releaseMulticastLock()
            return
        }
        nativeHandle = h
        running = true
        handler.post(poll)
    }

    private fun stop() {
        if (!running && nativeHandle == 0L) return
        running = false
        handler.removeCallbacks(poll)
        val h = nativeHandle
        nativeHandle = 0L
        if (h != 0L) {
            runCatching { NativeBridge.nativeCastDiscoveryStop(h) }
                .onFailure { Log.w(TAG, "nativeCastDiscoveryStop threw", it) }
        }
        releaseMulticastLock()
    }

    private fun mergedSnapshot(): List<CastTarget> {
        val discovered = discoveredSnapshot()
        val discoveredAddrs = discovered.map { "${it.host.lowercase()}:${it.port}" }.toSet()
        val manual = manualTargets().filterNot { "${it.host.lowercase()}:${it.port}" in discoveredAddrs }
        return (discovered + manual).sortedWith(nameOrder { it.name })
    }

    private fun discoveredSnapshot(): List<CastTarget> {
        val h = nativeHandle
        if (h == 0L) return emptyList()
        val blob = runCatching { NativeBridge.nativeCastDiscoveryPoll(h) }
            .onFailure { Log.w(TAG, "nativeCastDiscoveryPoll threw", it) }
            .getOrNull() ?: ""
        if (blob.isEmpty()) return emptyList()
        return blob.split('\n')
            .filter { it.isNotBlank() }
            .mapNotNull(::parseCastRecord)
            .associateBy { it.id }
            .values
            .toList()
    }

    private fun acquireMulticastLock() {
        val wifi = appCtx.getSystemService(Context.WIFI_SERVICE) as? WifiManager ?: return
        multicastLock = wifi.createMulticastLock("punktfunk-cast-mdns").apply {
            setReferenceCounted(true)
            runCatching { acquire() }
        }
    }

    private fun releaseMulticastLock() {
        multicastLock?.takeIf { it.isHeld }?.let { runCatching { it.release() } }
        multicastLock = null
    }

    companion object {
        private const val POLL_MS = 1000L
        private const val MAX_MANUAL = 12

        @Volatile
        private var instance: CastDiscovery? = null

        fun shared(context: Context): CastDiscovery =
            instance ?: synchronized(this) {
                instance ?: CastDiscovery(context).also { instance = it }
            }

        fun parseHostPort(input: String): Pair<String, Int>? {
            val s = input.trim()
            if (s.isEmpty() || s.any { it.isWhitespace() }) return null
            if (s.startsWith("[")) {
                val close = s.indexOf(']')
                if (close <= 1) return null
                val host = s.substring(1, close)
                val rest = s.substring(close + 1)
                if (rest.isEmpty()) return host to 8009
                if (!rest.startsWith(":")) return null
                val port = rest.substring(1).toIntOrNull()?.takeIf { it in 1..65535 } ?: return null
                return host to port
            }
            val firstColon = s.indexOf(':')
            val lastColon = s.lastIndexOf(':')
            if (firstColon > 0 && firstColon == lastColon) {
                val host = s.substring(0, firstColon)
                val port = s.substring(firstColon + 1).toIntOrNull()?.takeIf { it in 1..65535 } ?: return null
                return host to port
            }
            return s to 8009
        }
    }
}
