package io.unom.punktfunk.kit.cast

import org.json.JSONException
import org.json.JSONObject

/** Field separator used by `nativeCastDiscoveryPoll` (ASCII Unit Separator). */
private const val FIELD_SEP = '\u001F'

/** One Chromecast or Google TV receiver selected or discovered on the local network. */
data class CastTarget(
    val id: String,
    val name: String,
    val model: String = "",
    val host: String,
    val port: Int = 8009,
    val caps: Int = 1,
    val manual: Boolean = false,
)

/** Negotiated receiver capabilities and parked handle returned by `nativeCastOpenSession`. */
data class CastOpenedSession(
    val castHandle: Long,
    val width: Int,
    val height: Int,
    val hz: Int,
    val refreshMilliHz: Int,
    val codecBits: Int,
    val selectedCodec: Int,
    val maxBitrateBps: Long,
    val maxPixelsPerSec: Long,
)

/** Outcome of `nativeCastOpenSession`. */
sealed interface CastOpenResult {
    data class Ok(val session: CastOpenedSession) : CastOpenResult
    data class Failed(val token: String) : CastOpenResult
}

/**
 * Parse one `id␟name␟model␟addr␟port␟caps` line from `nativeCastDiscoveryPoll`, or `null` when
 * malformed. Pure for JVM unit tests.
 */
fun parseCastRecord(record: String): CastTarget? {
    val f = record.split(FIELD_SEP)
    if (f.size < 6) return null
    val addr = f[3].trim()
    val port = f[4].toIntOrNull() ?: return null
    if (addr.isEmpty() || port !in 1..65535) return null
    val id = f[0].ifBlank { "$addr:$port" }
    val name = f[1].ifBlank { addr }
    val model = f[2].trim()
    val caps = f[5].toIntOrNull() ?: 1
    return CastTarget(id = id, name = name, model = model, host = addr, port = port, caps = caps)
}

/** Parse the JSON response from `nativeCastOpenSession`. Pure for JVM unit tests. */
fun parseCastOpenJson(json: String): CastOpenResult {
    if (json.isBlank()) return CastOpenResult.Failed("cast-protocol")
    val obj = try {
        JSONObject(json)
    } catch (_: JSONException) {
        return CastOpenResult.Failed("cast-protocol")
    }
    val err = obj.optString("error", "")
    if (err.isNotEmpty()) return CastOpenResult.Failed(err)
    val handle = obj.optLong("cast_handle", 0L)
    if (handle == 0L) return CastOpenResult.Failed("cast-protocol")
    val width = obj.optInt("width", 1920).coerceIn(320, 7680) / 2 * 2
    val height = obj.optInt("height", 1080).coerceIn(200, 4320) / 2 * 2
    val hz = obj.optInt("hz", 60).coerceIn(24, 240)
    val mhz = obj.optInt("refresh_mhz", hz * 1000).coerceAtLeast(1_000)
    val codecBits = obj.optInt("codec_bits", 1) and 0x07
    val selected = obj.optInt("selected_codec", 1)
    return CastOpenResult.Ok(
        CastOpenedSession(
            castHandle = handle,
            width = width,
            height = height,
            hz = hz,
            refreshMilliHz = mhz,
            codecBits = if (codecBits != 0) codecBits else 1,
            selectedCodec = selected,
            maxBitrateBps = obj.optLong("max_bitrate_bps", 0L).coerceAtLeast(0L),
            maxPixelsPerSec = obj.optLong("max_pixels_per_sec", 0L).coerceAtLeast(0L),
        ),
    )
}

/**
 * Resolve the soft `preferredCodec` bit (`1` H.264, `2` HEVC, `4` AV1, `0` Auto) for a Cast
 * relay dial, matching Android's whole-frame Automatic order (`AV1 > HEVC > H.264`).
 */
fun castAutomaticCodec(codecBits: Int, explicitPref: Int): Int = when {
    explicitPref != 0 && (codecBits and explicitPref) != 0 -> explicitPref
    (codecBits and 4) != 0 -> 4
    else -> 0
}

/**
 * Half-duplex Wi-Fi relays receive and re-transmit on one radio, so Automatic caps below the
 * receiver's nominal ceiling to keep TX queuing out of the audio/video path.
 */
const val CAST_MAX_ABR_MBPS = 8

/** Derive the Automatic bitrate ceiling (Mbit/s) for a Cast receiver's constraints. */
fun castAbrMaxMbps(maxBitrateBps: Long, @Suppress("UNUSED_PARAMETER") width: Int): Int =
    if (maxBitrateBps > 0L) {
        (maxBitrateBps / 1_000_000L).toInt().coerceIn(4, CAST_MAX_ABR_MBPS)
    } else {
        CAST_MAX_ABR_MBPS
    }

const val CAST_MAX_WIDTH = 1920
const val CAST_MAX_HEIGHT = 1080

/**
 * Resolve the base `(width, height, hz)` mode for a Cast session: `Native` (`0`) and `SAFE_AREA`
 * (`-2`) take the target TV's negotiated dimensions capped to 1080p60 without phone cutout
 * subtraction; explicit presets clamp down if they exceed 1080p60 or the receiver's pixel rate
 * ceiling.
 */
fun castBaseMode(
    settingsWidth: Int,
    settingsHeight: Int,
    settingsHz: Int,
    opened: CastOpenedSession,
): Triple<Int, Int, Int> {
    val hz = (if (settingsHz > 0) settingsHz else opened.hz).coerceIn(30, 60)
    if (settingsWidth <= 0 || settingsHeight <= 0) {
        return Triple(
            opened.width.coerceAtMost(CAST_MAX_WIDTH),
            opened.height.coerceAtMost(CAST_MAX_HEIGHT),
            hz,
        )
    }
    val w = settingsWidth.coerceAtMost(CAST_MAX_WIDTH)
    val h = settingsHeight.coerceAtMost(CAST_MAX_HEIGHT)
    val pixelsPerSec = w.toLong() * h.toLong() * hz.toLong()
    if (opened.maxPixelsPerSec > 0L && pixelsPerSec > opened.maxPixelsPerSec) {
        return Triple(
            minOf(w, opened.width.coerceAtMost(CAST_MAX_WIDTH)),
            minOf(h, opened.height.coerceAtMost(CAST_MAX_HEIGHT)),
            minOf(hz, opened.hz.coerceIn(30, 60)),
        )
    }
    return Triple(w, h, hz)
}

/** Exact refresh rate in millihertz for a Cast dial. */
fun castRefreshMilliHz(settingsHz: Int, opened: CastOpenedSession): Int =
    if (settingsHz > 0) settingsHz * 1000 else opened.refreshMilliHz
