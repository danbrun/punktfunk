package io.unom.punktfunk.kit.cast

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class CastModelsTest {
    @Test
    fun parseCastRecordParsesValidLineAndRejectsMalformed() {
        val line = "uuid-1\u001FLiving Room TV\u001FChromecast Google TV\u001F192.168.1.44\u001F8009\u001F4101"
        val target = parseCastRecord(line)!!
        assertEquals("uuid-1", target.id)
        assertEquals("Living Room TV", target.name)
        assertEquals("Chromecast Google TV", target.model)
        assertEquals("192.168.1.44", target.host)
        assertEquals(8009, target.port)
        assertEquals(4101, target.caps)

        assertNull(parseCastRecord("short\u001Fline"))
        assertNull(parseCastRecord("id\u001Fname\u001Fmodel\u001F\u001F8009\u001F1"))
        assertNull(parseCastRecord("id\u001Fname\u001Fmodel\u001F10.0.0.5\u001F99999\u001F1"))
    }

    @Test
    fun parseCastOpenJsonHandlesSuccessAndErrorPayloads() {
        val ok = parseCastOpenJson(
            """{"cast_handle":42,"width":3840,"height":2160,"hz":60,"refresh_mhz":59940,"codec_bits":7,"selected_codec":4,"max_bitrate_bps":35000000,"max_pixels_per_sec":497664000}""",
        )
        assertTrue(ok is CastOpenResult.Ok)
        val s = (ok as CastOpenResult.Ok).session
        assertEquals(42L, s.castHandle)
        assertEquals(3840, s.width)
        assertEquals(2160, s.height)
        assertEquals(60, s.hz)
        assertEquals(59940, s.refreshMilliHz)
        assertEquals(7, s.codecBits)
        assertEquals(4, s.selectedCodec)
        assertEquals(35_000_000L, s.maxBitrateBps)

        val err = parseCastOpenJson("""{"error":"cast-unreachable"}""")
        assertEquals(CastOpenResult.Failed("cast-unreachable"), err)
        assertEquals(CastOpenResult.Failed("cast-protocol"), parseCastOpenJson("{bad"))
    }

    @Test
    fun castAutomaticCodecMatchesWholeFrameAndroidRanking() {
        // Explicit user preference wins when the receiver supports it; PyroWave (8) falls back.
        assertEquals(2, castAutomaticCodec(codecBits = 7, explicitPref = 2))
        assertEquals(1, castAutomaticCodec(codecBits = 7, explicitPref = 1))
        assertEquals(4, castAutomaticCodec(codecBits = 7, explicitPref = 8))
        // Automatic prefers AV1 (4) when advertised, else 0 so host picks HEVC > H.264.
        assertEquals(4, castAutomaticCodec(codecBits = 7, explicitPref = 0))
        assertEquals(0, castAutomaticCodec(codecBits = 3, explicitPref = 0))
    }

    @Test
    fun castBaseModeUsesTargetTvForNativeAndSafeAreaAndClampsPixelRate() {
        val tv4k = CastOpenedSession(1L, 3840, 2160, 60, 59940, 7, 4, 35_000_000L, 497_664_000L)
        assertEquals(Triple(1920, 1080, 60), castBaseMode(0, 0, 0, tv4k))
        assertEquals(Triple(1920, 1080, 60), castBaseMode(-2, -2, 0, tv4k))
        assertEquals(59940, castRefreshMilliHz(0, tv4k))
        assertEquals(120_000, castRefreshMilliHz(120, tv4k))

        val tv1080 = CastOpenedSession(2L, 1920, 1080, 60, 60000, 1, 1, 20_000_000L, 124_416_000L)
        assertEquals(Triple(1920, 1080, 60), castBaseMode(3840, 2160, 60, tv1080))
        assertEquals(15, castAbrMaxMbps(tv1080.maxBitrateBps, 1920))
        assertEquals(15, castAbrMaxMbps(0L, 3840))
        assertEquals(15, castAbrMaxMbps(0L, 1920))
        assertEquals(5, castAbrMaxMbps(5_000_000L, 1920))
    }

    @Test
    fun parseHostPortHandlesIpv4HostnameAndBracketedIpv6() {
        assertEquals("192.168.1.50" to 8009, CastDiscovery.parseHostPort("192.168.1.50"))
        assertEquals("192.168.1.50" to 8010, CastDiscovery.parseHostPort("192.168.1.50:8010"))
        assertEquals("fe80::1" to 8009, CastDiscovery.parseHostPort("[fe80::1]"))
        assertEquals("fe80::1" to 8009, CastDiscovery.parseHostPort("[fe80::1]:8009"))
        assertNull(CastDiscovery.parseHostPort(""))
        assertNull(CastDiscovery.parseHostPort("192.168.1.50:99999"))
    }
}
