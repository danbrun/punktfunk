package io.unom.punktfunk

import androidx.activity.ComponentActivity
import androidx.compose.ui.test.hasScrollAction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollToNode
import io.unom.punktfunk.kit.R
import io.unom.punktfunk.kit.SlotId
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/**
 * Cast UI, keep-alive and error-token contracts in `:app`: Cast errors stay separate from host
 * transport failures, active Cast holds a foreground keep-alive span on handhelds, and the Cast
 * action reports receiver state and opens the picker from the companion panel.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36])
class CastRelayUiTest {
    @get:Rule
    val compose = createAndroidComposeRule<ComponentActivity>()

    @Test
    fun castErrorTokensUseCastConnectMessage() {
        for (token in listOf("cast-unreachable", "cast-tls", "cast-launch", "cast-offer", "cast-codec")) {
            assertEquals(token, R.string.android_cast_error_connect, ConnectErrors.connectMessage(token, false))
            assertEquals(token, R.string.android_cast_error_connect, ConnectErrors.connectMessage(token, true))
        }
    }

    @Test
    fun activeCastEnablesKeepAliveOnHandheldsOnly() {
        val off = Settings(backgroundKeepAlive = false, backgroundTimeoutMinutes = 20)
        assertNull(keepAliveSpanMs(off, isTv = false, casting = false))
        assertEquals(20 * 60_000L, keepAliveSpanMs(off, isTv = false, casting = true))
        assertNull(keepAliveSpanMs(off, isTv = true, casting = true))
    }

    @Test
    fun castSlotReflectsAvailabilityAndActiveReceiver() {
        val ctx = compose.activity
        val cfg = OverlayConfig.platformDefault()
        val unavailable = spec(SlotId.Cast, cfg, fakeRingActions(), ctx)
        assertFalse(unavailable.enabled)
        assertEquals("Casting isn't available on this device", unavailable.reason)
        assertEquals("This device", unavailable.state)

        val idle = spec(
            SlotId.Cast,
            cfg,
            fakeRingActions(castAvailable = { true }),
            ctx,
        )
        assertTrue(idle.enabled)
        assertEquals("This device", idle.state)

        val active = spec(
            SlotId.Cast,
            cfg,
            fakeRingActions(castAvailable = { true }, castTargetName = { "Living Room TV" }),
            ctx,
        )
        assertTrue(active.enabled)
        assertEquals("Living Room TV", active.state)
    }

    @Test
    fun companionCastTileOpensThePicker() {
        var opened = 0
        val actions = fakeRingActions(
            castAvailable = { true },
            castTargetName = { "Living Room TV" },
            openCastPicker = { opened++ },
        )
        compose.setContent {
            CompanionPanel(
                pages = CompanionPage.entries,
                page = CompanionPage.ACTIONS,
                onPage = {},
                dark = false,
                onDark = {},
                header = PanelHeader("Casting to Living Room TV", "3840×2160 · 60 Hz"),
                history = StatsHistory.demo(),
                stats = emptyList(),
                statsView = StatsView.GRAPHS,
                onStatsView = {},
                tier = StatsVerbosity.NORMAL,
                onTier = {},
                cfg = OverlayConfig.platformDefault(),
                actions = actions,
                haptics = ConsoleHaptics(null),
                keys = { _, _, _ -> },
                trackpad = {},
                pad = {},
            )
        }
        compose.onNode(hasScrollAction()).performScrollToNode(hasText("Cast"))
        compose.onNodeWithText("Cast").performClick()
        assertEquals(1, opened)
    }
}
