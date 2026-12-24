package com.v2ray.ang.ui.main

import com.v2ray.ang.handler.RougeUpdater
import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.Test

class RougeSettingsStateTest {
    @Test
    fun initialStateDoesNotOfferUnloadedOrUnknownSettings() {
        val state = RougeSettingsState()
        assertFalse(state.full)
        assertNull(state.dark)
        assertFalse(state.modeEnabled(false))
        assertFalse(state.themeEnabled)
        assertFalse(state.updateEnabled)
    }

    @Test
    fun modeCannotChangeWhileConnectedPreparingOrSaving() {
        val ready = RougeSettingsState(ready = true)
        assertTrue(ready.modeEnabled(false))
        assertFalse(ready.modeEnabled(true))
        assertFalse(ready.modeEnabled(false, preparing = true))
        assertFalse(ready.copy(saving = true).modeEnabled(false))
        assertTrue(ready.themeEnabled)
        assertFalse(ready.copy(saving = true).themeEnabled)
    }

    @Test
    fun updateRequiresVerifiedReleaseAndOneOperationAtATime() {
        val ready = RougeSettingsState(ready = true)
        assertFalse(ready.updateEnabled)
        val offered = ready.copy(release = RougeUpdater.Release(1, "1.0", 1, "a".repeat(64)))
        assertTrue(offered.updateEnabled)
        assertFalse(offered.copy(updating = true).updateEnabled)
        assertFalse(offered.copy(release = null).updateEnabled)
    }
}
