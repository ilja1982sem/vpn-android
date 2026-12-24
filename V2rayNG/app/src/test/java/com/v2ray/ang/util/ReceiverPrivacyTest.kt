package com.v2ray.ang.util

import androidx.core.content.ContextCompat
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test

class ReceiverPrivacyTest {
    @Test
    fun appCommandsAndStateAreNeverExported() {
        assertEquals(ContextCompat.RECEIVER_NOT_EXPORTED, Utils.receiverFlags())
    }
}
