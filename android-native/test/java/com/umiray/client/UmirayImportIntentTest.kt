package com.umiray.client

import android.content.Intent
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class UmirayImportIntentTest {
    @Test
    fun refusesImportActionsFromRecentsEvenWhenTheyHaveOtherFlags() {
        val grant = Intent.FLAG_GRANT_READ_URI_PERMISSION
        val fromHistory = Intent.FLAG_ACTIVITY_LAUNCHED_FROM_HISTORY or grant
        for (action in listOf(Intent.ACTION_VIEW, Intent.ACTION_SEND)) {
            assertTrue(UmirayImportIntent.shouldReceive(action, grant))
            assertFalse(UmirayImportIntent.shouldReceive(action, fromHistory))
        }
        assertFalse(UmirayImportIntent.shouldReceive(Intent.ACTION_MAIN, 0))
    }

    @Test
    fun decodesUrlAndPreservesEscapesAndPlusInToken() {
        val link = "umiray://import?url=https%3A%2F%2Fvpn.example%2Fsub%3Ftoken%3Da+b%252F&name=%20Home%0A%20"
        val request = UmirayImportIntent.parseLink(link)
        assertEquals("https://vpn.example/sub?token=a+b%2F", request?.text)
        assertEquals("Home", request?.name)
    }

    @Test
    fun readsEncodedPathAndPayloadWithoutDispatchingThem() {
        val node = "vless://key@example.org:443#Name"
        assertEquals(node, UmirayImportIntent.parseLink(
            "umiray://import/vless%3A%2F%2Fkey%40example.org%3A443%23Name"
        )?.text)
        assertEquals("one\ntwo", UmirayImportIntent.parseLink("umiray://import?payload=one%0Atwo")?.text)
    }

    @Test
    fun rejectsForeignLinksAndAmbiguousOrUnsafePayloads() {
        assertNull(UmirayImportIntent.parseLink("happ://import?payload=value"))
        assertNull(UmirayImportIntent.parseLink("umiray://import@example.org?payload=value"))
        for (link in listOf(
            "umiray://import?url=javascript%3Aalert%281%29",
            "umiray://import?payload=a&payload=b",
            "umiray://import/x?payload=b",
            "umiray://import?payload=foo%00bar",
            "umiray://import?payload=%ff",
        )) {
            val request = UmirayImportIntent.parseLink(link)
            assertEquals(link, "unsupported_format", request?.error)
            assertNull(request?.text)
        }
    }

    @Test
    fun limitsPayloadBytesAndNameLength() {
        val large = "umiray://import?payload=" + "é".repeat(256 * 1024 + 1)
        assertEquals("payload_too_large", UmirayImportIntent.parseLink(large)?.error)
        val name = "a".repeat(300)
        assertEquals(256, UmirayImportIntent.parseLink("umiray://import?payload=ok&name=$name")?.name?.length)
    }
}
