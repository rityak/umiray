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
        assertNull(request?.error)
    }

    @Test
    fun acceptsValidHttpsUrlsWithPortIpv6AndOptionalMetadataParams() {
        val portLink = "umiray://import?url=https%3A%2F%2Fvpn.example%3A8443%2Fsub%3Fid%3D1&provider=demo&ref=r1&name=Work"
        val portReq = UmirayImportIntent.parseLink(portLink)
        assertEquals("https://vpn.example:8443/sub?id=1", portReq?.text)
        assertEquals("Work", portReq?.name)
        assertNull(portReq?.error)

        val ipv6Link = "umiray://import?url=https%3A%2F%2F%5B2001%3Adb8%3A%3A1%5D%3A443%2Fsub"
        val ipv6Req = UmirayImportIntent.parseLink(ipv6Link)
        assertEquals("https://[2001:db8::1]:443/sub", ipv6Req?.text)
        assertNull(ipv6Req?.error)

        val trailingAmp = "umiray://import?url=https%3A%2F%2Fvpn.example%2Fsub&"
        assertEquals("https://vpn.example/sub", UmirayImportIntent.parseLink(trailingAmp)?.text)
    }

    @Test
    fun readsEncodedPathAndPayloadWithoutDispatchingThem() {
        val node = "vless://key@example.org:443#Name"
        assertEquals(node, UmirayImportIntent.parseLink(
            "umiray://import/vless%3A%2F%2Fkey%40example.org%3A443%23Name"
        )?.text)
        assertEquals("one\ntwo", UmirayImportIntent.parseLink("umiray://import?payload=one%0Atwo")?.text)
        assertEquals(
            "https://vpn.example/sub",
            UmirayImportIntent.parseLink("umiray://import?payload=https%3A%2F%2Fvpn.example%2Fsub")?.text
        )
    }

    @Test
    fun rejectsInsecureHttpUrlsInUrlPayloadAndPath() {
        for (link in listOf(
            "umiray://import?url=http%3A%2F%2Fvpn.example%2Fsub",
            "umiray://import?url=HTTP%3A%2F%2Fvpn.example%2Fsub",
            "umiray://import?payload=http%3A%2F%2Fvpn.example%2Fsub",
            "umiray://import/http%3A%2F%2Fvpn.example%2Fsub",
        )) {
            val request = UmirayImportIntent.parseLink(link)
            assertEquals(link, "unsupported_format", request?.error)
            assertNull(request?.text)
        }
    }

    @Test
    fun rejectsMalformedOrUnsafeHttpsUrls() {
        for (link in listOf(
            "umiray://import?url=https%3A%2F%2F",
            "umiray://import?url=https%3A%2F%2F%2Fsub",
            "umiray://import?url=https%3A%2F%2F%3A443%2Fsub",
            "umiray://import?url=https%3A%2F%2Fvpn.example%3A0%2Fsub",
            "umiray://import?url=https%3A%2F%2Fvpn.example%3A%2Fsub",
            "umiray://import?url=https%3A%2F%2F%5B2001%3Adb8%3A%3A1%5D%3A%2Fsub",
            "umiray://import?url=https%3A%2F%2Fuser%3Apass%40vpn.example%2Fsub",
            "umiray://import?payload=https%3A%2F%2Fuser%40vpn.example%2Fsub%0Ax",
            "umiray://import?url=https%3A%2F%2F%40vpn.example%2Fsub",
            "umiray://import?url=https%3A%2F%2Fvpn.example%2Fsub%23frag",
            "umiray://import?url=https%3A%2F%2Fevil.example%5C%40vpn.example%2Fsub",
            "umiray://import?url=https%3A%2F%2Fvpn.example%2Fsub%0A",
            "umiray://import?url=https%3A%2F%2Fvpn.example%2Fsub%20x",
            "umiray://import?url=https%3A%2F%2Fvpn.example%2Fsub%00",
            "umiray://import?url=https%3A%2F%2Fvpn.example%2F%E2%80%AEsub",
            "umiray://import?payload=https%3A%2F%2Fuser%3Apass%40vpn.example%2Fsub",
            "umiray://import/https%3A%2F%2Fuser%3Apass%40vpn.example%2Fsub",
        )) {
            val request = UmirayImportIntent.parseLink(link)
            assertEquals(link, "unsupported_format", request?.error)
            assertNull(request?.text)
        }
    }

    @Test
    fun rejectsForeignLinksAndAmbiguousOrUnsafePayloads() {
        assertNull(UmirayImportIntent.parseLink("happ://import?payload=value"))
        assertNull(UmirayImportIntent.parseLink("umiray://import@example.org?payload=value"))
        assertNull(UmirayImportIntent.parseLink("umiray://import:443?payload=value"))
        assertNull(UmirayImportIntent.parseLink("umiray://import?url=https%3A%2F%2Fvpn.example%2Fsub#frag"))
        for (link in listOf(
            "umiray://import?url=javascript%3Aalert%281%29",
            "umiray://import?url=file%3A%2F%2F%2Fetc%2Fpasswd",
            "umiray://import?url=content%3A%2F%2Fmedia%2F1",
            "umiray://import?url=data%3Atext%2Fplain%2Chello",
            "umiray://import?payload=javascript%3Aalert%281%29",
            "umiray://import?payload=file%3A%2F%2F%2Fetc%2Fpasswd",
            "umiray://import?payload=content%3A%2F%2Fmedia%2F1",
            "umiray://import?payload=data%3Atext%2Fplain%2Chello",
            "umiray://import/file%3A%2F%2F%2Fetc%2Fpasswd",
            "umiray://import?payload=a&payload=b",
            "umiray://import?url=https%3A%2F%2Fa.example%2F1&URL=https%3A%2F%2Fb.example%2F2",
            "umiray://import?%75rl=https%3A%2F%2Fa.example%2F1&url=https%3A%2F%2Fb.example%2F2",
            "umiray://import?url=https%3A%2F%2Fvpn.example%2Fsub&payload=vless%3A%2F%2Fk%40e%3A443",
            "umiray://import?url=&payload=ok",
            "umiray://import?name=a&name=b&payload=ok",
            "umiray://import/x?payload=b",
            "umiray://import?payload=foo%00bar",
            "umiray://import?payload=%ff",
            "umiray://import?payload=%ZZ",
        )) {
            val request = UmirayImportIntent.parseLink(link)
            assertEquals(link, "unsupported_format", request?.error)
            assertNull(request?.text)
        }
    }

    @Test
    fun rejectsBidiOverridesNullAndInvalidUtf8InNameAndPayload() {
        val bidiCodes = listOf(
            "\u061C", "\u200E", "\u200F",
            "\u202A", "\u202B", "\u202C", "\u202D", "\u202E",
            "\u2066", "\u2067", "\u2068", "\u2069",
        )
        for (ch in bidiCodes) {
            val inPayload = UmirayImportIntent.parseLink("umiray://import?payload=ok${ch}end")
            assertEquals("unsupported_format", inPayload?.error)
            assertNull(inPayload?.text)

            val inName = UmirayImportIntent.parseLink("umiray://import?payload=ok&name=Safe${ch}Name")
            assertEquals("unsupported_format", inName?.error)
            assertNull(inName?.text)
        }
        assertEquals(
            "unsupported_format",
            UmirayImportIntent.parseLink("umiray://import?payload=ok&name=Safe%00Name")?.error
        )
        assertEquals(
            "unsupported_format",
            UmirayImportIntent.parseLink("umiray://import?payload=ok&name=Safe%ffName")?.error
        )
        assertEquals(
            "unsupported_format",
            UmirayImportIntent.parseLink("umiray://import?payload=ok&name=" + "a".repeat(260) + "%E2%80%AE")?.error
        )
    }

    @Test
    fun limitsPayloadBytesAndNameLength() {
        val exact = "umiray://import?payload=" + "a".repeat(UmirayImportIntent.MAX_SHARED_BYTES)
        assertNull(UmirayImportIntent.parseLink(exact)?.error)

        val large = "umiray://import?payload=" + "é".repeat(256 * 1024 + 1)
        assertEquals("payload_too_large", UmirayImportIntent.parseLink(large)?.error)

        val rawTooLarge = "umiray://import?payload=" + "a".repeat(UmirayImportIntent.MAX_SHARED_BYTES * 3 + 1)
        assertEquals("payload_too_large", UmirayImportIntent.parseLink(rawTooLarge)?.error)

        val name = "a".repeat(300)
        assertEquals(256, UmirayImportIntent.parseLink("umiray://import?payload=ok&name=$name")?.name?.length)
    }

    @Test
    fun sanitizeEnforcesSameHttpsPolicyForShareAndQrChannels() {
        assertEquals("unsupported_format", UmirayImportIntent.sanitize("http://vpn.example/sub").error)
        assertEquals("unsupported_format", UmirayImportIntent.sanitize("https://user@vpn.example/sub").error)
        assertEquals("unsupported_format", UmirayImportIntent.sanitize("https://vpn.example:/sub").error)
        assertEquals("unsupported_format", UmirayImportIntent.sanitize("https://user@vpn.example/sub\nsecond").error)
        assertEquals("https://vpn.example/sub", UmirayImportIntent.sanitize("https://vpn.example/sub").text)
        assertEquals("vless://key@example.org:443#N", UmirayImportIntent.sanitize("vless://key@example.org:443#N").text)
    }
}
