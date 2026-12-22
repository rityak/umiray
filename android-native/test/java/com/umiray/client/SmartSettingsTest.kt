package com.umiray.client

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class SmartSettingsTest {

    @Test
    fun missingCheckDepthDefaultsToAutoAndPreservesExistingFields() {
        val legacyJson = JSONObject(
            """
            {
              "auto_check_enabled": false,
              "interval_min": 15,
              "auto_switch_enabled": false,
              "keep_high_ping": false,
              "check_telegram": true,
              "check_youtube": false,
              "check_instagram": true,
              "check_openai": true,
              "check_cloudflare": false,
              "sub_auto_update_enabled": true,
              "sub_auto_update_hours": 12
            }
            """.trimIndent()
        )
        val parsed = SmartSettings.fromJson(legacyJson)
        assertEquals("auto", parsed.checkDepth)
        assertFalse(parsed.autoCheckEnabled)
        assertEquals(15, parsed.intervalMin)
        assertFalse(parsed.autoSwitchEnabled)
        assertFalse(parsed.keepHighPing)
        assertTrue(parsed.checkTelegram)
        assertFalse(parsed.checkYoutube)
        assertTrue(parsed.checkInstagram)
        assertTrue(parsed.checkOpenAi)
        assertEquals(12, parsed.subAutoUpdateHours)
    }

    @Test
    fun normalizesCheckDepthAndRoundTripsAllThreeModes() {
        for (mode in listOf("auto", "always", "off")) {
            val s = SmartSettings(checkDepth = mode)
            val round = SmartSettings.fromJson(s.toJson())
            assertEquals(mode, round.checkDepth)
        }
        assertEquals("auto", SmartSettings.normalizeDepth("unknown"))
        assertEquals("always", SmartSettings.normalizeDepth("ALWAYS"))
        assertEquals("off", SmartSettings.normalizeDepth(" off "))
    }

    @Test
    fun scrubMasksSecretsAndTokensWithoutBreakingSmartMessages() {
        val raw = "token=abc12345 Authorization: Bearer deadbeef uuid=11111111-2222-3333-4444-555555555555 https://user:pass@example.com/sub"
        val clean = UmiraySmartEngine.scrub(raw)
        assertFalse(clean.contains("abc12345"))
        assertFalse(clean.contains("deadbeef"))
        assertFalse(clean.contains("11111111-2222-3333-4444-555555555555"))
        assertFalse(clean.contains("user:pass"))
    }
}
