package com.umiray.client

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Test

class XrayDnsPolicyTest {
    private fun rule(outbound: String, vararg domains: String) = JSONObject()
        .put("outboundTag", outbound).put("domain", JSONArray(domains.toList()))

    private fun policy(
        adblock: List<JSONObject> = emptyList(),
        rules: List<JSONObject> = listOf(rule("direct", "domain:ru"), rule("proxy", "full:proxy.invalid")),
        defaultDirect: Boolean = false,
        localRuleCount: Int = 0,
    ) = XrayDnsPolicy(rules, setOf("direct"), setOf("block"), defaultDirect, adblock, localRuleCount)

    @Test fun localAdblockBlocksAllSupportedDomainFormsBeforeDirect() {
        val dns = policy(adblock = listOf(rule(
            "block", "full:exact.ru", "domain:ads.ru", "keyword:tracker", """regexp:^pixel[0-9]+\.ru$""",
        )))
        for (name in listOf("EXACT.RU.", "sub.ads.ru", "example-tracker.ru", "pixel31.ru")) {
            assertEquals(name, XrayDnsPath.BLOCK, dns.path(name))
        }
        for (name in listOf("sub.exact.ru", "notads.ru", "sub.pixel31.ru")) {
            assertEquals(name, XrayDnsPath.DIRECT, dns.path(name))
        }
    }

    @Test fun generatedAdblockRegexpsKeepAllowedRuOnDirectDns() {
        // Снимок regexp из geosite:category-ads-all.json с исключениями для www и track.
        val dns = policy(adblock = listOf(rule(
            "block",
            """regexp:^(?:.*[^w]|(?:|.*[^w]|(?:|.*[^w]|(?:.+)w)w)w)\.googleadservices\.com$""",
            """regexp:^(?:.*[^k]|(?:|.*[^c]|(?:|.*[^a]|(?:|.*[^r]|(?:|.*[^t]|(?:.*[^\.])t)r)a)c)k)\.rutarget\.ru$""",
            """regexp:^(?:.+)\.daraz\.com$""",
        )))
        for (name in listOf("gosuslugi.ru", "sberbank.ru", "YA.RU.", "track.rutarget.ru")) {
            assertEquals(name, XrayDnsPath.DIRECT, dns.path(name))
        }
        for (name in listOf("pixel.rutarget.ru", "ads.googleadservices.com", "shop.daraz.com")) {
            assertEquals(name, XrayDnsPath.BLOCK, dns.path(name))
        }
        for (name in listOf("proxy.invalid", "www.googleadservices.com", "other.invalid")) {
            assertEquals(name, XrayDnsPath.PROXY, dns.path(name))
        }
    }

    @Test fun trustedDevAndRuRegexpsCoexistWithAdblock() {
        val adblock = listOf(rule("block",
            """regexp:^(?:.+)\.daraz\.com$""",
            "domain:mc.yandex.com",
        ))
        val ru = rule("direct", "domain:ru",
            """regexp:^(.+\.)?yandex\.(aero|asia|az|by|cloud|co\.il|com|com\.am|com\.ge|com\.tr|com\.ua|de|ee|eu|fi|fr|it|jobs|kg|kz|lt|lv|market|md|mobi|net|org|pl|pro|st|sx|taxi|tj|tm|tr|travel|ua|uz)$""",
            """regexp:^(.+\.)?ozon\.(app|by|com|com\.by|com\.kz|dev|express|global|kz|li|market|tech|tm|travel)$""",
        )
        val dev = rule("proxy", """regexp:^(.+\.)?github\.(ai|blog|career|com|community|dev|io)$""")
        for (rules in listOf(listOf(ru), listOf(dev, ru))) {
            val dns = policy(adblock = adblock, rules = rules, localRuleCount = rules.size)
            for (name in listOf("ya.ru", "yandex.com", "ozon.kz")) {
                assertEquals(name, XrayDnsPath.DIRECT, dns.path(name))
            }
            assertEquals(XrayDnsPath.BLOCK, dns.path("mc.yandex.com"))
            assertEquals(XrayDnsPath.PROXY, dns.path("github.com"))
        }
        val dns = policy(adblock = adblock, rules = listOf(ru, dev), localRuleCount = 1, defaultDirect = true)
        assertEquals(XrayDnsPath.PROXY, dns.path("unmatched.invalid"))
    }

    @Test fun commaSeparatedDomainAndDomainsAliasMatchCanonicalRules() {
        val canonical = rule("proxy", "full:a.invalid", "full:b.invalid")
        for (field in listOf("domain", "domains")) {
            val raw = JSONObject().put("outboundTag", "proxy").put(field, "full:a.invalid, full:b.invalid")
            val actual = policy(rules = listOf(raw), defaultDirect = true)
            val expected = policy(rules = listOf(canonical), defaultDirect = true)
            for (name in listOf("a.invalid", "b.invalid", "other.invalid")) {
                assertEquals(name, expected.path(name), actual.path(name))
            }
            assertEquals(XrayDnsPath.PROXY, actual.path("a.invalid"))
            assertEquals(XrayDnsPath.PROXY, actual.path("b.invalid"))
            assertEquals(XrayDnsPath.DIRECT, actual.path("other.invalid"))
        }
    }

    @Test fun unknownUserRulesCannotGrantDirectResolution() {
        for (outbound in listOf("proxy", "block")) {
            val dns = policy(rules = listOf(rule(outbound, "future:opaque"), rule("direct", "domain:ru")))
            assertEquals(XrayDnsPath.PROXY, dns.path("gosuslugi.ru"))
        }
        val dns = policy(rules = listOf(rule("direct", "future:opaque")))
        assertEquals(XrayDnsPath.PROXY, dns.path("ya.ru"))
    }

    @Test fun invalidAdblockRegexpFailsClosedWithoutLosingKnownBlocks() {
        val dns = policy(adblock = listOf(rule("block", "regexp:[", "full:ads.ru")), defaultDirect = true)
        assertEquals(XrayDnsPath.BLOCK, dns.path("ads.ru"))
        assertEquals(XrayDnsPath.PROXY, dns.path("ya.ru"))
    }

    @Test fun trustedLocalMixedCategoriesDoNotShadowDirectDnsWithIpRules() {
        val mixedCategoryIpRule = JSONObject()
            .put("type", "field")
            .put("ip", JSONArray(listOf("91.108.4.0/22", "149.154.160.0/20")))
            .put("outboundTag", "proxy")
        val mixedCategoryDomainRule = rule("proxy", "domain:telegram.org", "domain:discord.gg")
        val ruDirect = rule("direct", "domain:ru", "regexp:(^|\\.)ya\\.ru$")
        val rules = listOf(mixedCategoryDomainRule, mixedCategoryIpRule, ruDirect)
        val dnsRu = policy(rules = rules, localRuleCount = rules.size)
        assertEquals(XrayDnsPath.PROXY, dnsRu.path("telegram.org"))
        assertEquals(XrayDnsPath.DIRECT, dnsRu.path("ya.ru"))
        assertEquals(XrayDnsPath.DIRECT, dnsRu.path("gosuslugi.ru"))

        val dnsDefaultDirect = policy(
            rules = listOf(mixedCategoryDomainRule, mixedCategoryIpRule),
            defaultDirect = true,
            localRuleCount = 2,
        )
        assertEquals(XrayDnsPath.DIRECT, dnsDefaultDirect.path("example.org"))

        // Untrusted provider IP-only rule still fails closed to PROXY.
        val providerIpRule = policy(rules = listOf(mixedCategoryIpRule), defaultDirect = true, localRuleCount = 0)
        assertEquals(XrayDnsPath.PROXY, providerIpRule.path("example.org"))
    }
}
