# Third-Party Notices · AdBlock Ruleset (D-020 / T-019 / T-025)

## AdGuard DNS Filter (`rs_geosite_category_ads_all.srs`)

- **Upstream project:** AdGuard DNS filter (`AdguardTeam/AdGuardSDNSFilter`)
- **Homepage:** https://github.com/AdguardTeam/AdGuardSDNSFilter
- **License:** GNU General Public License v3.0 (GPL-3.0)
- **License text:** https://github.com/AdguardTeam/AdGuardSDNSFilter/blob/master/LICENSE
- **Pinned revision:** `gh-pages` commit `7acf4d97f282e99520b8533778b1e95cfab41ba0` (`2026-12-21T14:09:36Z`)
- **Upstream `Filters/filter.txt` SHA-256:** `886a9f2fb046850a068e02d9c92001e38fc15c050852bf0d186854fcbf8068fa`
- **Scope:** Ads and known trackers (`AdGuard Base filter`, `Tracking Protection filter`, `Mobile ads filter`, `EasyList`, `EasyPrivacy`, simplified for DNS-level filtering with explicit `@@` exceptions to minimize false positives on logins, payments, and notifications).
- **Modification / Derivation notice** — `tools/rebuild_android_adblock.py` extracts simple blocked suffixes (`||domain^`, `||domain^|`), suffix exceptions (`@@||domain^`, `@@||domain^|`) and exact exceptions (`@@|domain^|`). The domain-only snapshot excludes wildcard patterns, regular expressions and modifiers. It retains exceptions intersecting the blocked set. `tools/build_android_rulesets.py` compiles the resulting sing-box v2 JSON into `rs_geosite_category_ads_all.srs`. Distributed under GPL-3.0 alongside Umiray Reload and sing-box.
