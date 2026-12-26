# Third-Party Notices · Android

## sing-box (`libbox.so`)

- **Copyright:** Copyright (C) 2022 by nekohasekai.
- **Version and corresponding upstream source:** [sing-box v1.14.10 at b6687472371b340a3eb800beeba34d899c5df659](https://github.com/SagerNet/sing-box/tree/b6687472371b340a3eb800beeba34d899c5df659).
- **License:** GPL-3.0-or-later. See [the upstream license notice](https://github.com/SagerNet/sing-box/blob/b6687472371b340a3eb800beeba34d899c5df659/LICENSE) and the bundled [GPL version 3](GPL-3.0.txt).
- The Android build uses `gomobile bind` on `experimental/libbox`. The build instructions and flags are in `tools/build_libbox_android.sh` of the Umiray Reload source workspace.

## AdGuard DNS Filter (`rs_geosite_category_ads_all.srs`)

- **Upstream project:** AdGuard DNS filter (`AdguardTeam/AdGuardSDNSFilter`)
- **Homepage:** https://github.com/AdguardTeam/AdGuardSDNSFilter
- **License:** GNU General Public License v3.0 (GPL-3.0)
- **License text:** [GPL version 3](GPL-3.0.txt)
- **Pinned revision:** `gh-pages` commit `7acf4d97f282e99520b8533778b1e95cfab41ba0` (`2026-12-21T14:09:36Z`)
- **Upstream `Filters/filter.txt` SHA-256:** `886a9f2fb046850a068e02d9c92001e38fc15c050852bf0d186854fcbf8068fa`
- **Corresponding filter source:** [Filters/filter.txt at the pinned revision](https://raw.githubusercontent.com/AdguardTeam/AdGuardSDNSFilter/7acf4d97f282e99520b8533778b1e95cfab41ba0/Filters/filter.txt)
- **Scope:** Ads and known trackers (`AdGuard Base filter`, `Tracking Protection filter`, `Mobile ads filter`, `EasyList`, `EasyPrivacy`, simplified for DNS-level filtering with explicit `@@` exceptions to minimize false positives on logins, payments, and notifications).
- **Modification / Derivation notice** — `tools/rebuild_android_adblock.py` extracts simple blocked suffixes (`||domain^`, `||domain^|`), suffix exceptions (`@@||domain^`, `@@||domain^|`) and exact exceptions (`@@|domain^|`). The domain-only snapshot excludes wildcard patterns, regular expressions and modifiers. It retains exceptions intersecting the blocked set. `tools/build_android_rulesets.py` compiles the resulting sing-box v2 JSON into `rs_geosite_category_ads_all.srs`. Distributed under GPL-3.0 alongside Umiray Reload and sing-box.
