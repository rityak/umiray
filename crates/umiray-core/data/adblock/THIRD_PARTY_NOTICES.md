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

## Domain Rule Categories (`rs_geosite_ru.srs`, `rs_qd_*.srs`)

Derived domain rule sets (`rs_geosite_ru`, `rs_qd_direct_ru`, `rs_qd_ai`, `rs_qd_dev`, `rs_qd_finance`, `rs_qd_games`, `rs_qd_games_domain`, `rs_qd_messengers`, `rs_qd_messengers_domain`, `rs_qd_shopping`, `rs_qd_social`, `rs_qd_streaming`, `rs_qd_travel`, `rs_qd_work`, `rs_qd_work_domain`) incorporate domain lists from `v2fly/domain-list-community` (MIT License):

```text
MIT License

Copyright (c) 2018-2019 V2Ray

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

## IP Ranges in Category Rules (`rs_qd_games.srs`, `rs_qd_messengers.srs`, `rs_qd_work.srs`)

- **Gaming IP ranges (`rs_qd_games.srs`):** Derived from `ipverse/asn-ip` (`ipverse/as-ip-blocks`), dedicated to the public domain under **CC0-1.0**.
- **Telegram IP ranges (`rs_qd_messengers.srs`):** Technical BGP/CIDR prefixes matching `https://core.telegram.org/resources/cidr.txt` (published by Telegram for routing/firewall configuration).

## GeoIP RU (`rs_geoip_ru.srs`)

- **Current snapshot:** `MetaCubeX/meta-rules-dat` commit `35c897fd08a7e79cdc5b75a8a7a8057baa52284f` (`geo/geoip/ru.list`, GPL-3.0), built upstream from `Loyalsoldier/geoip` (CC-BY-SA-4.0 / GPL-3.0) and MaxMind GeoLite2 Country CSV.
- **Required MaxMind attribution:** This product includes GeoLite2 data created by MaxMind, available from https://www.maxmind.com.
