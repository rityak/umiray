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

## Curated Geo-Blocked Domains (`rs_qd_geoblock.srs`)

- `client/crates/umiray-core/data/rules/geoblock.yaml` is a curated Umiray Reload list of public service domains that restrict access from Russia. A subset of these domains also appears in `v2fly/domain-list-community` (MIT License above).

## IP Ranges in Category Rules (`rs_qd_games.srs`, `rs_qd_messengers.srs`, `rs_qd_work.srs`)

- **Gaming IP ranges (`rs_qd_games.srs`):** Derived from `ipverse/asn-ip` (`ipverse/as-ip-blocks`), dedicated to the public domain under **CC0-1.0**.
- **Telegram IP ranges (`rs_qd_messengers.srs`):** Technical BGP/CIDR prefixes matching `https://core.telegram.org/resources/cidr.txt` (published by Telegram for routing/firewall configuration).
- **Discord & voice relay IP ranges (`rs_qd_messengers.srs`, 3 IPv4 CIDRs):** Verified against public RIR/RDAP, RIPEstat, and `ipverse/as-ip-blocks` (**CC0-1.0**, commit `8ce435369d9f6320b032adfba50f92d0f529be2e`):
  - `66.22.192.0/18` — registered to **Discord Inc.** (RIPE RDAP `US-DISCORD1-20000919`, `66.22.192.0 - 66.22.255.255`, US, `ORG-DI90-RIPE`; sub-prefixes announced via `AS49544` / `AS15169`).
  - `138.128.136.0/21` — registered to **i3D.net B.V.** (RIPEstat whois `NL-I3DNET-20150504`, `ORG-IA772-RIPE`; exact prefix in `ipverse/as-ip-blocks` under `AS49544`, used for Discord voice/RTC infrastructure).
  - `5.200.14.128/25` — registered to **i3D.net B.V.** (RIPE RDAP `i3Dnet`, `5.200.14.128 - 5.200.14.255`, NL; covered by `5.200.0.0/19` in `AS49544` per RIPEstat and `ipverse/as-ip-blocks`, used for Discord voice/RTC infrastructure).
- **Google Meet media server IP ranges (`rs_qd_work.srs`, 3 IPv4 CIDRs):** Verified against ARIN RDAP, RIPEstat (`AS15169`, `GOOGLE - Google LLC`), `ipverse/as-ip-blocks` (**CC0-1.0**, commit `8ce435369d9f6320b032adfba50f92d0f529be2e`), and Google's published IP ranges (`https://www.gstatic.com/ipranges/goog.json`, `creationTime: 2026-12-25T18:05:32.075591`):
  - `142.250.82.0/24` — ARIN `GOOGLE` (`NET-142-250-0-0-1`), covered by `142.250.0.0/15` in `goog.json` and `AS15169`; Google Meet media/relay prefix.
  - `74.125.247.128/32` — ARIN `GOOGLE` (`NET-74-125-0-0-1`), covered by `74.125.0.0/16` in `goog.json` and `AS15169`; Google Meet media server IP.
  - `74.125.250.0/24` — ARIN `GOOGLE` (`NET-74-125-0-0-1`), covered by `74.125.0.0/16` in `goog.json` and `AS15169`; Google Meet / Workspace media relay prefix.

## GeoIP RU (`rs_geoip_ru.srs`)

- **Upstream project:** `ipverse/rir-ip` (`https://github.com/ipverse/rir-ip`)
- **License:** Creative Commons Zero v1.0 Universal (**CC0-1.0**). See [`LICENSE` at the pinned revision](https://github.com/ipverse/rir-ip/blob/b753a4f4639b21454e67d40b132b6f3ca4a7a4b4/LICENSE).
- **Pinned revision:** `master` commit `b753a4f4639b21454e67d40b132b6f3ca4a7a4b4` (`2026-12-25T02:25:56Z`)
- **Source files:**
  - [`country/ru/ipv4-aggregated.txt`](https://raw.githubusercontent.com/ipverse/rir-ip/b753a4f4639b21454e67d40b132b6f3ca4a7a4b4/country/ru/ipv4-aggregated.txt) (`8,711` IPv4 CIDRs, SHA-256 `d699fbfb1a0942641fdbf1736cb8c7b87e0a20d0f23880d342f219b3a2ec18e9`)
  - [`country/ru/ipv6-aggregated.txt`](https://raw.githubusercontent.com/ipverse/rir-ip/b753a4f4639b21454e67d40b132b6f3ca4a7a4b4/country/ru/ipv6-aggregated.txt) (`2,159` IPv6 CIDRs, SHA-256 `c8e5c1fc6cfb45c61efdfe1095fef70ec3be8efea36fd888915bbb79c57f9e06`)
- **Combined snapshot:** `client/crates/umiray-core/data/geoip-ru.txt` (`10,870` unique sorted strict CIDRs, SHA-256 `2f1e211b66105b1b1e4e8163780e28283ae1c4c5665d5c3e3c14e9935ff25949`; provenance metadata in `client/crates/umiray-core/data/geoip-ru.meta.json`).
- **Compilation:** `tools/build_android_rulesets.py` compiles the combined list into `rs_geoip_ru.srs`.
