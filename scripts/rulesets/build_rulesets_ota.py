#!/usr/bin/env python3
"""Собирает, проверяет guardrails и подписывает OTA-наборы Xray (manifest v4) для Umiray 2.0.

Источники:
- `AdGuardTeam/AdGuardSDNSFilter` (`Filters/filter.txt`, GPL-3.0) — AdBlock с динамическими `@@`-исключениями;
- `ipverse/rir-ip` (`country/ru/ipv{4,6}-aggregated.txt`, CC0-1.0) — GeoIP РФ;
- `crates/umiray-core/data/rules/*.yaml` — 12 курируемых категорий Umiray (`qd:*`).

Выходные артефакты (manifest v4, совместим с `RulesetStore.kt`, `GeoSiteReader.kt` и `xray_config.rs`):
- `geosite.dat`, `geoip.dat`
- `geosite-<sha12>.dat.gz`, `geoip-<sha12>.dat.gz` (плюс стабильные алиасы `geosite.dat.gz`, `geoip.dat.gz`)
- `rulesets.manifest.json` (при наличии `--sign-key` — детерминированная Ed25519 подпись)
"""

from __future__ import annotations

import argparse
import base64
from datetime import datetime, timezone
import gzip
import hashlib
import ipaddress
import json
import os
import pathlib
import re
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request

CLIENT_ROOT = pathlib.Path(__file__).resolve().parents[2]
DATA_DIR = CLIENT_ROOT / "crates" / "umiray-core" / "data"
QD_RULES_DIR = DATA_DIR / "rules"
LOCAL_GEOIP_RU_TXT = DATA_DIR / "geoip-ru.txt"
LOCAL_GEOIP_RU_META = DATA_DIR / "geoip-ru.meta.json"
LOCAL_ADBLOCK_GZ = DATA_DIR / "adblock" / "adguard-sdns.json.gz"
LOCAL_ADBLOCK_META = DATA_DIR / "adblock" / "adguard-sdns.meta.json"

MANIFEST_NAME = "rulesets.manifest.json"
MANIFEST_VERSION = 4
GEO_DATA_FILES = ("geosite.dat", "geoip.dat")
CATALOG_IDS = {
    "geosite:ru", "geosite:openai", "geosite:category-ads-all", "geosite:youtube", "geoip:ru",
    *(f"qd:{slug}" for slug in (
        "ai", "streaming", "messengers", "social", "games", "geoblock", "dev", "work",
        "finance", "shopping", "travel", "direct-ru",
    )),
}
DOMAIN_KINDS = ("keyword", "regexp", "domain", "full")
ED25519_SPKI_HEADER = bytes.fromhex("302a300506032b6570032100")

ADGUARD_RULE_RE = re.compile(r"(@@)?(\|\|?)([a-zA-Z0-9._-]+)\^\|?")
UPSTREAM_USER_AGENT = "umiray-rulesets-ota/4"
MAX_UPSTREAM_BYTES = 16 * 1024 * 1024

# Guardrails перед публикацией (останавливают автопубликацию при аномалии апстрима).
MIN_IPV4_PREFIX_LEN = 12
MIN_IPV6_PREFIX_LEN = 28
MIN_IPV4_COUNT = 5_000
MIN_IPV6_COUNT = 1_000
MAX_GEOIP_COUNT_DELTA = 0.20
MAX_GEOIP_COVERAGE_DELTA = 0.10
MIN_ADBLOCK_DOMAINS = 150_000
MAX_ADBLOCK_COUNT_DELTA = 0.20
MIN_ADBLOCK_EXCEPTIONS = 10

PUBLIC_SUFFIXES_NEVER_BLOCK = ("com", "ru", "org", "net", "io", "gov", "edu", "xn--p1ai")
MUST_ALLOW_DOMAINS = (
    "gosuslugi.ru",
    "esia.gosuslugi.ru",
    "sberbank.ru",
    "online.sberbank.ru",
    "tbank.ru",
    "alfabank.ru",
    "vtb.ru",
    "ya.ru",
    "yandex.ru",
    "vk.com",
    "google.com",
    "accounts.google.com",
    "fcm.googleapis.com",
    "apple.com",
    "github.com",
    "dns.google",
    "cloudflare-dns.com",
)
MUST_BLOCK_DOMAINS = (
    "doubleclick.net",
    "adservice.google.com",
    "pagead2.googlesyndication.com",
    "googleadservices.com",
    "an.yandex.ru",
)


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def encode_varint(value: int) -> bytes:
    data = bytearray()
    while value >= 0x80:
        data.append((value & 0x7F) | 0x80)
        value >>= 7
    data.append(value)
    return bytes(data)


def bytes_field(number: int, value: bytes) -> bytes:
    return encode_varint((number << 3) | 2) + encode_varint(len(value)) + value


def varint_field(number: int, value: int) -> bytes:
    return encode_varint(number << 3) + encode_varint(value) if value else b""


def encode_domain(rule: str) -> bytes:
    kind, value = rule.split(":", 1)
    return varint_field(1, DOMAIN_KINDS.index(kind)) + bytes_field(2, value.encode("utf-8"))


def encode_cidr(rule: str) -> bytes:
    network = ipaddress.ip_network(rule)
    return bytes_field(1, network.network_address.packed) + varint_field(2, network.prefixlen)


def encode_geodata(entries: dict[str, list[str]], encode_rule) -> bytes:
    result = bytearray()
    for code, rules in sorted(entries.items()):
        code_bytes = code.encode("ascii")
        if not 1 <= len(code_bytes) <= 127:
            raise ValueError(f"country_code length must fit in 1 byte for Xray: {code!r}")
        entry = bytearray(bytes_field(1, code_bytes))
        for rule in rules:
            entry.extend(bytes_field(2, encode_rule(rule)))
        result.extend(bytes_field(1, entry))
    return bytes(result)


def read_varint(data: bytes, offset: int) -> tuple[int, int]:
    result = 0
    for shift in range(0, 64, 7):
        if offset == len(data):
            raise ValueError("Truncated protobuf varint")
        byte = data[offset]
        offset += 1
        if shift == 63 and byte > 1:
            raise ValueError("Protobuf varint overflows uint64")
        result |= (byte & 0x7F) << shift
        if byte < 0x80:
            if shift > 0 and byte == 0:
                raise ValueError("Non-canonical protobuf varint")
            return result, offset
    raise ValueError("Invalid protobuf varint")


def protobuf_fields(data: bytes):
    offset = 0
    while offset < len(data):
        tag, offset = read_varint(data, offset)
        number, wire = tag >> 3, tag & 7
        if not 1 <= number <= 0x1FFFFFFF or wire not in (0, 2):
            raise ValueError("Invalid protobuf field for Android rulesets")
        value, offset = read_varint(data, offset)
        if wire == 2:
            end = offset + value
            if end > len(data):
                raise ValueError("Truncated protobuf field")
            value, offset = data[offset:end], end
        yield (number, wire), value


def decode_geodata(data: bytes, decode_rule) -> dict[str, list[str]]:
    entries: dict[str, list[str]] = {}
    for field, raw_entry in protobuf_fields(data):
        if field != (1, 2):
            raise ValueError("Invalid GeoSiteList/GeoIPList entry")
        if len(raw_entry) < 3 or raw_entry[0] != 0x0A or raw_entry[1] == 0 or raw_entry[1] >= 0x80:
            raise ValueError("GeoSite/GeoIP section must start with canonical 0x0a + 1-byte country_code length")
        code = None
        rules: list[str] = []
        for entry_field, value in protobuf_fields(raw_entry):
            if entry_field == (1, 2) and code is None and not rules:
                code = value.decode("ascii")
            elif entry_field == (2, 2) and code is not None:
                rules.append(decode_rule(value))
            else:
                raise ValueError("Invalid GeoSite/GeoIP field order or type")
        if not code or not re.fullmatch(r"[A-Z0-9][A-Z0-9_-]*", code) or code in entries or not rules:
            raise ValueError(f"Invalid, duplicate or empty geodata section: {code!r}")
        entries[code] = rules
    return entries


def decode_rule_fields(data: bytes, required, optional) -> tuple[bytes, int]:
    fields: dict[tuple[int, int], object] = {}
    for field, value in protobuf_fields(data):
        if field not in (required, optional) or field in fields:
            raise ValueError("Invalid Domain/CIDR field")
        fields[field] = value
    if not fields.get(required):
        raise ValueError("Missing Domain value or CIDR address")
    return fields[required], int(fields.get(optional, 0))  # type: ignore[return-value]


def decode_domain(data: bytes) -> str:
    value, kind = decode_rule_fields(data, (2, 2), (1, 0))
    if kind >= len(DOMAIN_KINDS):
        raise ValueError(f"Invalid Xray domain type: {kind}")
    return f"{DOMAIN_KINDS[kind]}:{value.decode('utf-8')}"


def decode_cidr(data: bytes) -> str:
    packed, prefix = decode_rule_fields(data, (1, 2), (2, 0))
    return str(ipaddress.ip_network((ipaddress.ip_address(packed), prefix)))


def decode_geosite_dat(data: bytes) -> dict[str, list[str]]:
    return decode_geodata(data, decode_domain)


def decode_geoip_dat(data: bytes) -> dict[str, list[str]]:
    return decode_geodata(data, decode_cidr)


def xray_code(ruleset_id: str) -> str:
    namespace, name = ruleset_id.split(":", 1)
    return (f"qd-{name}" if namespace == "qd" else name).upper()


def describe_tags(sites: dict[str, list[str]], ips: dict[str, list[str]]) -> dict:
    tags = {}
    site_codes, ip_codes = set(), set()
    for ruleset_id in sorted(CATALOG_IDS):
        code = xray_code(ruleset_id)
        domain_count = len(sites.get(code, ())) if not ruleset_id.startswith("geoip:") else 0
        ip_count = len(ips.get(code, ())) if not ruleset_id.startswith("geosite:") else 0
        if not (domain_count or ip_count):
            raise ValueError(f"Missing Xray section for {ruleset_id}")
        tag: dict[str, object] = {"domains": domain_count, "ips": ip_count}
        if domain_count:
            tag["geosite"] = code.lower()
            site_codes.add(code)
        if ip_count:
            tag["geoip"] = code.lower()
            ip_codes.add(code)
        tags[ruleset_id] = tag
    if site_codes != sites.keys() or ip_codes != ips.keys():
        raise ValueError("Unexpected Xray sections outside RuleSetCatalog")
    return tags


def canonical_manifest_payload(manifest: dict) -> bytes:
    payload = {key: value for key, value in manifest.items() if key != "signature_b64"}
    return json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False,
    ).encode("utf-8")


def validate_rulesets(manifest: dict, payloads: dict[str, bytes]) -> None:
    if type(manifest.get("version")) is not int or manifest["version"] != MANIFEST_VERSION:
        raise ValueError(f"Expected rulesets manifest version {MANIFEST_VERSION}")
    if type(manifest.get("serial")) is not int or manifest["serial"] < 1:
        raise ValueError("Invalid rulesets manifest serial")
    expected = manifest.get("files")
    if not isinstance(expected, dict) or expected.keys() != set(GEO_DATA_FILES) or expected.keys() != payloads.keys():
        raise ValueError("Expected geosite.dat and geoip.dat in manifest and payloads")
    for name, digest in expected.items():
        if sha256_hex(payloads[name]) != digest:
            raise ValueError(f"Invalid ruleset digest: {name}")
    tags = describe_tags(decode_geosite_dat(payloads["geosite.dat"]), decode_geoip_dat(payloads["geoip.dat"]))
    if canonical_manifest_payload({"tags": tags}) != canonical_manifest_payload({"tags": manifest.get("tags")}):
        raise ValueError("Rulesets manifest tags differ from protobuf sections")


def sign_manifest(manifest: dict, key: pathlib.Path) -> None:
    public_key = subprocess.check_output([
        "openssl", "pkey", "-in", str(key.resolve()), "-passin", "pass:", "-pubout", "-outform", "DER",
    ])
    if len(public_key) != len(ED25519_SPKI_HEADER) + 32 or not public_key.startswith(ED25519_SPKI_HEADER):
        raise ValueError("Expected an Ed25519 private key")
    manifest.update(signature_alg="Ed25519", key_id=sha256_hex(public_key))
    with tempfile.TemporaryDirectory() as work:
        payload = pathlib.Path(work) / "manifest.json"
        payload.write_bytes(canonical_manifest_payload(manifest))
        signature = subprocess.check_output([
            "openssl", "pkeyutl", "-sign", "-rawin", "-inkey", str(key.resolve()), "-passin", "pass:",
            "-in", str(payload),
        ])
    manifest["signature_b64"] = base64.b64encode(signature).decode("ascii")


def domain_suffixes(name: str):
    labels = name.split(".")
    return (".".join(labels[i:]) for i in range(len(labels)))


def covered(name: str, suffixes: set[str]) -> bool:
    return any(suf in suffixes for suf in domain_suffixes(name))


def parse_adguard_filter(text: str) -> tuple[set[str], set[str], set[str]]:
    blocked: set[str] = set()
    exact: set[str] = set()
    suffix: set[str] = set()
    for line in text.splitlines():
        match = ADGUARD_RULE_RE.fullmatch(line.strip())
        if not match:
            continue
        exception, anchor, domain = match.groups()
        domain = domain.lower().strip(".")
        if not domain or ".." in domain:
            continue
        if exception:
            (exact if anchor == "|" else suffix).add(domain)
        elif anchor == "||":
            blocked.add(domain)
    blocked = {name for name in blocked if not covered(name, suffix)}
    exact = {name for name in exact if covered(name, blocked)}
    suffix = {name for name in suffix if covered(name, blocked)}
    return blocked, exact, suffix


def allowed_prefix_regex(exact: set[str], suffix: set[str]) -> str:
    endings = {name[::-1] for name in exact | suffix} | {""}
    subtrees = {(f".{name}")[::-1] for name in suffix}

    def alternatives(path: str, children: set[str]) -> list[str]:
        if path in subtrees:
            return []
        next_chars = {word[len(path)] for word in children if len(word) > len(path)}
        variants = [""] if path not in endings else []
        escaped = "".join(re.escape(char) for char in sorted(next_chars))
        variants.append(f".*[^{escaped}]" if escaped else ".+")
        for char in sorted(next_chars):
            next_path = path + char
            nested = alternatives(next_path, {word for word in children if word.startswith(next_path)})
            if nested:
                variants.append(f"(?:{'|'.join(nested)}){re.escape(char)}")
        return variants

    return "(?:" + "|".join(alternatives("", endings | subtrees)) + ")"


def compile_adblock_domains(blocked: set[str], exact: set[str], suffix: set[str]) -> list[str]:
    affected: dict[str, tuple[set[str], set[str]]] = {}
    for exclusions, index in ((exact, 0), (suffix, 1)):
        for name in exclusions:
            for parent in domain_suffixes(name):
                if parent in blocked:
                    relative = name[: -len(parent)].removesuffix(".")
                    affected.setdefault(parent, (set(), set()))[index].add(relative)

    result = [f"domain:{name}" for name in blocked - affected.keys()]
    for parent, (exact_names, suffix_names) in affected.items():
        if "" in suffix_names:
            continue
        if "" not in exact_names:
            result.append(f"full:{parent}")
        allowed = allowed_prefix_regex(exact_names, suffix_names)
        result.append(rf"regexp:^{allowed}\.{re.escape(parent)}$")
    return sorted(result)


def parse_qd_yaml(path: pathlib.Path) -> dict[str, list[str]]:
    domains: set[str] = set()
    networks: set[str] = set()
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        item = line.strip()
        if not item.startswith("- "):
            continue
        item = item[2:].strip()
        if item.startswith(("'", '"')) and item.endswith(item[0]):
            item = item[1:-1]
        kind, _, remainder = item.partition(",")
        value, _, target = remainder.removesuffix(",no-resolve").rpartition(",")
        if not target.strip():
            raise ValueError(f"Missing target in {path.name}:{number}")
        kind, value = kind.strip(), value.strip()
        if kind == "DOMAIN-SUFFIX" and value:
            domains.add(f"domain:{value}")
        elif kind == "DOMAIN-REGEX" and value:
            domains.add(f"regexp:{value}")
        elif kind in ("IP-CIDR", "IP-CIDR6"):
            networks.add(str(ipaddress.ip_network(value)))
        elif kind == "GEOIP" and value == "RU" and path.stem == "direct-ru":
            continue
        else:
            raise ValueError(f"Unsupported rule in {path.name}:{number}")
    if not domains and not networks:
        raise ValueError(f"Empty ruleset: {path.name}")
    return {"domain": sorted(domains), "ip": sorted(networks)}


def parse_geoip_lines(lines: list[str], *, expected_version: int | None = None) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    nets: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    for raw in lines:
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        net = ipaddress.ip_network(line, strict=True)
        if expected_version is not None and net.version != expected_version:
            raise ValueError(f"Unexpected IP family in geoip source: {line} (expected IPv{expected_version})")
        nets.append(net)
    return nets


def geoip_stats(cidrs: list[str]) -> dict[str, int]:
    v4 = [ipaddress.IPv4Network(c) for c in cidrs if ":" not in c]
    v6 = [ipaddress.IPv6Network(c) for c in cidrs if ":" in c]
    v4_cov = sum(n.num_addresses for n in ipaddress.collapse_addresses(v4))
    v6_cov = sum(n.num_addresses for n in ipaddress.collapse_addresses(v6))
    return {
        "ipv4_count": len(v4),
        "ipv6_count": len(v6),
        "ipv4_addresses": v4_cov,
        "ipv6_addresses": v6_cov,
    }


def validate_geoip_guardrails(
    cidrs: list[str],
    prev_cidrs: list[str] | None = None,
) -> dict[str, int]:
    v4: list[ipaddress.IPv4Network] = []
    v6: list[ipaddress.IPv6Network] = []
    for raw in cidrs:
        net = ipaddress.ip_network(raw, strict=True)
        if (
            net.is_private
            or net.is_loopback
            or net.is_link_local
            or net.is_multicast
            or net.is_unspecified
            or net.is_reserved
        ):
            raise ValueError(f"GeoIP guardrail: special/non-public range rejected: {net}")
        if isinstance(net, ipaddress.IPv4Network):
            if net.prefixlen < MIN_IPV4_PREFIX_LEN:
                raise ValueError(f"GeoIP guardrail: IPv4 prefix too wide (< /{MIN_IPV4_PREFIX_LEN}): {net}")
            v4.append(net)
        else:
            if net.prefixlen < MIN_IPV6_PREFIX_LEN:
                raise ValueError(f"GeoIP guardrail: IPv6 prefix too wide (< /{MIN_IPV6_PREFIX_LEN}): {net}")
            v6.append(net)

    if len(v4) < MIN_IPV4_COUNT:
        raise ValueError(f"GeoIP guardrail: IPv4 prefix count too low ({len(v4)} < {MIN_IPV4_COUNT})")
    if len(v6) < MIN_IPV6_COUNT:
        raise ValueError(f"GeoIP guardrail: IPv6 prefix count too low ({len(v6)} < {MIN_IPV6_COUNT})")

    cur = {
        "ipv4_count": len(v4),
        "ipv6_count": len(v6),
        "ipv4_addresses": sum(n.num_addresses for n in ipaddress.collapse_addresses(v4)),
        "ipv6_addresses": sum(n.num_addresses for n in ipaddress.collapse_addresses(v6)),
    }
    if prev_cidrs:
        prev = geoip_stats(prev_cidrs)
        for family in ("ipv4", "ipv6"):
            prev_c = prev[f"{family}_count"]
            cur_c = cur[f"{family}_count"]
            if prev_c > 0 and abs(cur_c - prev_c) / prev_c > MAX_GEOIP_COUNT_DELTA:
                raise ValueError(
                    f"GeoIP guardrail: {family} count delta exceeded {MAX_GEOIP_COUNT_DELTA:.0%} "
                    f"({prev_c} -> {cur_c})"
                )
            prev_cov = prev[f"{family}_addresses"]
            cur_cov = cur[f"{family}_addresses"]
            if prev_cov > 0 and abs(cur_cov - prev_cov) / prev_cov > MAX_GEOIP_COVERAGE_DELTA:
                raise ValueError(
                    f"GeoIP guardrail: {family} coverage delta exceeded {MAX_GEOIP_COVERAGE_DELTA:.0%}"
                )
    return cur


def domain_is_matched_by_adblock_rules(host: str, rules: list[str]) -> bool:
    host = host.lower().strip(".")
    for rule in rules:
        kind, value = rule.split(":", 1)
        if kind == "full" and host == value:
            return True
        if kind == "domain" and (host == value or host.endswith(f".{value}")):
            return True
        if kind == "keyword" and value in host:
            return True
        if kind == "regexp" and re.search(value, host):
            return True
    return False


def validate_adblock_guardrails(
    blocked: set[str],
    exact: set[str],
    suffix: set[str],
    compiled_rules: list[str],
    prev_domains_count: int | None = None,
) -> None:
    if len(blocked) < MIN_ADBLOCK_DOMAINS:
        raise ValueError(f"AdBlock guardrail: too few domains ({len(blocked)} < {MIN_ADBLOCK_DOMAINS})")
    total_exc = len(exact) + len(suffix)
    if total_exc < MIN_ADBLOCK_EXCEPTIONS:
        raise ValueError(f"AdBlock guardrail: too few @@ exceptions ({total_exc} < {MIN_ADBLOCK_EXCEPTIONS})")
    if prev_domains_count and prev_domains_count > 0:
        delta = abs(len(blocked) - prev_domains_count) / prev_domains_count
        if delta > MAX_ADBLOCK_COUNT_DELTA:
            raise ValueError(
                f"AdBlock guardrail: domain count delta exceeded {MAX_ADBLOCK_COUNT_DELTA:.0%} "
                f"({prev_domains_count} -> {len(blocked)})"
            )
    for tld in PUBLIC_SUFFIXES_NEVER_BLOCK:
        if tld in blocked:
            raise ValueError(f"AdBlock guardrail: public suffix blocked: {tld}")
    for host in MUST_ALLOW_DOMAINS:
        if domain_is_matched_by_adblock_rules(host, compiled_rules):
            raise ValueError(f"AdBlock guardrail: critical domain must NOT be blocked: {host}")
    for host in MUST_BLOCK_DOMAINS:
        if not domain_is_matched_by_adblock_rules(host, compiled_rules):
            raise ValueError(f"AdBlock guardrail: control ad domain is NOT blocked: {host}")


def validate_with_xray_binary(xray_bin: pathlib.Path, out_dir: pathlib.Path, tags: dict) -> None:
    rules = []
    for ruleset_id, spec in sorted(tags.items()):
        if spec.get("geosite"):
            rules.append({
                "type": "field",
                "domain": [f"geosite:{spec['geosite']}"],
                "outboundTag": "block" if ruleset_id == "geosite:category-ads-all" else "direct",
            })
        if spec.get("geoip"):
            rules.append({
                "type": "field",
                "ip": [f"geoip:{spec['geoip']}"],
                "outboundTag": "direct",
            })
    config = {
        "inbounds": [{"tag": "socks-in", "listen": "127.0.0.1", "port": 10808, "protocol": "socks"}],
        "outbounds": [
            {"tag": "direct", "protocol": "freedom"},
            {"tag": "block", "protocol": "blackhole"},
        ],
        "routing": {"domainStrategy": "AsIs", "rules": rules},
    }
    with tempfile.TemporaryDirectory() as work:
        cfg_path = pathlib.Path(work) / "test-config.json"
        cfg_path.write_text(json.dumps(config), encoding="utf-8")
        env = dict(os.environ)
        env["XRAY_LOCATION_ASSET"] = str(out_dir.resolve())
        proc = subprocess.run(
            [str(xray_bin.resolve()), "run", "-test", "-c", str(cfg_path)],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            raise ValueError(f"Xray -test rejected geodata:\n{proc.stdout}\n{proc.stderr}")


def http_get_bytes(url: str, *, headers: dict[str, str] | None = None, max_bytes: int = MAX_UPSTREAM_BYTES) -> bytes:
    req_headers = {"User-Agent": UPSTREAM_USER_AGENT}
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(url, headers=req_headers)
    with urllib.request.urlopen(req, timeout=30) as resp:
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = resp.read(65536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError(f"Upstream response exceeds {max_bytes} bytes: {url}")
            chunks.append(chunk)
    return b"".join(chunks)


def github_latest_commit(repo: str, branch: str) -> tuple[str, str]:
    headers = {"Accept": "application/vnd.github+json"}
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    if token:
        headers["Authorization"] = f"Bearer {token}"
    data = json.loads(http_get_bytes(
        f"https://api.github.com/repos/{repo}/commits/{branch}",
        headers=headers,
        max_bytes=512 * 1024,
    ))
    sha = data["sha"]
    if not re.fullmatch(r"[0-9a-f]{40}", sha):
        raise ValueError(f"Invalid GitHub commit SHA for {repo}@{branch}: {sha!r}")
    commit_date = data["commit"]["committer"]["date"]
    return sha, commit_date


def fetch_upstream_sources() -> tuple[list[str], set[str], set[str], set[str], dict, dict]:
    ip_sha, ip_date = github_latest_commit("ipverse/rir-ip", "master")
    v4_raw = http_get_bytes(
        f"https://raw.githubusercontent.com/ipverse/rir-ip/{ip_sha}/country/ru/ipv4-aggregated.txt",
        max_bytes=2 * 1024 * 1024,
    )
    v6_raw = http_get_bytes(
        f"https://raw.githubusercontent.com/ipverse/rir-ip/{ip_sha}/country/ru/ipv6-aggregated.txt",
        max_bytes=2 * 1024 * 1024,
    )
    v4_nets = parse_geoip_lines(v4_raw.decode("utf-8").splitlines(), expected_version=4)
    v6_nets = parse_geoip_lines(v6_raw.decode("utf-8").splitlines(), expected_version=6)
    geoip_cidrs = [str(n) for n in [*v4_nets, *v6_nets]]
    geoip_meta = {
        "id": "ipverse-rir-ip-ru",
        "license": "CC0-1.0",
        "commit": ip_sha,
        "commit_date": ip_date,
        "ipv4_sha256": sha256_hex(v4_raw),
        "ipv6_sha256": sha256_hex(v6_raw),
        "ipv4_count": len(v4_nets),
        "ipv6_count": len(v6_nets),
    }

    ad_sha, ad_date = github_latest_commit("AdguardTeam/AdGuardSDNSFilter", "gh-pages")
    ad_raw = http_get_bytes(
        f"https://raw.githubusercontent.com/AdguardTeam/AdGuardSDNSFilter/{ad_sha}/Filters/filter.txt",
        max_bytes=MAX_UPSTREAM_BYTES,
    )
    blocked, exact, suffix = parse_adguard_filter(ad_raw.decode("utf-8"))
    ad_meta = {
        "id": "adguard-dns-filter",
        "title": "AdGuard DNS filter",
        "license": "GPL-3.0",
        "commit": ad_sha,
        "commit_date": ad_date,
        "raw_sha256": sha256_hex(ad_raw),
        "domains_count": len(blocked),
        "exception_exact_count": len(exact),
        "exception_suffix_count": len(suffix),
    }
    return geoip_cidrs, blocked, exact, suffix, geoip_meta, ad_meta


def load_local_baseline_sources() -> tuple[list[str], set[str], set[str], set[str], dict, dict]:
    geoip_bytes = LOCAL_GEOIP_RU_TXT.read_bytes()
    geoip_meta_raw = json.loads(LOCAL_GEOIP_RU_META.read_bytes())
    if sha256_hex(geoip_bytes) != geoip_meta_raw["output_sha256"]:
        raise ValueError("Local geoip-ru.txt SHA-256 mismatch")
    geoip_cidrs = [str(n) for n in parse_geoip_lines(geoip_bytes.decode("utf-8").splitlines())]
    geoip_meta = {
        "id": geoip_meta_raw["id"],
        "license": geoip_meta_raw["license"],
        "commit": geoip_meta_raw["commit"],
        "commit_date": geoip_meta_raw["commit_date"],
        "ipv4_count": geoip_meta_raw["ipv4_count"],
        "ipv6_count": geoip_meta_raw["ipv6_count"],
    }

    ad_meta_raw = json.loads(LOCAL_ADBLOCK_META.read_bytes())
    ad_gz = LOCAL_ADBLOCK_GZ.read_bytes()
    if sha256_hex(ad_gz) != ad_meta_raw["snapshot_gz_sha256"]:
        raise ValueError("Local adguard-sdns.json.gz SHA-256 mismatch")
    payload = json.loads(gzip.decompress(ad_gz))
    allowed, excluded = payload["rules"][0]["rules"]
    blocked = set(allowed["domain_suffix"])
    exact = set(excluded["domain"])
    suffix = set(excluded["domain_suffix"])
    ad_meta = {key: ad_meta_raw[key] for key in (
        "id", "title", "license", "commit", "commit_date", "raw_sha256",
        "domains_count", "exception_exact_count", "exception_suffix_count",
    )}
    return geoip_cidrs, blocked, exact, suffix, geoip_meta, ad_meta


def compute_next_serial(prev_serial: int | None, now_utc: datetime | None = None) -> int:
    now = now_utc or datetime.now(timezone.utc)
    day_floor = int(now.strftime("%Y%m%d00"))
    return max((prev_serial or 0) + 1, day_floor)


def load_previous_state(prev_dir: pathlib.Path | None) -> tuple[dict | None, list[str] | None]:
    if prev_dir is None:
        return None, None
    manifest_path = prev_dir / MANIFEST_NAME
    if not manifest_path.is_file():
        return None, None
    prev_manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    prev_cidrs: list[str] | None = None
    geoip_path = prev_dir / "geoip.dat"
    geoip_gz = prev_dir / "geoip.dat.gz"
    if geoip_path.is_file():
        prev_cidrs = decode_geoip_dat(geoip_path.read_bytes()).get("RU")
    elif geoip_gz.is_file():
        prev_cidrs = decode_geoip_dat(gzip.decompress(geoip_gz.read_bytes())).get("RU")
    return prev_manifest, prev_cidrs


def build_ota_release(
    out_dir: pathlib.Path,
    *,
    fetch_upstream: bool,
    prev_dir: pathlib.Path | None = None,
    serial_override: int | None = None,
    sign_key: pathlib.Path | None = None,
    xray_bin: pathlib.Path | None = None,
    force: bool = False,
    qd_dir: pathlib.Path = QD_RULES_DIR,
) -> dict:
    prev_manifest, prev_cidrs = load_previous_state(prev_dir)
    prev_serial = int(prev_manifest["serial"]) if prev_manifest and "serial" in prev_manifest else None
    prev_adblock_count = (
        int(prev_manifest["adblock_source"]["domains_count"])
        if prev_manifest and isinstance(prev_manifest.get("adblock_source"), dict)
        and "domains_count" in prev_manifest["adblock_source"]
        else None
    )

    if fetch_upstream:
        geoip_cidrs, blocked, exact, suffix, geoip_meta, ad_meta = fetch_upstream_sources()
    else:
        geoip_cidrs, blocked, exact, suffix, geoip_meta, ad_meta = load_local_baseline_sources()

    adblock_rules = compile_adblock_domains(blocked, exact, suffix)
    validate_geoip_guardrails(geoip_cidrs, prev_cidrs=prev_cidrs)
    validate_adblock_guardrails(blocked, exact, suffix, adblock_rules, prev_domains_count=prev_adblock_count)

    qd_sources = sorted(qd_dir.glob("*.yaml"))
    specs = {f"qd:{path.stem}": parse_qd_yaml(path) for path in qd_sources}
    specs.update({
        "geosite:ru": {"domain": specs["qd:direct-ru"]["domain"], "ip": []},
        "geoip:ru": {"domain": [], "ip": geoip_cidrs},
        "geosite:openai": {"domain": ["domain:chatgpt.com", "domain:openai.com"], "ip": []},
        "geosite:category-ads-all": {"domain": adblock_rules, "ip": []},
        "geosite:youtube": {"domain": ["domain:googlevideo.com", "domain:youtube.com"], "ip": []},
    })
    if specs.keys() != CATALOG_IDS:
        raise ValueError("Android ruleset sources differ from RuleSetCatalog")

    sites = {xray_code(rid): spec["domain"] for rid, spec in specs.items() if spec["domain"]}
    ips = {xray_code(rid): spec["ip"] for rid, spec in specs.items() if spec["ip"]}
    payloads = {
        "geosite.dat": encode_geodata(sites, encode_domain),
        "geoip.dat": encode_geodata(ips, encode_cidr),
    }
    file_hashes = {name: sha256_hex(data) for name, data in payloads.items()}
    unchanged = bool(
        not force
        and prev_manifest is not None
        and prev_manifest.get("files") == file_hashes
    )

    serial = serial_override if serial_override is not None else compute_next_serial(prev_serial)
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    gz_payloads: dict[str, bytes] = {}
    gz_manifest_meta: dict[str, dict[str, object]] = {}
    for name, raw in payloads.items():
        stem = name.removesuffix(".dat")
        compressed = gzip.compress(raw, compresslevel=6, mtime=0)
        hashed_name = f"{stem}-{file_hashes[name][:12]}.dat.gz"
        gz_payloads[hashed_name] = compressed
        gz_payloads[f"{name}.gz"] = compressed
        gz_manifest_meta[name] = {
            "asset": hashed_name,
            "sha256": sha256_hex(compressed),
            "bytes": len(compressed),
            "raw_bytes": len(raw),
        }

    manifest: dict[str, object] = {
        "version": MANIFEST_VERSION,
        "serial": serial,
        "published_at": now_iso,
        "adblock_source": ad_meta,
        "geoip_source": geoip_meta,
        "files": file_hashes,
        "gz_files": gz_manifest_meta,
        "tags": describe_tags(sites, ips),
    }
    validate_rulesets(manifest, payloads)
    if sign_key is not None:
        sign_manifest(manifest, sign_key)

    out_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=out_dir) as work:
        stage = pathlib.Path(work)
        for name, data in payloads.items():
            (stage / name).write_bytes(data)
        if xray_bin is not None:
            validate_with_xray_binary(xray_bin, stage, manifest["tags"])  # type: ignore[arg-type]
        for name, data in gz_payloads.items():
            (stage / name).write_bytes(data)
        manifest_bytes = (json.dumps(manifest, indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")
        (stage / MANIFEST_NAME).write_bytes(manifest_bytes)
        for item in stage.iterdir():
            item.replace(out_dir / item.name)

    return {
        "changed": not unchanged,
        "serial": serial,
        "signed": sign_key is not None,
        "published_at": now_iso,
        "files": file_hashes,
        "gz_files": gz_manifest_meta,
        "geoip_commit": geoip_meta["commit"],
        "adblock_commit": ad_meta["commit"],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("out_dir", type=pathlib.Path, help="Каталог для готовых OTA-артефактов")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--fetch-upstream", action="store_true", help="Скачать свежие ipverse и AdGuard с GitHub")
    mode.add_argument("--local-baseline", action="store_true", help="Собрать из локального baseline в репозитории")
    parser.add_argument("--previous-dir", type=pathlib.Path, help="Каталог предыдущего релиза для guardrails и serial")
    parser.add_argument("--serial", type=int, help="Явный номер serial (иначе max(prev+1, YYYYMMDD00))")
    parser.add_argument("--sign-key", type=pathlib.Path, help="Закрытый ключ Ed25519 (PEM/DER)")
    parser.add_argument("--xray-bin", type=pathlib.Path, help="Путь к бинарнику xray для прогона `xray run -test`")
    parser.add_argument("--force", action="store_true", help="Пометить выпуск как changed даже без изменения хешей")
    parser.add_argument("--report-json", type=pathlib.Path, help="Сохранить JSON-сводку результата")
    args = parser.parse_args()

    try:
        report = build_ota_release(
            args.out_dir,
            fetch_upstream=args.fetch_upstream,
            prev_dir=args.previous_dir,
            serial_override=args.serial,
            sign_key=args.sign_key,
            xray_bin=args.xray_bin,
            force=args.force,
        )
    except (ValueError, OSError, urllib.error.URLError, subprocess.CalledProcessError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    if args.report_json:
        args.report_json.parent.mkdir(parents=True, exist_ok=True)
        args.report_json.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
