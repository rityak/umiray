#!/usr/bin/env python3
"""Тесты для OTA-компилятора правил и CI guardrails (`build_rulesets_ota.py`)."""

from __future__ import annotations

import base64
from datetime import datetime, timezone
import gzip
import json
import pathlib
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import build_rulesets_ota as ota


class BuildRulesetsOtaTest(unittest.TestCase):
    def test_compute_next_serial_monotonic(self) -> None:
        dt = datetime(2026, 12, 30, 3, 17, tzinfo=timezone.utc)
        self.assertEqual(ota.compute_next_serial(None, dt), 2026123000)
        self.assertEqual(ota.compute_next_serial(1, dt), 2026123000)
        self.assertEqual(ota.compute_next_serial(2026123000, dt), 2026123001)
        self.assertEqual(ota.compute_next_serial(2026123005, dt), 2026123006)

    def test_geoip_guardrails_reject_wide_private_and_large_deltas(self) -> None:
        base_v4 = [f"1.{i // 256}.{i % 256}.0/24" for i in range(5_100)]
        base_v6 = [f"2a00:{i:x}::/48" for i in range(1_100)]
        base = base_v4 + base_v6
        stats = ota.validate_geoip_guardrails(base)
        self.assertEqual(stats["ipv4_count"], 5_100)
        self.assertEqual(stats["ipv6_count"], 1_100)

        # Too-wide IPv4 (/11 < /12)
        with self.assertRaisesRegex(ValueError, "IPv4 prefix too wide"):
            ota.validate_geoip_guardrails(base + ["8.0.0.0/11"])

        # Too-wide IPv6 (/27 < /28)
        with self.assertRaisesRegex(ValueError, "IPv6 prefix too wide"):
            ota.validate_geoip_guardrails(base + ["2a01::/27"])

        # Private/special range rejected
        with self.assertRaisesRegex(ValueError, "special/non-public"):
            ota.validate_geoip_guardrails(base + ["10.0.0.0/24"])

        # >20% count delta rejected
        shrunk = base_v4[:3_500] + base_v6
        with self.assertRaisesRegex(ValueError, "count too low|delta exceeded"):
            ota.validate_geoip_guardrails(shrunk, prev_cidrs=base)

    def test_adblock_guardrails_catch_critical_breaks(self) -> None:
        blocked = {f"ad{i}.ads.example" for i in range(150_000)} | set(ota.MUST_BLOCK_DOMAINS)
        exact = {f"ok{i}.ads.example" for i in range(12)}
        suffix: set[str] = set()
        compiled = ota.compile_adblock_domains(blocked, exact, suffix)
        ota.validate_adblock_guardrails(blocked, exact, suffix, compiled)

        # Blocking gosuslugi.ru must fail
        bad_blocked = blocked | {"gosuslugi.ru"}
        bad_compiled = ota.compile_adblock_domains(bad_blocked, exact, suffix)
        with self.assertRaisesRegex(ValueError, "critical domain must NOT be blocked: gosuslugi.ru"):
            ota.validate_adblock_guardrails(bad_blocked, exact, suffix, bad_compiled)

        # Blocking TLD must fail
        with self.assertRaisesRegex(ValueError, "public suffix blocked: ru"):
            ota.validate_adblock_guardrails(blocked | {"ru"}, exact, suffix, compiled)

        # Missing control ad domain must fail
        missing_ad = blocked - {"doubleclick.net"}
        missing_compiled = ota.compile_adblock_domains(missing_ad, exact, suffix)
        with self.assertRaisesRegex(ValueError, "control ad domain is NOT blocked: doubleclick.net"):
            ota.validate_adblock_guardrails(missing_ad, exact, suffix, missing_compiled)

        # >20% shrink vs previous release must fail
        with self.assertRaisesRegex(ValueError, "domain count delta exceeded"):
            ota.validate_adblock_guardrails(blocked, exact, suffix, compiled, prev_domains_count=220_000)

    def test_local_baseline_build_sign_and_unchanged_detection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            key = root / "ota.pem"
            pub = root / "ota.pub.pem"
            subprocess.check_call(["openssl", "genpkey", "-algorithm", "ED25519", "-out", str(key)],
                                  stderr=subprocess.DEVNULL)
            subprocess.check_call(["openssl", "pkey", "-in", str(key), "-pubout", "-out", str(pub)],
                                  stderr=subprocess.DEVNULL)

            out1 = root / "out1"
            rep1 = ota.build_ota_release(out1, fetch_upstream=False, sign_key=key)
            self.assertTrue(rep1["changed"])
            self.assertTrue(rep1["signed"])
            manifest = json.loads((out1 / ota.MANIFEST_NAME).read_text(encoding="utf-8"))
            self.assertEqual(manifest["version"], 4)
            self.assertEqual(manifest["signature_alg"], "Ed25519")
            self.assertIn("published_at", manifest)
            self.assertIn("gz_files", manifest)
            self.assertEqual(len(manifest["tags"]), 17)

            # Verify Ed25519 signature via openssl
            payload_file = root / "payload.json"
            sig_file = root / "sig.bin"
            payload_file.write_bytes(ota.canonical_manifest_payload(manifest))
            sig_file.write_bytes(base64.b64decode(manifest["signature_b64"]))
            subprocess.check_call([
                "openssl", "pkeyutl", "-verify", "-rawin", "-pubin", "-inkey", str(pub),
                "-sigfile", str(sig_file), "-in", str(payload_file),
            ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

            # Verify hashed .dat.gz decompresses byte-for-byte to raw .dat
            for name in ota.GEO_DATA_FILES:
                asset = manifest["gz_files"][name]["asset"]
                raw = (out1 / name).read_bytes()
                self.assertEqual(gzip.decompress((out1 / asset).read_bytes()), raw)

            # Second run with same inputs against previous dir -> changed=False
            out2 = root / "out2"
            rep2 = ota.build_ota_release(out2, fetch_upstream=False, prev_dir=out1, sign_key=key)
            self.assertFalse(rep2["changed"])
            self.assertGreater(rep2["serial"], rep1["serial"])


if __name__ == "__main__":
    unittest.main()
