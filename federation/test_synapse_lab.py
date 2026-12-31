import base64
import json
from pathlib import Path
import subprocess
import sys
import unittest

import synapse_lab as lab


def fixture_authority(seed: int) -> str:
    digest = bytes([seed]) * 32
    b32 = base64.b32encode(digest).decode().rstrip("=").lower()
    return f"{b32}.b32.i2p:8448"


A, B, C = (fixture_authority(seed) for seed in (1, 2, 3))


class PolicyTests(unittest.TestCase):
    def test_canonical_authority(self):
        a = lab.authority(A)
        self.assertEqual(a.name, A)
        self.assertEqual(a.host, A.split(":")[0])
        self.assertEqual(a.digest_hex, "01" * 32)

    def test_invalid_authorities(self):
        for invalid in (
            A.upper(), A[:-5], A[:-4] + "443", A[:-4] + "08448",
            A.replace(".b32.i2p", ".i2p"), A.replace(".i2p", ".i2p."),
            A.replace(".b32.i2p", ".b32.i2p.example"),
            A.replace(".b32", "= .b32"),
            A[:51] + "b" + A[52:],  # Noncanonical final base32 octet.
            "matrix.example:8448", "127.0.0.1:8448", "[::1]:8448",
            "user@" + A, "https://" + A, A + "/", A + "\x00",
        ):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                lab.authority(invalid)

    def test_distinct_destinations(self):
        with self.assertRaises(ValueError):
            lab.make_plan(A, A)

    def test_exact_connect_policy(self):
        for target in (A, B):
            self.assertTrue(lab.accepts_target(A, B, target))
        for target in (C, "matrix.org:8448", "127.0.0.1:4444", A + "/",
                       A + "\r\nHost: " + B, A[:-4] + "443"):
            self.assertFalse(lab.accepts_target(A, B, target))

    def test_plan_is_symmetric_and_explicit(self):
        plan = lab.make_plan(A, B)
        self.assertEqual(plan["status"], "configuration_only")
        self.assertEqual(plan["actual_federation"], "untested")
        self.assertEqual(plan["network_isolation"], "required_unverified")
        self.assertEqual(plan["connect_policy"]["exact_authorities"], sorted([A, B]))
        self.assertEqual(plan["connect_policy"]["destinations"], {
            A: "01" * 32, B: "02" * 32,
        })
        self.assertEqual(plan["connect_policy"]["dns"], "deny")
        self.assertEqual(plan["connect_policy"]["fallback"], "deny")
        for slot, expected in (("a", A), ("b", B)):
            server = plan["homeservers"][slot]
            config = server["overlay"]
            self.assertEqual(config["server_name"], expected)
            self.assertEqual(server["certificate_san"], expected.split(":")[0])
            self.assertEqual(config["public_baseurl"], f"https://{expected}/")
            self.assertEqual(config["federation_domain_whitelist"], sorted([A, B]))
            self.assertFalse(config["serve_server_wellknown"])
            self.assertEqual(config["https_proxy"], "http://127.0.0.1:4444")
            self.assertEqual(config["http_proxy"], config["https_proxy"])
            self.assertEqual(config["no_proxy_hosts"], [])
            self.assertEqual(config["trusted_key_servers"], [])
            self.assertTrue(config["federation_verify_certificates"])
            self.assertEqual(config["federation_certificate_verification_whitelist"], [])
            self.assertEqual(config["federation_custom_ca_list"], [f"{lab.LAB_ROOT}/ca.pem"])
            listener, = config["listeners"]
            self.assertTrue(listener["tls"])
            self.assertEqual(listener["bind_addresses"], ["127.0.0.1"])
            self.assertEqual(listener["port"], lab.FEDERATION_PORT)

    def test_optional_external_subsystems(self):
        for server in lab.make_plan(A, B)["homeservers"].values():
            config = server["overlay"]
            for key in ("report_stats", "url_preview_enabled", "enable_3pid_lookup",
                        "enable_registration", "enable_registration_captcha"):
                self.assertFalse(config[key])
            self.assertFalse(config["push"]["enabled"])
            self.assertFalse(config["matrix_authentication_service"]["enabled"])
            self.assertEqual(config["app_service_config_files"], [])
            self.assertEqual(config["oidc_providers"], [])
            self.assertEqual(config["turn_uris"], [])
            self.assertEqual(config["matrix_rtc"]["transports"], [])

    def test_deterministic_independent_results(self):
        first = lab.make_plan(A, B)
        second = lab.make_plan(A, B)
        self.assertEqual(first, second)
        first["homeservers"]["a"]["overlay"]["federation_domain_whitelist"].clear()
        self.assertEqual(second["homeservers"]["a"]["overlay"]["federation_domain_whitelist"], sorted([A, B]))
        self.assertEqual(first["homeservers"]["b"]["overlay"]["federation_domain_whitelist"], sorted([A, B]))


class EntryPointTests(unittest.TestCase):
    def run_cli(self, *args):
        path = Path(__file__).with_name("synapse_lab.py")
        return subprocess.run(
            [sys.executable, "-B", str(path), *args],
            capture_output=True, text=True, check=False, timeout=10,
        )

    def test_render_cli(self):
        result = self.run_cli(A, B)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout), lab.make_plan(A, B))

    def test_connect_cli(self):
        for target, code in ((B, 0), (C, 1), ("matrix.org:443", 1)):
            result = self.run_cli(A, B, "--check-connect", target)
            self.assertEqual(result.returncode, code, result.stderr)
            self.assertEqual(json.loads(result.stdout), {
                "allowed": code == 0, "fixture_only": True,
            })

    def test_invalid_configuration_cli(self):
        result = self.run_cli(A, A)
        self.assertEqual(result.returncode, 2)
        self.assertFalse(result.stdout)
        self.assertIn("destinations must be distinct", result.stderr)


if __name__ == "__main__":
    unittest.main()
