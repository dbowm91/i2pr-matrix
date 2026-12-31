"""Render and inspect a two-homeserver, I2P-only Synapse lab plan.

This module neither starts homeservers nor opens sockets. The resulting
configuration is an overlay for an isolated, operator-prepared lab.
"""

import argparse
import base64
import binascii
import json
import re
import sys
from typing import NamedTuple


FEDERATION_PORT = 8448
PROXY_PORT = 4444
LAB_ROOT = "/run/i2pr-matrix-lab"
ADDRESS = re.compile(r"([a-z2-7]{52})\.b32\.i2p:8448", re.ASCII)


class Authority(NamedTuple):
    name: str
    host: str
    digest_hex: str


def authority(value: str) -> Authority:
    """Accept only a canonical 32-byte destination hash and explicit port."""
    if not isinstance(value, str):
        raise ValueError("authority must be text")
    match = ADDRESS.fullmatch(value)
    if match is None:
        raise ValueError("expected a canonical .b32.i2p authority on port 8448")
    label = match.group(1)
    try:
        digest = base64.b32decode(label.upper() + "====")
    except binascii.Error:
        raise ValueError("invalid I2P destination hash") from None
    if len(digest) != 32 or base64.b32encode(digest).decode().rstrip("=").lower() != label:
        raise ValueError("noncanonical I2P destination hash")
    return Authority(value, value.rsplit(":", 1)[0], digest.hex())


def _pair(home_a: str, home_b: str) -> tuple[Authority, Authority]:
    a, b = authority(home_a), authority(home_b)
    if a == b:
        raise ValueError("homeserver destinations must be distinct")
    return a, b


def accepts_target(home_a: str, home_b: str, target: str) -> bool:
    """Fixture-only check for an exact CONNECT authority, not a proxy."""
    a, b = _pair(home_a, home_b)
    try:
        return authority(target) in (a, b)
    except ValueError:
        return False


def _render(local: Authority, peers: list[str], slot: str) -> dict:
    root = f"{LAB_ROOT}/{slot}"
    local_proxy = f"http://127.0.0.1:{PROXY_PORT}"
    return {
        "server_name": local.name,
        "public_baseurl": f"https://{local.name}/",
        "serve_server_wellknown": False,
        "listeners": [
            {
                "port": FEDERATION_PORT,
                "type": "http",
                "tls": True,
                "bind_addresses": ["127.0.0.1"],
                "x_forwarded": False,
                "resources": [{"names": ["client", "federation"], "compress": False}],
            }
        ],
        "tls_certificate_path": f"{root}/tls-chain.pem",
        "tls_private_key_path": f"{root}/tls-key.pem",
        "federation_verify_certificates": True,
        "federation_certificate_verification_whitelist": [],
        "federation_custom_ca_list": [f"{LAB_ROOT}/ca.pem"],
        "federation_client_minimum_tls_version": "1.2",
        "federation_domain_whitelist": peers,
        "trusted_key_servers": [],
        "http_proxy": local_proxy,
        "https_proxy": local_proxy,
        "no_proxy_hosts": [],
        "enable_registration": False,
        "enable_registration_captcha": False,
        "enable_3pid_lookup": False,
        "url_preview_enabled": False,
        "report_stats": False,
        "push": {"enabled": False},
        "oidc_providers": [],
        "cas_config": {"enabled": False},
        "app_service_config_files": [],
        "matrix_authentication_service": {"enabled": False},
        "turn_uris": [],
        "matrix_rtc": {"transports": []},
    }


def make_plan(home_a: str, home_b: str) -> dict:
    a, b = _pair(home_a, home_b)
    peers = sorted([a.name, b.name])
    return {
        "schema_version": 1,
        "status": "configuration_only",
        "actual_federation": "untested",
        "network_isolation": "required_unverified",
        "connect_policy": {
            "exact_authorities": peers,
            "transport": "i2p_stream_only",
            "fallback": "deny",
            "dns": "deny",
            "destinations": {a.name: a.digest_hex, b.name: b.digest_hex},
        },
        "homeservers": {
            "a": {"certificate_san": a.host, "overlay": _render(a, peers.copy(), "a")},
            "b": {"certificate_san": b.host, "overlay": _render(b, peers.copy(), "b")},
        },
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("home_a")
    parser.add_argument("home_b")
    parser.add_argument("--check-connect", metavar="AUTHORITY")
    args = parser.parse_args(argv)
    try:
        if args.check_connect is not None:
            allowed = accepts_target(args.home_a, args.home_b, args.check_connect)
            print(json.dumps({"allowed": allowed, "fixture_only": True}, sort_keys=True))
            return 0 if allowed else 1
        print(json.dumps(make_plan(args.home_a, args.home_b), indent=2, sort_keys=True))
        return 0
    except ValueError as exc:
        print(f"invalid lab configuration: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
