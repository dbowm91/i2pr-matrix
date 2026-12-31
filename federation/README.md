# Private federation qualification scaffold

This is an offline configuration and policy fixture for two **isolated** Synapse
homeservers. It does not install, start, or connect to a homeserver. The two
server identities must be distinct, canonical 52-character Base32 I2P
destination hashes with the explicit port `:8448`. The hashes are syntactic
identities, not evidence that a router knows those destinations.

The initial target is a closed two-member federation over I2P streams, not a
gateway to ordinary internet Matrix. Matrix event authentication, signing and
TLS are retained. A private CA is appropriate for this finite lab; it is not a
solution to trust in an open I2P-native federation.

## Render and check the fixture

Python 3.10+; no third-party dependencies. The following generates two
**synthetic**, case-independent identities without performing any network I/O:

```sh
A="$(python3 -c 'import base64; print(base64.b32encode(bytes([1])*32).decode().lower().rstrip("=")+".b32.i2p:8448")')"
B="$(python3 -c 'import base64; print(base64.b32encode(bytes([2])*32).decode().lower().rstrip("=")+".b32.i2p:8448")')"
python3 federation/synapse_lab.py "$A" "$B"
python3 federation/synapse_lab.py "$A" "$B" --check-connect "$B"
python3 federation/synapse_lab.py "$A" "$B" --check-connect matrix.org:8448
python3 -m unittest discover -s federation -p 'test_*.py'
```

The second command returns zero for an exact allowed authority; the third
returns one for a denied target. Invalid configuration exits two. These checks
only exercise the fixture's destination parser and exact two-member allowlist,
not a real CONNECT proxy. The renderer emits JSON (also valid YAML flow syntax)
containing per-server configuration **overlays**, an expected certificate SAN
for each destination, a destination hash mapping, and mandatory isolation
requirements. It does not read or create keys, resolve I2P names, access the
network, or generate a complete deployable Synapse configuration. Replace
synthetic names with the actual authenticated destinations in a future
controlled lab. Do not treat the fixture as a production security boundary.

## Why an explicit port

Matrix federation normally retrieves an HTTPS `.well-known` delegation or
resolves DNS SRV/A/AAAA records. Current Synapse's federation agent takes the
explicit-port branch without either well-known or SRV lookup and hands the
original hostname/port to the outbound HTTP CONNECT endpoint if configured.
TLS then authenticates the server hostname above that tunnel. This is a
source-level finding that must be verified against the exact release selected
for the qualification.

- [Matrix federation discovery](https://spec.matrix.org/v1.19/server-server-api/#resolving-server-names)
- [Synapse federation transport source](https://github.com/element-hq/synapse/blob/develop/synapse/http/federation/matrix_federation_agent.py)
- [Synapse proxy coverage](https://element-hq.github.io/synapse/latest/setup/forward_proxy.html)
- [Synapse configuration reference](https://element-hq.github.io/synapse/latest/usage/configuration/config_documentation.html)
- [I2P naming and address book](https://www.i2p.net/en/docs/overview/naming/)

## Required lab topology and controls (not provided by this scaffold)

1. Pin a supported Synapse release and its dependencies. Use two fresh,
   separate state directories and network namespaces or disposable VMs,
   each containing its own homeserver and locally scoped connector. No
   application process may have access to the host network, ordinary DNS,
   a default route, or a clearnet outproxy. Verify network isolation before
   installing/running either server. The router transport, if separately
   qualified, must reach only its private simulated network for this test.
   Do not launch publicly reachable peers from this fixture.
2. Provision distinct persistent I2P destination keys and separate Matrix
   server signing keys. Produce the lab CA and two TLS certificates with
   the exact DNS SANs listed in the plan. Keep TLS keys and CA private key
   out of repository, logs, fixture records and application guest access.
   Mount only the CA certificate at `/run/i2pr-matrix-lab/ca.pem` and only
   each server's own certificate chain and key at its named paths. TLS
   verification is required; no verification whitelist or blanket exception.
3. Generate each base configuration from the pinned release in its own
   fresh state directory, apply only the appropriate overlay, and audit the
   combined config before start. Supply isolated database, media, signing,
   logging and local account provisioning settings. Do not merge into an
   existing server config; additional app services, SAML/SSO, email,
   CAPTCHA, external storage, external metrics or any other auxiliary
   network endpoint must remain absent. Remove inherited proxy environment
   variables, including `NO_PROXY`, from the application environment.
   Verify actual parsed options and no extra listeners. Public registration,
   push notifications, stats, URL preview, 3PID lookup and TURN are disabled;
   `push.enabled=false` also disables unread-count computation in Synapse.
4. Each namespace has its own loopback HTTPS listener at 8448 and loopback
   CONNECT endpoint at 4444. The connector may accept only an exact
   allowlisted authority, including port. It must reach the corresponding
   authenticated I2P destination via the canonical private AppHost SAM
   stream seam, with no host/DNS/direct fallback or general HTTP proxy.
   TLS passes end-to-end untouched. The inbound acceptor forwards only
   the intended service's stream into its isolated loopback listener,
   never guest-controlled arbitrary local sockets. The CA trust anchor alone
   does not demonstrate correct destination binding.
5. The two Matrix signing identities include the port; the whitelist must
   contain those exact identities, including self, on both homeservers.
   Disable public key notaries with an empty trusted-key-server list. Peer
   signing-key fetches then use the same restricted federation route.
   The whitelist does not by itself prevent rooms involving foreign users
   or arbitrary requests from features outside the proxy coverage. Network
   policy remains mandatory and fail-closed.

The eventual I2PR companion integration must use the canonical app host,
not silently grant a guest general socket or filesystem privileges. A
listener/dialer and process supervisor implementing these properties do not
yet exist here.

## Acceptance checks for a future runtime qualification

- Observe actual proxy requests for both server identities; they must carry
  the configured I2P authority. Verify no DNS A/AAAA/SRV, no well-known
  request and no direct connection, including on startup, refusal and
  reconnect.
- Verify success with the correct CA and certificate SAN. Reject wrong CA,
  wrong hostname, expired certificates, a mismatched destination mapping,
  and unauthorized peers before delivering application data.
- From separate local test accounts, discover supported API versions,
  create and join a room in both directions, exchange signed events,
  fetch signing keys directly, sync encrypted messages, and fetch remote
  media. Verify successful application receipts and state changes on both
  homeservers, not just proxy byte counts.
- Disconnect and reconnect the controlled stream; verify bounded recovery
  and no direct or alternate transport fallback. Probe non-I2P destinations,
  IP literals, unexpected authorities/ports and redirects; all must fail
  closed. Capture both the proxy's accepted/rejected routes and independent
  network-policy observations. Test that disabled ancillary services
  cannot issue requests on an alternate connection path.
- Keep Matrix homeserver presence, room membership and event timing
  metadata expectations explicit. Transport privacy does not erase
  federation-level metadata.

Current qualification is Python policy/configuration fixture only. No actual
homeserver, private I2P router, network isolation, TLS connection, event
delivery, or federation interoperability has been demonstrated.
