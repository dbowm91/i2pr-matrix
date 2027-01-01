# Matrix client transport

This initial client policy is deliberately dependency-free and has no socket,
router, Matrix SDK or TLS implementation in its policy layer. It accepts one explicitly
configured HTTPS root, only a canonical standard 52-character
`.b32.i2p` destination hash, and one nonzero port. A CONNECT head must target
exactly that origin and carry its matching Host. No hostname aliases, extended
base32, fallback contacts, discovery or redirects are supported. The gate
validates one complete head of at most 4096 bytes, not an incremental
stream or a body. The current Hyper-util CONNECT implementation sends
matching explicit-port target and Host values; the selected client build
must be tested at the wire boundary. Its injected
connector is invoked once after admission; failure is terminal. An adapter
must still establish authenticated I2P routing and TLS, own stream lifetimes,
and enforce deadlines and resource bounds.

The standalone loopback proxy endpoint type distinguishes local IPC from the
Matrix destination. It is not proof that a proxy is trustworthy or that a
socket listener exists. A separate one-shot relay module provides a standalone fixture listener; it is not a production daemon or a managed AppHost adapter.

## Next integration

The native [matrix-sdk ClientBuilder](https://docs.rs/matrix-sdk/latest/matrix_sdk/struct.ClientBuilder.html)
supports explicit homeserver URL, custom Reqwest client,
`disable_well_known_lookup(true)` and `respect_login_well_known(false)`.
Pin compatible SDK and Reqwest versions, and qualify their dependency graph
before enabling this adapter. Keep the SDK's E2EE, device stores and sync
handling rather than implementing Matrix cryptography locally.

For a standalone client, a private per-account listener may accept CONNECT
for its explicit origin. Use a single unconditional explicit HTTP proxy,
disable system proxy and bypass settings, reject DNS resolution outside
the router, allow HTTPS only, deny all HTTP redirects, and trust only the
configured private CA with ordinary hostname verification. Do not use a
selective proxy that returns no proxy for rejected URLs. A denied route or
failed SAM stream must never be retried directly. The reverse proxy must not
terminate or inspect client TLS. A protected local IPC/authentication and
OS egress boundary are required independently of configuration. Loopback
alone does not authenticate a client or a transport. Do not log account
tokens, raw requests, destinations or local state.

The managed AppHost guest must **not** acquire arbitrary TCP socket, DNS or
listener permissions for SDK compatibility. The current
[i2pr-app-sdk](https://github.com/dbowm91/i2pr/tree/main/crates/i2pr-app-sdk)
has an inherited channel, `AppSession::open(AppService::Sam)`,
`send` and `next_event` with host-supplied capability grants. This is
not a ready Reqwest connector. The adapter must carry one account-scoped
SAM session and supervised streams, correctly preserve partial bytes and
handle cancellation, closure and bounded stream ownership. A separate
transport adapter or an explicitly mediated local service is needed; do
not assume a managed child may connect to the host's loopback service.
The SDK's `LocalService` capability is for publishing services, not an
arbitrary connect capability. Keep the UI/control API independent of
the data plane, consistent with the companion applications and Prop 170.

The first client qualification should exercise login, `/sync`, an encrypted
room and homeserver-proxied media with two local fixture accounts over a
controlled I2P stream. Verify valid CA and hostname success, bad CA and
wrong hostname failure, redirect and login well-known refusal, same-origin
route rejection for alternate hosts/ports, proxy loss without fallback,
long-poll timeout/reconnect, and no DNS/IP/outbound socket escape. Separate
the per-account encrypted state and key handling; never pass credentials
on CLI arguments. Push, OIDC/identity services, URL previews, remote media
URLs, WebRTC/TURN/STUN, and ordinary public federation remain out of scope.

No live I2P traffic, real account, network sandbox, SDK runtime, TLS, or
Matrix interoperability is qualified by the policy crate's mock tests.

## Standalone one-shot relay

`relay::OneShotRelay` binds a literal loopback socket and accepts just one connection before dropping the listener. It admits exactly the policy-configured CONNECT authority, invokes a supplied local stream opener once, and returns a local status before forwarding opaque bidirectional bytes with bounded buffers and half-close propagation. Split heads and bounded coalesced tunnel bytes are handled. The relay does not create an outbound socket, resolve a name, terminate TLS, or retry a failed opener. Cancellation and an absolute deadline apply to accept, header, response and relay work; the caller-provided synchronous opener must cooperate with both. `LocalStream` accepts already-established loopback TCP streams, not a general dialer or proof of SAM negotiation. A production authenticated local IPC boundary, managed host integration, reusable bounded admission, TLS and Matrix qualification remain separate. Run `cargo test -p i2pr-matrix-client-policy --test relay --locked` for the offline two-endpoint fixtures.

## Managed private TLS fixture

The development-only managed probe exercises certificate-verified TLS 1.3
with the fixed scoped private SAM stream: an ephemeral private CA, canonical
Base32 SAN, ordinary hostname verification, and HTTP/1.1 ALPN. It uses a
controlled local versions-path request/JSON response and requires typed
unknown issuer and wrong SAN rejection before any application bytes. Its
signed Secured fixture retains the SAM-only grant and original resource
ceilings. It does not supply a Matrix SDK transport, production certificate
provisioning, a reusable stream adapter or a federation server.
