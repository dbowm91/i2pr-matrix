# i2pr-matrix

An I2P-native Matrix client and federation companion for [I2PR](https://github.com/dbowm91/i2pr).

This is an early development foundation, not a functioning Matrix client or homeserver. It targets local operator-controlled Matrix communication and eventually federation between I2P destinations only, with no ordinary internet routing or DNS fallback.

## Available now

- `i2pr-matrix-client-policy`: a dependency-free Rust library for a fixed HTTPS homeserver on a canonical standard Base32 I2P destination. It gates a bounded complete CONNECT request to the exact configured host and port, validates a literal loopback proxy address, and exposes a scoped connector callback with no fallback. Its separate one-shot standalone loopback relay accepts one connection and uses an injected already-established local stream, without any outbound dial or TLS termination.
- [Managed Matrix transport probe](managed-probe/README.md): a separate development-only signed AppHost/SAM fixture for a scoped local stream and controlled private-CA TLS verification fixture.
- [Synapse federation fixture](federation/README.md): an offline Python renderer and allowlist checker for the configuration of two distinct I2P-only Matrix homeservers. It issues no network request or starts any homeserver.

## Verify

Rust 1.89 or newer and Python 3.10 or newer:

```sh
cargo fmt --all --check
cargo clippy --workspace --locked --all-targets -- -D warnings
cargo test --workspace --locked
python3 -B -m unittest discover -s federation -p 'test_*.py' -v
```

The default workspace test suite requires no real I2P peer, Matrix account, certificate, SDK, or homeserver. The separate managed probe generates ephemeral local certificate fixtures.

## Integration boundaries

Read the [client transport](docs/client-transport.md) and the [federation qualification](federation/README.md) documents for current scope. The eventual managed companion should use the I2PR AppHost capability boundary rather than unrestricted socket or DNS access.

Actual Matrix SDK transport, encrypted state, production TLS and federation interoperability, general-purpose I2P stream integration, and independent egress enforcement are not implemented or qualified. The files here are not a substitute for a production network isolation policy.

Licensed under [Apache-2.0](LICENSE).
