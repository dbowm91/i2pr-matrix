use i2pr_matrix_client_policy::{
    ConnectError, ConnectGate, Homeserver, LoopbackProxy, MAX_CONNECT_HEAD_BYTES, PolicyError,
};
use std::cell::Cell;

fn host() -> String {
    format!("{}.b32.i2p", "a".repeat(52))
}

fn another_host() -> String {
    format!("{}q.b32.i2p", "a".repeat(51))
}

fn connect(authority: &str, header_host: &str) -> Vec<u8> {
    format!("CONNECT {authority} HTTP/1.1\r\nHost: {header_host}\r\n\r\n").into_bytes()
}

fn gate() -> ConnectGate {
    ConnectGate::new(Homeserver::parse(&format!("https://{}", host())).unwrap())
}

#[test]
fn canonical_origin_is_explicit_and_https_only() {
    let host = host();
    let implicit = Homeserver::parse(&format!("https://{host}")).unwrap();
    let explicit = Homeserver::parse(&format!("https://{host}:443/")).unwrap();
    assert_eq!(implicit, explicit);
    assert_eq!(implicit.base_url(), format!("https://{host}:443/"));
    assert_eq!(
        Homeserver::parse(&format!("https://{host}:8448"))
            .unwrap()
            .authority()
            .port()
            .get(),
        8448
    );
    for origin in [
        format!("http://{host}"),
        format!("https://{host}:0"),
        format!("https://{host}:0443"),
        format!("https://{host}:65536"),
        format!("https://{host}:443:443"),
        format!("https://user@{host}"),
        format!("https://{host}/_matrix"),
        format!("https://{host}/?query"),
        format!("https://{host}#fragment"),
        format!("https://{host}."),
        format!("https://{host}%00"),
        format!("https://{}.b32.i2p", "b".repeat(52)),
        "https://alias.i2p".to_owned(),
        "https://127.0.0.1:443".to_owned(),
        "https://[::1]:443".to_owned(),
        "https://matrix.example".to_owned(),
    ] {
        assert_eq!(Homeserver::parse(&origin), Err(PolicyError::InvalidOrigin));
    }
}

#[test]
fn proxy_address_must_be_a_literal_local_socket() {
    assert_eq!(
        LoopbackProxy::parse("127.0.0.1:8123").unwrap().url(),
        "http://127.0.0.1:8123"
    );
    assert_eq!(
        LoopbackProxy::parse("[::1]:8123").unwrap().url(),
        "http://[::1]:8123"
    );
    for endpoint in [
        "localhost:8123",
        "127.0.0.1:0",
        "0.0.0.0:8123",
        "192.0.2.1:8123",
        "[::]:8123",
        "[::1%1]:8123",
        "[::ffff:127.0.0.1]:8123",
        "http://127.0.0.1:8123",
    ] {
        assert_eq!(
            LoopbackProxy::parse(endpoint),
            Err(PolicyError::InvalidProxy)
        );
    }
}

#[test]
fn exactly_one_scoped_dial_and_terminal_failure() {
    let gate = gate();
    let authority = format!("{}:443", host());
    let head = connect(&authority, &authority);
    let calls = Cell::new(0);
    let result = gate.route(&head, |route| {
        calls.set(calls.get() + 1);
        assert_eq!(route.host(), host());
        assert_eq!(route.port().get(), 443);
        Ok::<_, ()>(17)
    });
    assert_eq!(result, Ok(17));
    assert_eq!(calls.get(), 1);
    assert_eq!(
        gate.route(&head, |_| {
            calls.set(calls.get() + 1);
            Err::<(), _>("unavailable")
        }),
        Err(ConnectError::Dial("unavailable"))
    );
    assert_eq!(calls.get(), 2);
}

#[test]
fn external_and_cross_origin_attempts_never_dial() {
    let gate = gate();
    let authority = format!("{}:443", host());
    let other = format!("{}:443", another_host());
    for (target, header_host) in [
        ("matrix.example:443", "matrix.example:443"),
        ("127.0.0.1:443", "127.0.0.1:443"),
        (other.as_str(), other.as_str()),
        (authority.as_str(), other.as_str()),
        ("user@matrix.example:443", "matrix.example:443"),
        ("https://matrix.example:443", "matrix.example:443"),
    ] {
        assert!(matches!(
            gate.route::<(), ()>(&connect(target, header_host), |_| panic!("must not dial")),
            Err(ConnectError::Rejected(_))
        ));
    }
    let wrong_port = format!("{}:8448", host());
    assert_eq!(
        gate.admit(&connect(&wrong_port, &wrong_port)),
        Err(PolicyError::ForbiddenRoute)
    );
}

#[test]
fn ambiguous_or_body_bearing_connect_heads_fail_closed() {
    let gate = gate();
    let authority = format!("{}:443", host());
    for raw in [
        format!("CONNECT {authority} HTTP/1.1\r\n\r\n"),
        format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\nhost: {authority}\r\n\r\n"),
        format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\nContent-Length: 0\r\n\r\n"),
        format!(
            "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\nTransfer-Encoding: chunked\r\n\r\n"
        ),
        format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\nbody"),
        format!("CONNECT {authority} HTTP/1.1\r\n Host: {authority}\r\n\r\n"),
        format!("CONNECT {authority} HTTP/1.1\nHost: {authority}\n\n"),
        format!("GET https://{authority}/ HTTP/1.1\r\nHost: {authority}\r\n\r\n"),
        format!(
            "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\nProxy-Authorization: secret\r\n\r\n"
        ),
    ] {
        assert!(gate.admit(raw.as_bytes()).is_err());
    }
    assert_eq!(
        gate.admit(&vec![b'a'; MAX_CONNECT_HEAD_BYTES + 1]),
        Err(PolicyError::HeadLimit)
    );
}

#[test]
fn supported_proxy_headers_do_not_expand_authority() {
    let gate = gate();
    let authority = format!("{}:443", host());
    let raw = format!(
        "CONNECT {authority} HTTP/1.1\r\nHOST: {authority}\r\nUser-Agent: matrix-client\r\nProxy-Connection: keep-alive\r\n\r\n"
    );
    assert_eq!(
        gate.admit(raw.as_bytes()).unwrap().as_http_authority(),
        authority
    );
}
