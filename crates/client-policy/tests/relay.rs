use i2pr_matrix_client_policy::{
    ConnectGate, Homeserver,
    relay::{LocalStream, OneShotRelay, Outcome},
};
use std::{
    io::{Read, Write},
    net::{Shutdown, TcpListener, TcpStream},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

fn authority() -> String {
    format!("{}.b32.i2p:443", "a".repeat(52))
}
fn relay() -> OneShotRelay {
    let home = Homeserver::parse(&format!("https://{}", authority())).unwrap();
    OneShotRelay::bind("127.0.0.1:0".parse().unwrap(), ConnectGate::new(home)).unwrap()
}
fn pair() -> (LocalStream, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let peer = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (channel, _) = listener.accept().unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    peer.set_write_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    (LocalStream::new(channel).unwrap(), peer)
}
fn request(target: &str) -> String {
    format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n")
}
fn connect(address: std::net::SocketAddr) -> TcpStream {
    let stream = TcpStream::connect(address).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream
}
fn response(socket: &mut TcpStream) -> String {
    let mut data = Vec::new();
    while !data.ends_with(b"\r\n\r\n") {
        assert!(data.len() < 256);
        let mut byte = [0];
        socket.read_exact(&mut byte).unwrap();
        data.push(byte[0]);
    }
    String::from_utf8(data).unwrap()
}

#[test]
fn split_head_coalesced_payload_and_bidirectional_half_close() {
    let relay = relay();
    let address = relay.local_addr().unwrap();
    let (channel, mut peer) = pair();
    let owner = thread::spawn(move || {
        relay
            .serve_one(
                Instant::now() + Duration::from_secs(5),
                &AtomicBool::new(false),
                |route, _, _| {
                    assert_eq!(route.as_http_authority(), authority());
                    Ok(channel)
                },
            )
            .unwrap()
    });
    let mut client = connect(address);
    let request = request(&authority());
    let split = request.len() - 2;
    client.write_all(&request.as_bytes()[..split]).unwrap();
    thread::sleep(Duration::from_millis(10));
    let mut coalesced = request.as_bytes()[split..].to_vec();
    coalesced.extend_from_slice(&[0x16, 0x03, 0x03, 0, 0xff]);
    client.write_all(&coalesced).unwrap();
    assert!(response(&mut client).starts_with("HTTP/1.1 200"));
    let mut bytes = [0; 5];
    peer.read_exact(&mut bytes).unwrap();
    assert_eq!(bytes, [0x16, 0x03, 0x03, 0, 0xff]);
    assert!(
        TcpStream::connect(address).is_err(),
        "second admission allowed"
    );
    let long = vec![0x7f; 40000];
    client.write_all(&long).unwrap();
    client.shutdown(Shutdown::Write).unwrap();
    let mut got = Vec::new();
    peer.read_to_end(&mut got).unwrap();
    assert_eq!(got, long);
    peer.write_all(&[0x17, 0x03, 0x03, 0, 0xfe]).unwrap();
    peer.shutdown(Shutdown::Write).unwrap();
    let mut got = Vec::new();
    client.read_to_end(&mut got).unwrap();
    assert_eq!(got, [0x17, 0x03, 0x03, 0, 0xfe]);
    assert_eq!(owner.join().unwrap(), Outcome::Complete);
}

#[test]
fn refusal_never_opens_and_failed_open_never_retries() {
    for target in ["example.invalid:443".to_owned(), authority()] {
        let valid = target == authority();
        let relay = relay();
        let address = relay.local_addr().unwrap();
        let owner = thread::spawn(move || {
            let calls = std::cell::Cell::new(0);
            let result = relay
                .serve_one(
                    Instant::now() + Duration::from_secs(5),
                    &AtomicBool::new(false),
                    |_, _, _| {
                        calls.set(calls.get() + 1);
                        Err(std::io::ErrorKind::ConnectionRefused.into())
                    },
                )
                .unwrap();
            assert_eq!(calls.get(), usize::from(valid));
            result
        });
        let mut client = connect(address);
        client.write_all(request(&target).as_bytes()).unwrap();
        let result = response(&mut client);
        if valid {
            assert!(result.starts_with("HTTP/1.1 502"));
            assert_eq!(owner.join().unwrap(), Outcome::OpenFailed);
        } else {
            assert!(result.starts_with("HTTP/1.1 403"));
            assert_eq!(owner.join().unwrap(), Outcome::Refused);
        }
    }
}

#[test]
fn stalled_head_and_idle_accept_observe_deadline() {
    let relay = relay();
    let address = relay.local_addr().unwrap();
    let owner = thread::spawn(move || {
        relay
            .serve_one(
                Instant::now() + Duration::from_millis(250),
                &AtomicBool::new(false),
                |_, _, _| panic!("must not dial"),
            )
            .unwrap()
    });
    let mut client = connect(address);
    client.write_all(b"CONNECT").unwrap();
    assert_eq!(owner.join().unwrap(), Outcome::Deadline);
    assert_eq!(relay_fn_deadline(), Outcome::Deadline);
}

fn relay_fn_deadline() -> Outcome {
    relay()
        .serve_one(
            Instant::now() + Duration::from_millis(100),
            &AtomicBool::new(false),
            |_, _, _| panic!("must not dial"),
        )
        .unwrap()
}

#[test]
fn cancellation_during_backpressure_releases_owner() {
    let relay = relay();
    let address = relay.local_addr().unwrap();
    let (channel, _held_peer) = pair();
    let cancel = Arc::new(AtomicBool::new(false));
    let signal = Arc::clone(&cancel);
    let owner = thread::spawn(move || {
        relay
            .serve_one(
                Instant::now() + Duration::from_secs(10),
                &signal,
                |_, _, _| Ok(channel),
            )
            .unwrap()
    });
    let mut client = connect(address);
    client.write_all(request(&authority()).as_bytes()).unwrap();
    assert!(response(&mut client).starts_with("HTTP/1.1 200"));
    client.set_nonblocking(true).unwrap();
    let data = [0xa5; 8192];
    let mut stalled = false;
    for _ in 0..4096 {
        match client.write(&data) {
            Ok(0) => panic!("unexpected closure"),
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                stalled = true;
                break;
            }
            Err(e) => panic!("{e}"),
        }
    }
    cancel.store(true, Ordering::Release);
    assert!(stalled, "expected bounded backpressure");
    assert_eq!(owner.join().unwrap(), Outcome::Cancelled);
}
