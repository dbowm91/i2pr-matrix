#![forbid(unsafe_code)]

use i2pr_app_proto::{AppId, AppService, Capability, HostToAppMessage};
use i2pr_app_sdk::{AppEvent, Session};
use base64::{Engine, engine::general_purpose::STANDARD};
use i2pr_matrix_client_policy::{ConnectGate, Homeserver};
use sha2::{Digest, Sha256};
use std::io::Write;
use std::path::{Path, PathBuf};

mod tls_fixture;

struct BlockingStdin(std::io::Stdin);

impl tokio::io::AsyncRead for BlockingStdin {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        buffer: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        use std::io::Read;
        let target = buffer.initialize_unfilled();
        match self.0.read(target) {
            Ok(read) => {
                buffer.advance(read);
                std::task::Poll::Ready(Ok(()))
            }
            Err(error) => std::task::Poll::Ready(Err(error)),
        }
    }
}

struct BlockingStdout(std::io::Stdout);

impl tokio::io::AsyncWrite for BlockingStdout {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        bytes: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        use std::io::Write;
        std::task::Poll::Ready(self.0.write(bytes))
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        use std::io::Write;
        std::task::Poll::Ready(self.0.flush())
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }
}


fn note(path: &Path, step: &str, detail: serde_json::Value) -> std::io::Result<()> {
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)?;
    writeln!(file, "{}", serde_json::json!({ "step": step, "detail": detail }))
}

type ProbeSession = Session<BlockingStdin, BlockingStdout>;
type ProbeError = Box<dyn std::error::Error>;

#[derive(Default)]
struct SamLines(std::collections::BTreeMap<u32, Vec<u8>>);

impl SamLines {
    async fn open(&mut self, session: &mut ProbeSession) -> Result<u32, ProbeError> {
        if self.0.len() >= 4 {
            return Err("SAM stream ceiling".into());
        }
        let stream = session.open(AppService::Sam).await?;
        if self.0.insert(stream, Vec::new()).is_some() {
            return Err("duplicate SAM handle".into());
        }
        session.send(stream, b"HELLO VERSION MIN=3.3 MAX=3.3\n").await?;
        let line = self.line(session, stream).await?;
        if !line.starts_with("HELLO REPLY RESULT=OK") || !line.contains("VERSION=3.3") {
            return Err("SAM greeting refused".into());
        }
        Ok(stream)
    }

    async fn take_exact(&mut self, session: &mut ProbeSession, stream: u32, length: usize) -> Result<Vec<u8>, ProbeError> {
        for _ in 0..128 {
            let pending = self.0.get_mut(&stream).ok_or("unknown SAM handle")?;
            if pending.len() >= length {
                if pending.len() != length {
                    return Err("unexpected trailing private data".into());
                }
                return Ok(std::mem::take(pending));
            }
            match session.next_event().await? {
                AppEvent::Data(frame) => {
                    let buffer = self.0.get_mut(&frame.stream_id).ok_or("unexpected data handle")?;
                    if buffer.len().saturating_add(frame.payload.len()) > 4096 {
                        return Err("SAM read-ahead limit".into());
                    }
                    buffer.extend_from_slice(&frame.payload);
                }
                AppEvent::Control(HostToAppMessage::StreamClosed { .. } | HostToAppMessage::StreamReset { .. }) =>
                    return Err("private stream closed before proof".into()),
                AppEvent::Control(_) => {}
            }
        }
        Err("SAM event ceiling".into())
    }

    async fn exact(&mut self, session: &mut ProbeSession, stream: u32, expected: &[u8]) -> Result<(), ProbeError> {
        if self.take_exact(session, stream, expected.len()).await? != expected {
            return Err("opaque private data mismatch".into());
        }
        Ok(())
    }

    async fn line(&mut self, session: &mut ProbeSession, stream: u32) -> Result<String, ProbeError> {
        for _ in 0..128 {
            let pending = self.0.get_mut(&stream).ok_or("unknown SAM handle")?;
            if let Some(end) = pending.iter().position(|byte| *byte == b'\n') {
                return Ok(String::from_utf8(pending.drain(..=end).collect())?);
            }
            match session.next_event().await? {
                AppEvent::Data(frame) => {
                    let buffer = self.0.get_mut(&frame.stream_id).ok_or("unexpected data handle")?;
                    if buffer.len().saturating_add(frame.payload.len()) > 4096 {
                        return Err("SAM read-ahead limit".into());
                    }
                    buffer.extend_from_slice(&frame.payload);
                }
                AppEvent::Control(HostToAppMessage::StreamClosed { .. }) => {
                    return Err("SAM stream closed before wire proof".into());
                }
                AppEvent::Control(HostToAppMessage::StreamReset { .. }) => {
                    return Err("SAM stream reset before wire proof".into());
                }
                AppEvent::Control(_) => {}
            }
        }
        Err("SAM event ceiling".into())
    }
}

fn fixture_authority(destination: &str) -> Result<String, ProbeError> {
    let standard = destination.replace('-', "+").replace('~', "/");
    let bytes = STANDARD.decode(&standard)?;
    if bytes.len() < 387 || bytes.len() > 2048
        || STANDARD.encode(&bytes) != standard
    {
        return Err("invalid destination encoding".into());
    }
    let digest = Sha256::digest(bytes);
    let alphabet = b"abcdefghijklmnopqrstuvwxyz234567";
    let mut label = String::with_capacity(52);
    let mut acc = 0_u32;
    let mut bits = 0;
    for byte in digest {
        acc = (acc << 8) | u32::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            label.push(char::from(alphabet[((acc >> bits) & 31) as usize]));
        }
    }
    if bits != 0 {
        label.push(char::from(alphabet[((acc << (5 - bits)) & 31) as usize]));
    }
    Ok(format!("{label}.b32.i2p:443"))
}

async fn private_sam_matrix(session: &mut ProbeSession, transcript: &Path, tls_case: Option<tls_fixture::Case>) -> Result<(), ProbeError> {
    let mut lines = SamLines::default();
    note(transcript, "sam-wire-phase", serde_json::json!("open-peer"))?;
    let peer = lines.open(session).await?;
    note(transcript, "sam-wire-phase", serde_json::json!("create-peer"))?;
    session.send(peer, b"SESSION CREATE STYLE=PRIMARY ID=matrix-peer DESTINATION=TRANSIENT\n").await?;
    if !lines.line(session, peer).await?.starts_with("SESSION STATUS RESULT=OK") {
        return Err("private peer primary refused".into());
    }
    note(transcript, "sam-wire-phase", serde_json::json!("child-peer"))?;
    session.send(peer, b"SESSION ADD STYLE=STREAM ID=matrix-listener FROM_PORT=443\n").await?;
    if !lines.line(session, peer).await?.starts_with("SESSION STATUS RESULT=OK") {
        return Err("private peer child refused".into());
    }
    note(transcript, "sam-wire-phase", serde_json::json!("lookup-peer"))?;
    session.send(peer, b"NAMING LOOKUP NAME=ME\n").await?;
    let naming = lines.line(session, peer).await?;
    if !naming.starts_with("NAMING REPLY RESULT=OK") {
        return Err("private destination lookup refused".into());
    }
    let destination = naming.split_whitespace()
        .find_map(|field| field.strip_prefix("VALUE="))
        .ok_or("private destination absent")?
        .trim_matches('"');
    if destination.is_empty() || destination.len() > 2048 ||
        !destination.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'~' | b'='))
    {
        return Err("invalid private destination".into());
    }

    let authority = fixture_authority(destination)?;
    let home = Homeserver::parse(&format!("https://{authority}"))?;
    let gate = ConnectGate::new(home);
    let connect_head = |target: &str| format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n");
    let mut other_host = authority.clone();
    other_host.replace_range(..1, if authority.starts_with('a') { "b" } else { "a" });
    for wrong in [other_host, authority.replace(":443", ":444")] {
        if gate.route(connect_head(&wrong).as_bytes(), |_| -> Result<(), ()> {
            panic!("forbidden target reached stream opener");
        }).is_ok() {
            return Err("wrong route accepted".into());
        }
    }
    let authorized = gate.admit(connect_head(&authority).as_bytes())?;
    if authorized.host() != authority.strip_suffix(":443").ok_or("fixture port missing")? || authorized.port().get() != 443 {
        return Err("scope mismatch".into());
    }
    note(transcript, "scope-accepted", serde_json::json!({"wrong_routes_refused":2,"canonical_hash":true}))?;
    note(transcript, "sam-wire-phase", serde_json::json!("open-client"))?;
    let client = lines.open(session).await?;
    note(transcript, "sam-wire-phase", serde_json::json!("create-client"))?;
    session.send(client, b"SESSION CREATE STYLE=PRIMARY ID=matrix-client DESTINATION=TRANSIENT\n").await?;
    if !lines.line(session, client).await?.starts_with("SESSION STATUS RESULT=OK") {
        return Err("private client primary refused".into());
    }
    note(transcript, "sam-wire-phase", serde_json::json!("child-client"))?;
    session.send(client, b"SESSION ADD STYLE=STREAM ID=matrix-origin FROM_PORT=9443\n").await?;
    if !lines.line(session, client).await?.starts_with("SESSION STATUS RESULT=OK") {
        return Err("private client child refused".into());
    }
    note(transcript, "sam-wire-phase", serde_json::json!("lookup-authorized-b32"))?;
    let lookup = format!("NAMING LOOKUP NAME={}\n", authorized.host());
    session.send(client, lookup.as_bytes()).await?;
    let resolved = lines.line(session, client).await?;
    let resolved_value = resolved.split_whitespace().find_map(|field| field.strip_prefix("VALUE="))
        .ok_or("authorized destination not resolved")?.trim_matches('"');
    if !resolved.starts_with("NAMING REPLY RESULT=OK") || resolved_value != destination {
        return Err("authorized b32 resolution mismatch".into());
    }
    note(transcript, "scope-resolved", serde_json::json!({"lookup":true}))?;
    note(transcript, "sam-wire-phase", serde_json::json!("open-accept"))?;
    let accept = lines.open(session).await?;
    note(transcript, "sam-wire-phase", serde_json::json!("accept"))?;
    session.send(accept, b"STREAM ACCEPT ID=matrix-listener\n").await?;
    note(transcript, "sam-wire-phase", serde_json::json!("open-connect"))?;
    let connect = lines.open(session).await?;
    note(transcript, "sam-wire-phase", serde_json::json!("connect"))?;
    let command = format!("STREAM CONNECT ID=matrix-origin DESTINATION={resolved_value} TO_PORT={}\n", authorized.port());
    session.send(connect, command.as_bytes()).await?;
    note(transcript, "sam-wire-phase", serde_json::json!("connect-status"))?;
    let connected = lines.line(session, connect).await?;
    if !connected.starts_with("STREAM STATUS RESULT=OK") {
        return Err("private connect refused".into());
    }
    note(transcript, "sam-wire-phase", serde_json::json!("accept-status"))?;
    let accepted = lines.line(session, accept).await?;
    if !accepted.starts_with("STREAM STATUS RESULT=OK") {
        return Err("private accept refused".into());
    }
    note(transcript, "sam-wire-phase", serde_json::json!("accept-destination"))?;
    let remote = lines.line(session, accept).await?;
    if !remote.starts_with("DESTINATION=") {
        return Err("private accept destination absent".into());
    }
    if let Some(case) = tls_case {
        tls_fixture::exercise(session, &mut lines, connect, accept, authorized.host(), case, transcript).await?;
    } else {
        let request = b"\x16\x03\x03\x00\x05\x00\xff\x00\x0a\x0d";
        let response = b"\x17\x03\x03\x00\x04\xfe\x00\x0d\x0a";
        session.send(connect, &request[..3]).await?;
        session.send(connect, &request[3..]).await?;
        lines.exact(session, accept, request).await?;
        session.send(accept, response).await?;
        lines.exact(session, connect, response).await?;
    }
    if lines.0.values().any(|pending| !pending.is_empty()) {
        return Err("unexpected trailing private data".into());
    }
    note(transcript, "sam-wire-phase", serde_json::json!("close-handles"))?;
    for stream in [connect, accept, client, peer] {
        session.close_stream(stream).await?;
    }
    Ok(())
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let mut app = None;
    let mut instance = None;
    for arg in std::env::args().skip(1) {
        if let Some(value) = arg.strip_prefix("--i2pr-app-id=") {
            if app.replace(AppId::parse(value.to_owned())?).is_some() {
                return Err("duplicate app identity".into());
            }
        } else if let Some(value) = arg.strip_prefix("--i2pr-app-instance=") {
            if instance.replace(value.parse::<u128>()?).is_some() {
                return Err("duplicate launch identity".into());
            }
        } else {
            return Err("unknown launch argument".into());
        }
    }
    let app = app.ok_or("missing app identity")?;
    let instance = instance.filter(|id| *id != 0).ok_or("missing launch identity")?;
    let data = PathBuf::from(std::env::var_os("I2PR_APP_DATA_DIR").ok_or("missing app data directory")?);
    let tls_case = tls_fixture::Case::from_app(app.as_str())?;
    let transcript = data.join(format!("transcript-{}-{instance}.jsonl", app.as_str()));
    note(&transcript, "start", serde_json::json!({"instance": instance.to_string()}))?;

    futures_executor::block_on(async {
        let mut session = Session::connect(
            BlockingStdin(std::io::stdin()),
            BlockingStdout(std::io::stdout()),
            app,
            instance.to_string(),
        ).await?;
        if session.capabilities().collect::<Vec<_>>() != [Capability::Sam] {
            return Err("unexpected effective capability set".into());
        }
        note(&transcript, "capabilities", serde_json::json!(["Sam"]))?;
        private_sam_matrix(&mut session, &transcript, tls_case).await?;
        if tls_case.is_some() {
            note(&transcript, "sam-matrix-wire", serde_json::json!({"tls_fixture":true,"closed":4}))?;
        } else {
            note(&transcript, "sam-matrix-wire", serde_json::json!({"opaque_roundtrip":true,"closed":4}))?;
        }
        note(&transcript, "complete", serde_json::json!({}))?;
        Ok::<(), ProbeError>(())
    })
}

fn main() -> std::process::ExitCode {
    if run().is_err() {
        eprintln!("managed Matrix probe failed");
        return std::process::ExitCode::FAILURE;
    }
    std::process::ExitCode::SUCCESS
}
