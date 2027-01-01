use super::{ProbeError, ProbeSession, SamLines, note};
use rcgen::{BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose};
use rustls::{
    CertificateError, ClientConfig, ClientConnection, Connection, Error, RootCertStore,
    ServerConfig, ServerConnection,
    pki_types::{PrivatePkcs8KeyDer, ServerName},
};
use std::io::{Cursor, Read, Write};
use std::path::Path;
use std::sync::Arc;

mod matrix_protocol;

const FLIGHT_LIMIT: usize = 4096;
const FLIGHT_COUNT: usize = 16;
const REQUEST: &[u8] = b"GET /_matrix/client/versions HTTP/1.1\r\n";
const RESPONSE: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 23\r\nConnection: close\r\n\r\n{\"versions\":[\"v1.11\"]}\n";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Case {
    Valid,
    BadCa,
    BadSan,
    MatrixProtocol,
}

impl Case {
    pub(super) fn from_app(app: &str) -> Result<Option<Self>, ProbeError> {
        match app {
            "catalog.matrix.samwire" => Ok(None),
            "catalog.matrix.tlsvalid" => Ok(Some(Self::Valid)),
            "catalog.matrix.tlsbadca" => Ok(Some(Self::BadCa)),
            "catalog.matrix.tlsbadsan" => Ok(Some(Self::BadSan)),
            "catalog.matrix.tlsprotocol" => Ok(Some(Self::MatrixProtocol)),
            _ => Err("unexpected fixture application".into()),
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Valid => "valid",
            Self::BadCa => "unknown_ca",
            Self::BadSan => "wrong_san",
            Self::MatrixProtocol => "protocol",
        }
    }
}

fn ca(label: &str) -> Result<(rcgen::Certificate, KeyPair), ProbeError> {
    let mut params = CertificateParams::new(Vec::<String>::new())?;
    params.distinguished_name = rcgen::DistinguishedName::new();
    params.distinguished_name.push(rcgen::DnType::CommonName, label);
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::DigitalSignature];
    let key = KeyPair::generate()?;
    Ok((params.self_signed(&key)?, key))
}

fn connections(host: &str, case: Case) -> Result<(Connection, Connection), ProbeError> {
    let (issuer, issuer_key) = ca("Matrix local fixture CA")?;
    let san = if case == Case::BadSan {
        let mut different = host.to_owned();
        different.replace_range(..1, if host.starts_with('a') { "b" } else { "a" });
        different
    } else {
        host.to_owned()
    };
    let mut params = CertificateParams::new(vec![san])?;
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    let leaf_key = KeyPair::generate()?;
    let leaf = params.signed_by(&leaf_key, &issuer, &issuer_key)?;
    let private = PrivatePkcs8KeyDer::from(leaf_key.serialize_der());
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut server = ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(vec![leaf.der().clone()], private.into())?;
    server.send_tls13_tickets = 0;
    server.alpn_protocols = vec![b"http/1.1".to_vec()];

    let mut roots = RootCertStore::empty();
    if case == Case::BadCa {
        let (unrelated, _) = ca("Unrelated local fixture CA")?;
        roots.add(unrelated.der().clone())?;
    } else {
        roots.add(issuer.der().clone())?;
    }
    let mut client = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(roots)
        .with_no_client_auth();
    client.alpn_protocols = vec![b"http/1.1".to_vec()];
    client.resumption = rustls::client::Resumption::disabled();
    let client = ClientConnection::new(Arc::new(client), ServerName::try_from(host.to_owned())?)?;
    let server = ServerConnection::new(Arc::new(server))?;
    Ok((Connection::Client(client), Connection::Server(server)))
}

async fn flight(
    session: &mut ProbeSession,
    lines: &mut SamLines,
    source: u32,
    target: u32,
    sender: &mut Connection,
    receiver: &mut Connection,
) -> Result<Option<Error>, ProbeError> {
    if !sender.wants_write() {
        return Ok(None);
    }
    let mut output = Vec::new();
    let size = sender.write_tls(&mut output)?;
    if size == 0 || size != output.len() || size > FLIGHT_LIMIT || sender.wants_write() {
        return Err("TLS fixture flight limit".into());
    }
    let split = size.min(3);
    session.send(source, &output[..split]).await?;
    if split < size {
        session.send(source, &output[split..]).await?;
    }
    let received = lines.take_exact(session, target, size).await?;
    if received != output {
        return Err("TLS flight altered in transit".into());
    }
    let mut cursor = Cursor::new(received);
    if receiver.read_tls(&mut cursor)? != size {
        return Err("TLS flight not consumed".into());
    }
    Ok(receiver.process_new_packets().err())
}

fn expect_refusal(case: Case, error: &Error) -> Result<(), ProbeError> {
    match (case, error) {
        (Case::BadCa, Error::InvalidCertificate(CertificateError::UnknownIssuer))
        | (
            Case::BadSan,
            Error::InvalidCertificate(
                CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. },
            ),
        ) => Ok(()),
        _ => Err("unexpected TLS validation result".into()),
    }
}

fn read_plain(connection: &mut Connection, expected: &[u8]) -> Result<Vec<u8>, ProbeError> {
    let mut read = vec![0_u8; expected.len()];
    connection.reader().read_exact(&mut read)?;
    if read != expected {
        return Err("TLS application plaintext mismatch".into());
    }
    let mut extra = [0_u8; 1];
    match connection.reader().read(&mut extra) {
        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => Ok(read),
        _ => Err("unexpected extra TLS plaintext or EOF".into()),
    }
}

pub(super) async fn exercise(
    session: &mut ProbeSession,
    lines: &mut SamLines,
    connect: u32,
    accept: u32,
    host: &str,
    case: Case,
    transcript: &Path,
) -> Result<(), ProbeError> {
    let (mut client, mut server) = connections(host, case)?;
    for _ in 0..FLIGHT_COUNT {
        if let Some(error) = flight(session, lines, connect, accept, &mut client, &mut server).await? {
            return Err(error.into());
        }
        if let Some(error) = flight(session, lines, accept, connect, &mut server, &mut client).await? {
            expect_refusal(case, &error)?;
            if !client.is_handshaking() || !server.is_handshaking() {
                return Err("unexpected application readiness after refusal".into());
            }
            note(transcript, "tls-result", serde_json::json!({
                "case": case.label(), "verified": false, "application_bytes": 0
            }))?;
            return Ok(());
        }
        if !client.is_handshaking() && !server.is_handshaking() {
            break;
        }
    }
    if !matches!(case, Case::Valid | Case::MatrixProtocol) || client.is_handshaking() || server.is_handshaking() {
        return Err("TLS fixture did not validate as expected".into());
    }
    if client.protocol_version() != Some(rustls::ProtocolVersion::TLSv1_3)
        || server.protocol_version() != Some(rustls::ProtocolVersion::TLSv1_3)
        || client.alpn_protocol() != Some(&b"http/1.1"[..])
        || server.alpn_protocol() != Some(&b"http/1.1"[..])
    {
        return Err("unexpected negotiated TLS profile".into());
    }

    if case == Case::MatrixProtocol {
        matrix_protocol::exercise(session, lines, connect, accept, host, &mut client, &mut server).await?;
        note(transcript, "tls-result", serde_json::json!({
            "case": case.label(), "verified": true, "tls13": true, "http1": true,
            "typed_login": true, "typed_sync": true, "sdk_base_state": true,
            "wrong_token_refused": true
        }))?;
        return Ok(());
    }

    let mut request = REQUEST.to_vec();
    write!(&mut request, "Host: {host}\r\nConnection: close\r\n\r\n")?;
    client.writer().write_all(&request)?;
    if let Some(error) = flight(session, lines, connect, accept, &mut client, &mut server).await? {
        return Err(error.into());
    }
    read_plain(&mut server, &request)?;
    server.writer().write_all(RESPONSE)?;
    if let Some(error) = flight(session, lines, accept, connect, &mut server, &mut client).await? {
        return Err(error.into());
    }
    read_plain(&mut client, RESPONSE)?;
    note(transcript, "tls-result", serde_json::json!({
        "case": case.label(), "verified": true, "tls13": true, "http1": true,
        "versions_fixture": true
    }))?;
    Ok(())
}
