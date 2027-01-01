use super::{Connection, ProbeError, ProbeSession, SamLines, flight, read_plain};
use http::{Request, Response, StatusCode};
use matrix_sdk_base::{
    BaseClient, SessionMeta, ThreadingSupport,
    store::{RoomLoadSettings, StoreConfig},
};
use ruma::{
    OwnedDeviceId, OwnedUserId,
    api::{IncomingRequest, IncomingResponse, MatrixVersion, OutgoingRequest, OutgoingResponse, SendAccessToken},
    api::client::{session::login::v3 as login, sync::sync_events::v3 as sync, uiaa::UserIdentifier},
};
use std::io::Write;

const LIMIT: usize = 2048;
const PASSWORD: &str = "local-synthetic-password";
const TOKEN: &str = "local-synthetic-token";

fn encode_request(request: Request<Vec<u8>>, host: &str) -> Result<Vec<u8>, ProbeError> {
    let (parts, body) = request.into_parts();
    let target = parts.uri.path_and_query().ok_or("missing request target")?;
    if parts.uri.scheme_str() != Some("https") || parts.uri.host() != Some(host) || parts.uri.port_u16().unwrap_or(443) != 443 {
        return Err("unexpected Matrix request origin".into());
    }
    let mut raw = Vec::new();
    write!(raw, "{} {} HTTP/1.1\r\nHost: {host}:443\r\n", parts.method, target)?;
    for (key, value) in &parts.headers {
        if key == http::header::HOST || key == http::header::CONTENT_LENGTH {
            return Err("unexpected preframed request".into());
        }
        write!(raw, "{}: {}\r\n", key, value.to_str()?)?;
    }
    write!(raw, "Content-Length: {}\r\n\r\n", body.len())?;
    raw.extend(body);
    if raw.len() > LIMIT {
        return Err("Matrix fixture message limit".into());
    }
    Ok(raw)
}

fn encode_response(response: Response<Vec<u8>>) -> Result<Vec<u8>, ProbeError> {
    let (parts, body) = response.into_parts();
    let mut raw = Vec::new();
    write!(raw, "HTTP/1.1 {} {}\r\n", parts.status.as_u16(), parts.status.canonical_reason().unwrap_or("Fixture"))?;
    for (key, value) in &parts.headers {
        if key == http::header::CONTENT_LENGTH {
            return Err("unexpected preframed response".into());
        }
        write!(raw, "{}: {}\r\n", key, value.to_str()?)?;
    }
    write!(raw, "Content-Length: {}\r\n\r\n", body.len())?;
    raw.extend(body);
    if raw.len() > LIMIT {
        return Err("Matrix fixture message limit".into());
    }
    Ok(raw)
}

fn check_length(headers: &http::HeaderMap, body: &[u8]) -> Result<(), ProbeError> {
    if headers.get_all(http::header::CONTENT_LENGTH).iter().count() != 1
        || headers.get(http::header::CONTENT_LENGTH).ok_or("missing length")?.to_str()?.parse::<usize>()? != body.len()
        || headers.contains_key(http::header::TRANSFER_ENCODING)
    {
        return Err("invalid fixture framing".into());
    }
    Ok(())
}

fn parse_request(raw: &[u8], host: &str) -> Result<Request<Vec<u8>>, ProbeError> {
    let mut headers = [httparse::EMPTY_HEADER; 16];
    let mut parsed = httparse::Request::new(&mut headers);
    let end = match parsed.parse(raw)? {
        httparse::Status::Complete(end) => end,
        _ => return Err("incomplete fixture request".into()),
    };
    if parsed.version != Some(1) || !parsed.path.ok_or("missing path")?.starts_with('/') {
        return Err("unexpected fixture request".into());
    }
    let mut builder = Request::builder().method(parsed.method.ok_or("missing method")?).uri(parsed.path.unwrap());
    for header in parsed.headers.iter() {
        builder = builder.header(header.name, header.value);
    }
    let request = builder.body(raw[end..].to_vec())?;
    check_length(request.headers(), request.body())?;
    if request.headers().get_all(http::header::HOST).iter().count() != 1
        || request.headers().get(http::header::HOST).ok_or("missing host")?.to_str()? != format!("{host}:443")
    {
        return Err("unexpected fixture authority".into());
    }
    Ok(request)
}

fn parse_response(raw: &[u8]) -> Result<Response<Vec<u8>>, ProbeError> {
    let mut headers = [httparse::EMPTY_HEADER; 16];
    let mut parsed = httparse::Response::new(&mut headers);
    let end = match parsed.parse(raw)? {
        httparse::Status::Complete(end) => end,
        _ => return Err("incomplete fixture response".into()),
    };
    if parsed.version != Some(1) {
        return Err("unexpected fixture response".into());
    }
    let mut builder = Response::builder().status(parsed.code.ok_or("missing response status")?);
    for header in parsed.headers.iter() {
        builder = builder.header(header.name, header.value);
    }
    let response = builder.body(raw[end..].to_vec())?;
    check_length(response.headers(), response.body())?;
    Ok(response)
}

struct Wire<'a> {
    session: &'a mut ProbeSession,
    lines: &'a mut SamLines,
    connect: u32,
    accept: u32,
    host: &'a str,
    client: &'a mut Connection,
    server: &'a mut Connection,
}

impl Wire<'_> {
    async fn request(&mut self, request: Request<Vec<u8>>) -> Result<Request<Vec<u8>>, ProbeError> {
        let raw = encode_request(request, self.host)?;
        self.client.writer().write_all(&raw)?;
        if let Some(error) = flight(self.session, self.lines, self.connect, self.accept, self.client, self.server).await? {
            return Err(error.into());
        }
        parse_request(&read_plain(self.server, &raw)?, self.host)
    }

    async fn response(&mut self, response: Response<Vec<u8>>) -> Result<Response<Vec<u8>>, ProbeError> {
        let raw = encode_response(response)?;
        self.server.writer().write_all(&raw)?;
        if let Some(error) = flight(self.session, self.lines, self.accept, self.connect, self.server, self.client).await? {
            return Err(error.into());
        }
        parse_response(&read_plain(self.client, &raw)?)
    }
}

pub(super) async fn exercise(
    session: &mut ProbeSession, lines: &mut SamLines, connect: u32, accept: u32,
    host: &str, client: &mut Connection, server: &mut Connection,
) -> Result<(), ProbeError> {
    let mut wire = Wire { session, lines, connect, accept, host, client, server };
    let base_url = format!("https://{host}:443");
    let user = OwnedUserId::try_from(format!("@fixture:{host}"))?;
    let device = OwnedDeviceId::from("FIXTURE");
    let mut login_request = login::Request::new(login::LoginInfo::Password(login::Password::new(
        UserIdentifier::UserIdOrLocalpart("fixture".into()), PASSWORD.into(),
    )));
    login_request.device_id = Some(device.clone());
    let request = wire.request(login_request.try_into_http_request::<Vec<u8>>(
        &base_url, SendAccessToken::None, &[MatrixVersion::V1_11],
    )?).await?;
    if request.method() != http::Method::POST || request.uri().path() != "/_matrix/client/v3/login"
        || request.headers().contains_key(http::header::AUTHORIZATION)
    {
        return Err("unexpected login request".into());
    }
    let login_request = login::Request::try_from_http_request(request, &[] as &[&str])?;
    let login::LoginInfo::Password(password) = login_request.login_info else {
        return Err("unexpected login mechanism".into());
    };
    if password.password != PASSWORD || !matches!(password.identifier, Some(UserIdentifier::UserIdOrLocalpart(ref name)) if name == "fixture")
        || login_request.device_id.as_ref() != Some(&device)
    {
        return Err("synthetic login rejected".into());
    }
    let response = wire.response(login::Response::new(user.clone(), TOKEN.into(), device.clone()).try_into_http_response()?).await?;
    let login_response = login::Response::try_from_http_response(response)?;
    if login_response.user_id != user || login_response.device_id != device || login_response.access_token != TOKEN
        || login_response.well_known.is_some()
    {
        return Err("unexpected login response".into());
    }

    let sdk = BaseClient::new(StoreConfig::new("local-fixture".into()), ThreadingSupport::Disabled);
    sdk.activate(SessionMeta { user_id: login_response.user_id, device_id: login_response.device_id }, RoomLoadSettings::default()).await?;
    if sdk.session_meta().map(|meta| &meta.user_id) != Some(&user) {
        return Err("SDK state activation mismatch".into());
    }
    for (since, next) in [(None, "batch-one"), (Some("batch-one"), "batch-two")] {
        let mut sync_request = sync::Request::new();
        sync_request.since = sdk.sync_token().await;
        if sync_request.since.as_deref() != since {
            return Err("SDK state sync token mismatch".into());
        }
        let request = wire.request(sync_request.try_into_http_request::<Vec<u8>>(
            &base_url, SendAccessToken::IfRequired(&login_response.access_token), &[MatrixVersion::V1_11],
        )?).await?;
        if request.method() != http::Method::GET || request.uri().path() != "/_matrix/client/v3/sync"
            || request.headers().get(http::header::AUTHORIZATION).ok_or("missing auth")?.to_str()? != format!("Bearer {TOKEN}")
        {
            return Err("synthetic sync authorization rejected".into());
        }
        let sync_request = sync::Request::try_from_http_request(request, &[] as &[&str])?;
        if sync_request.since.as_deref() != since {
            return Err("unexpected sync token".into());
        }
        let response = wire.response(sync::Response::new(next.into()).try_into_http_response()?).await?;
        sdk.receive_sync_response(sync::Response::try_from_http_response(response)?).await?;
        if sdk.sync_token().await.as_deref() != Some(next) {
            return Err("SDK state did not consume sync response".into());
        }
    }
    let request = wire.request(sync::Request::new().try_into_http_request::<Vec<u8>>(
        &base_url, SendAccessToken::IfRequired("wrong-synthetic-token"), &[MatrixVersion::V1_11],
    )?).await?;
    if request.uri().path() != "/_matrix/client/v3/sync" ||
        request.headers().get(http::header::AUTHORIZATION).ok_or("missing wrong auth")?.to_str()? != "Bearer wrong-synthetic-token"
    {
        return Err("wrong-token fixture mismatch".into());
    }
    let response = wire.response(Response::builder().status(StatusCode::UNAUTHORIZED)
        .header(http::header::CONTENT_TYPE, "application/json")
        .body(br#"{"errcode":"M_UNKNOWN_TOKEN","error":"fixture token refused"}"#.to_vec())?).await?;
    if response.status() != StatusCode::UNAUTHORIZED || sync::Response::try_from_http_response(response).is_ok()
        || sdk.sync_token().await.as_deref() != Some("batch-two")
    {
        return Err("unexpected unauthorized sync acceptance".into());
    }
    Ok(())
}
