#![forbid(unsafe_code)]

use std::{fmt, net::SocketAddr, num::NonZeroU16};

pub const MAX_CONNECT_HEAD_BYTES: usize = 4096;
const MAX_HEADERS: usize = 16;
const B32_SUFFIX: &str = ".b32.i2p";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PolicyError {
    InvalidOrigin,
    InvalidAuthority,
    InvalidProxy,
    MalformedConnect,
    HeadLimit,
    ForbiddenRoute,
}

impl fmt::Display for PolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidOrigin => "invalid I2P HTTPS origin",
            Self::InvalidAuthority => "invalid I2P CONNECT authority",
            Self::InvalidProxy => "proxy must be an explicit loopback socket",
            Self::MalformedConnect => "malformed or unsupported CONNECT request",
            Self::HeadLimit => "CONNECT header limit exceeded",
            Self::ForbiddenRoute => "CONNECT route is not the configured homeserver",
        })
    }
}

impl std::error::Error for PolicyError {}

#[derive(Clone, Eq, PartialEq)]
pub struct Authority {
    host: String,
    port: NonZeroU16,
}

impl fmt::Debug for Authority {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Authority([redacted])")
    }
}

impl Authority {
    fn parse(input: &str, default_port: Option<NonZeroU16>) -> Result<Self, PolicyError> {
        if input.len() > 52 + B32_SUFFIX.len() + 6 {
            return Err(PolicyError::InvalidAuthority);
        }
        let (host, port) = match input.split_once(':') {
            Some((host, port)) => {
                if port.is_empty()
                    || port.starts_with('0')
                    || !port.bytes().all(|b| b.is_ascii_digit())
                {
                    return Err(PolicyError::InvalidAuthority);
                }
                let port = port
                    .parse::<NonZeroU16>()
                    .map_err(|_| PolicyError::InvalidAuthority)?;
                (host, port)
            }
            None => (input, default_port.ok_or(PolicyError::InvalidAuthority)?),
        };
        let hash = host
            .strip_suffix(B32_SUFFIX)
            .ok_or(PolicyError::InvalidAuthority)?;
        if hash.len() != 52
            || !hash
                .bytes()
                .all(|b| b.is_ascii_lowercase() || (b'2'..=b'7').contains(&b))
            || !matches!(hash.as_bytes().last().copied(), Some(b'a' | b'q'))
        {
            return Err(PolicyError::InvalidAuthority);
        }
        Ok(Self {
            host: host.to_owned(),
            port,
        })
    }

    pub fn connect_authority(input: &str) -> Result<Self, PolicyError> {
        Self::parse(input, None)
    }

    pub fn host(&self) -> &str {
        &self.host
    }

    pub fn port(&self) -> NonZeroU16 {
        self.port
    }

    pub fn as_http_authority(&self) -> String {
        format!("{}:{}", self.host, self.port)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Homeserver {
    authority: Authority,
}

impl Homeserver {
    pub fn parse(input: &str) -> Result<Self, PolicyError> {
        let authority = input
            .strip_prefix("https://")
            .ok_or(PolicyError::InvalidOrigin)?;
        let authority = authority.strip_suffix('/').unwrap_or(authority);
        Authority::parse(authority, NonZeroU16::new(443))
            .map(|authority| Self { authority })
            .map_err(|_| PolicyError::InvalidOrigin)
    }

    pub fn authority(&self) -> &Authority {
        &self.authority
    }

    pub fn base_url(&self) -> String {
        format!("https://{}/", self.authority.as_http_authority())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LoopbackProxy(SocketAddr);

impl LoopbackProxy {
    pub fn parse(input: &str) -> Result<Self, PolicyError> {
        if input.len() > 64 {
            return Err(PolicyError::InvalidProxy);
        }
        let socket = input
            .parse::<SocketAddr>()
            .map_err(|_| PolicyError::InvalidProxy)?;
        if !socket.ip().is_loopback() || socket.port() == 0 {
            return Err(PolicyError::InvalidProxy);
        }
        if matches!(socket, SocketAddr::V6(v6) if v6.scope_id() != 0) {
            return Err(PolicyError::InvalidProxy);
        }
        Ok(Self(socket))
    }

    pub fn socket(&self) -> SocketAddr {
        self.0
    }

    pub fn url(&self) -> String {
        format!("http://{}", self.0)
    }
}

#[derive(Debug, Eq, PartialEq)]
pub enum ConnectError<E> {
    Rejected(PolicyError),
    Dial(E),
}

pub struct ConnectGate {
    homeserver: Homeserver,
}

impl ConnectGate {
    pub fn new(homeserver: Homeserver) -> Self {
        Self { homeserver }
    }

    /// Consumes exactly one complete CONNECT head, not an HTTP body or a TLS record.
    pub fn admit(&self, head: &[u8]) -> Result<&Authority, PolicyError> {
        if head.len() > MAX_CONNECT_HEAD_BYTES {
            return Err(PolicyError::HeadLimit);
        }
        let head = std::str::from_utf8(head).map_err(|_| PolicyError::MalformedConnect)?;
        let head = head
            .strip_suffix("\r\n\r\n")
            .ok_or(PolicyError::MalformedConnect)?;
        let mut lines = head.split("\r\n");
        let request = lines.next().ok_or(PolicyError::MalformedConnect)?;
        let mut parts = request.split(' ');
        let (Some("CONNECT"), Some(target), Some("HTTP/1.1"), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(PolicyError::MalformedConnect);
        };
        let target = Authority::connect_authority(target)?;
        if target != *self.homeserver.authority() {
            return Err(PolicyError::ForbiddenRoute);
        }

        let mut seen: Vec<&str> = Vec::new();
        let mut host_seen = false;
        for line in lines {
            if seen.len() == MAX_HEADERS {
                return Err(PolicyError::HeadLimit);
            }
            let (name, value) = line.split_once(':').ok_or(PolicyError::MalformedConnect)?;
            if name.is_empty()
                || !name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                || seen.iter().any(|other| other.eq_ignore_ascii_case(name))
                || !value.bytes().all(|b| (b' '..=b'~').contains(&b))
            {
                return Err(PolicyError::MalformedConnect);
            }
            seen.push(name);
            let value = value.trim_matches(' ');
            if name.eq_ignore_ascii_case("host") {
                if Authority::connect_authority(value)? != target {
                    return Err(PolicyError::ForbiddenRoute);
                }
                host_seen = true;
            } else if name.eq_ignore_ascii_case("user-agent") {
                if value.is_empty() {
                    return Err(PolicyError::MalformedConnect);
                }
            } else if name.eq_ignore_ascii_case("proxy-connection")
                || name.eq_ignore_ascii_case("connection")
            {
                if !value.eq_ignore_ascii_case("keep-alive")
                    && !value.eq_ignore_ascii_case("close")
                {
                    return Err(PolicyError::MalformedConnect);
                }
            } else {
                return Err(PolicyError::MalformedConnect);
            }
        }
        if !host_seen {
            return Err(PolicyError::MalformedConnect);
        }
        Ok(self.homeserver.authority())
    }

    /// A refused head never reaches the injected connector; a failed dial is terminal.
    pub fn route<T, E>(
        &self,
        head: &[u8],
        connect: impl FnOnce(&Authority) -> Result<T, E>,
    ) -> Result<T, ConnectError<E>> {
        let authority = self.admit(head).map_err(ConnectError::Rejected)?;
        connect(authority).map_err(ConnectError::Dial)
    }
}
