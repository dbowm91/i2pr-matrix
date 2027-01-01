//! One-shot standalone loopback relay for an explicitly scoped local stream provider.

use crate::{Authority, ConnectGate, MAX_CONNECT_HEAD_BYTES};
use std::{
    io::{self, Read, Write},
    net::{Shutdown, SocketAddr, TcpListener, TcpStream},
    sync::atomic::{AtomicBool, Ordering},
    thread,
    time::{Duration, Instant},
};

const CHUNK: usize = 8192;
const POLL: Duration = Duration::from_millis(2);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Complete,
    Refused,
    OpenFailed,
    Deadline,
    Cancelled,
}

/// A local transport channel supplied by the operator's scoped stream adapter.
/// It does not prove SAM negotiation or remote destination identity.
pub struct LocalStream(TcpStream);

impl LocalStream {
    pub fn new(socket: TcpStream) -> io::Result<Self> {
        if !socket.local_addr()?.ip().is_loopback() || !socket.peer_addr()?.ip().is_loopback() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "nonlocal stream",
            ));
        }
        socket.set_nonblocking(true)?;
        Ok(Self(socket))
    }
}

/// Single-admission fixture listener. It closes its listening socket as soon
/// as one client is accepted and never establishes an outbound connection.
pub struct OneShotRelay {
    listener: TcpListener,
    gate: ConnectGate,
}

fn stop(deadline: Instant, cancelled: &AtomicBool) -> Option<Outcome> {
    if cancelled.load(Ordering::Acquire) {
        Some(Outcome::Cancelled)
    } else if Instant::now() >= deadline {
        Some(Outcome::Deadline)
    } else {
        None
    }
}

fn pause(deadline: Instant) {
    thread::sleep(POLL.min(deadline.saturating_duration_since(Instant::now())));
}

fn write_bounded(
    socket: &mut TcpStream,
    bytes: &[u8],
    deadline: Instant,
    cancelled: &AtomicBool,
) -> io::Result<Option<Outcome>> {
    let mut offset = 0;
    while offset < bytes.len() {
        if let Some(reason) = stop(deadline, cancelled) {
            return Ok(Some(reason));
        }
        match socket.write(&bytes[offset..]) {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(count) => offset += count,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => pause(deadline),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(None)
}

impl OneShotRelay {
    pub fn bind(address: SocketAddr, gate: ConnectGate) -> io::Result<Self> {
        if !address.ip().is_loopback()
            || matches!(address, SocketAddr::V6(v6) if v6.scope_id() != 0)
        {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let listener = TcpListener::bind(address)?;
        listener.set_nonblocking(true)?;
        Ok(Self { listener, gate })
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    /// The supplied opener is solely responsible for authenticating the
    /// requested I2P destination and observing the deadline/cancel flag.
    /// A blocked opener cannot be preempted by this synchronous adapter.
    /// No response is sent before a successful open; no fallback is attempted.
    pub fn serve_one(
        self,
        deadline: Instant,
        cancelled: &AtomicBool,
        open: impl FnOnce(&Authority, Instant, &AtomicBool) -> io::Result<LocalStream>,
    ) -> io::Result<Outcome> {
        let Self { listener, gate } = self;
        let mut client = loop {
            if let Some(reason) = stop(deadline, cancelled) {
                return Ok(reason);
            }
            match listener.accept() {
                Ok((socket, address)) if address.ip().is_loopback() => break socket,
                Ok(_) => return Ok(Outcome::Refused),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => pause(deadline),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        };
        drop(listener);
        client.set_nonblocking(true)?;
        let mut head = Vec::with_capacity(MAX_CONNECT_HEAD_BYTES + CHUNK);
        let mut read = [0_u8; CHUNK];
        let boundary = loop {
            if let Some(reason) = stop(deadline, cancelled) {
                return Ok(reason);
            }
            match client.read(&mut read) {
                Ok(0) => return Ok(Outcome::Refused),
                Ok(count) => {
                    head.extend_from_slice(&read[..count]);
                    if let Some(offset) = head.windows(4).position(|s| s == b"\r\n\r\n") {
                        break offset + 4;
                    }
                    if head.len() >= MAX_CONNECT_HEAD_BYTES {
                        return reply(&mut client, b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n", Outcome::Refused, deadline, cancelled);
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => pause(deadline),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        };
        let destination = match gate.admit(&head[..boundary]) {
            Ok(authority) => authority,
            Err(_) => {
                return reply(
                    &mut client,
                    b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
                    Outcome::Refused,
                    deadline,
                    cancelled,
                );
            }
        };
        if let Some(reason) = stop(deadline, cancelled) {
            return Ok(reason);
        }
        let opened = open(destination, deadline, cancelled);
        if let Some(reason) = stop(deadline, cancelled) {
            return Ok(reason);
        }
        let mut remote =
            match opened {
                Ok(stream) => stream.0,
                Err(_) => return reply(
                    &mut client,
                    b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
                    Outcome::OpenFailed,
                    deadline,
                    cancelled,
                ),
            };
        if let Some(reason) = write_bounded(
            &mut client,
            b"HTTP/1.1 200 Connection Established\r\n\r\n",
            deadline,
            cancelled,
        )? {
            return Ok(reason);
        }
        let mut forward = Direction::new(head[boundary..].to_vec());
        let mut reverse = Direction::new(Vec::new());
        loop {
            if let Some(reason) = stop(deadline, cancelled) {
                return Ok(reason);
            }
            let progress = forward.step(&mut client, &mut remote)?;
            let reverse_progress = reverse.step(&mut remote, &mut client)?;
            if forward.finished && reverse.finished {
                return Ok(Outcome::Complete);
            }
            if !progress && !reverse_progress {
                pause(deadline);
            }
        }
    }
}

fn reply(
    socket: &mut TcpStream,
    bytes: &[u8],
    result: Outcome,
    deadline: Instant,
    cancelled: &AtomicBool,
) -> io::Result<Outcome> {
    Ok(write_bounded(socket, bytes, deadline, cancelled)?.unwrap_or(result))
}

struct Direction {
    bytes: Vec<u8>,
    offset: usize,
    finished: bool,
}

impl Direction {
    fn new(bytes: Vec<u8>) -> Self {
        Self {
            bytes,
            offset: 0,
            finished: false,
        }
    }

    fn step(&mut self, source: &mut TcpStream, target: &mut TcpStream) -> io::Result<bool> {
        if self.finished {
            return Ok(false);
        }
        if self.offset == self.bytes.len() {
            self.bytes.resize(CHUNK, 0);
            self.offset = 0;
            match source.read(&mut self.bytes) {
                Ok(0) => {
                    self.bytes.clear();
                    target.shutdown(Shutdown::Write)?;
                    self.finished = true;
                    return Ok(true);
                }
                Ok(count) => self.bytes.truncate(count),
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) =>
                {
                    self.bytes.clear();
                    return Ok(false);
                }
                Err(e) => return Err(e),
            }
        }
        match target.write(&self.bytes[self.offset..]) {
            Ok(0) => Err(io::ErrorKind::WriteZero.into()),
            Ok(count) => {
                self.offset += count;
                Ok(true)
            }
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) =>
            {
                Ok(false)
            }
            Err(e) => Err(e),
        }
    }
}
