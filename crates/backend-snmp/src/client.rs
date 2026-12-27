//! Bounded SNMPv2c reads over UDP: one request in flight at a time.

use std::time::Duration;

use switch_inform_core::{BackendError, SecretString};
use tokio::net::{lookup_host, UdpSocket};

use crate::ber::{decode, encode, Oid, Request, Response, Value};

const TIMEOUT: Duration = Duration::from_secs(2);
const ATTEMPTS: u32 = 3;
const REPETITIONS: u8 = 20;
/// Upper bound of rows read from one table.
const MAX_ROWS: usize = 20_000;

pub struct Client<'a> {
    socket: UdpSocket,
    community: &'a SecretString,
    next_id: i32,
    pub requests: u32,
}

fn unreachable(e: impl std::fmt::Display) -> BackendError {
    BackendError::Unreachable(e.to_string())
}

impl<'a> Client<'a> {
    pub async fn connect(host: &str, community: &'a SecretString) -> Result<Self, BackendError> {
        let target = if host.contains(':') {
            host.to_string()
        } else {
            format!("{host}:161")
        };
        let addr = lookup_host(target)
            .await
            .map_err(unreachable)?
            .find(|a| a.is_ipv4())
            .ok_or_else(|| unreachable("no IPv4 address"))?;
        let socket = UdpSocket::bind("0.0.0.0:0").await.map_err(unreachable)?;
        // Connected: datagrams from any other address are dropped.
        socket.connect(addr).await.map_err(unreachable)?;
        Ok(Self {
            socket,
            community,
            next_id: rand::random::<i32>() & 0x3fff_ffff,
            requests: 0,
        })
    }

    async fn call(&mut self, req: Request, oids: &[Oid]) -> Result<Response, BackendError> {
        let mut buf = vec![0u8; 65_535];
        for _ in 0..ATTEMPTS {
            self.next_id += 1;
            let id = self.next_id;
            self.requests += 1;
            let packet = encode(self.community.expose(), id, req, oids);
            self.socket.send(&packet).await.map_err(unreachable)?;
            let answer = tokio::time::timeout(TIMEOUT, async {
                loop {
                    let n = self.socket.recv(&mut buf).await.map_err(unreachable)?;
                    // Late answers to an earlier attempt are skipped.
                    if let Some(r) = decode(&buf[..n]).filter(|r| r.request_id == id) {
                        return Ok::<_, BackendError>(r);
                    }
                }
            })
            .await;
            match answer {
                Ok(r) => {
                    let r = r?;
                    if r.error_status != 0 {
                        return Err(BackendError::Parse(format!(
                            "SNMP error status {}",
                            r.error_status
                        )));
                    }
                    return Ok(r);
                }
                Err(_) => continue,
            }
        }
        Err(unreachable(
            "no SNMP answer (SNMP disabled, wrong community, or blocked: the protocol does not say which)",
        ))
    }

    pub async fn get(&mut self, oids: &[Oid]) -> Result<Vec<Value>, BackendError> {
        let r = self.call(Request::Get, oids).await?;
        if r.vars.len() != oids.len() {
            return Err(BackendError::Parse("incomplete SNMP answer".into()));
        }
        Ok(r.vars.into_iter().map(|(_, v)| v).collect())
    }

    /// Every row below `root`, as (index after `root`, value).
    pub async fn walk(&mut self, root: &[u32]) -> Result<Vec<(Oid, Value)>, BackendError> {
        let mut out = Vec::new();
        let mut at = root.to_vec();
        loop {
            let r = self
                .call(
                    Request::Bulk {
                        max_repetitions: REPETITIONS,
                    },
                    std::slice::from_ref(&at),
                )
                .await?;
            if r.vars.is_empty() {
                return Ok(out);
            }
            for (oid, value) in r.vars {
                if !oid.starts_with(root) || value == Value::Absent {
                    return Ok(out);
                }
                if oid <= at {
                    return Err(BackendError::Parse("SNMP walk does not advance".into()));
                }
                out.push((oid[root.len()..].to_vec(), value));
                at = oid;
            }
            if out.len() > MAX_ROWS {
                return Err(BackendError::Parse("SNMP table too large".into()));
            }
        }
    }
}
