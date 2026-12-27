//! Read-only SNMPv2c backend.
//!
//! Only standard MIBs are read (SNMPv2-MIB, IF-MIB, EtherLike-MIB, BRIDGE-MIB,
//! Q-BRIDGE-MIB, POWER-ETHERNET-MIB); the client cannot encode a write. SNMP is connectionless, so
//! there is no session to log out of. PoE watts are optional and come from the
//! switch's web API (see [`web`]).

mod ber;
mod client;
mod web;

use std::collections::{BTreeMap, HashMap};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime};

use async_trait::async_trait;
use serde::Serialize;
use switch_inform_core::backend::{MacEntry, PoeState, PortCounters};
use switch_inform_core::{
    BackendError, HardwareInfo, Mac, PortMedia, PortSpec, PortState, SecretString, SwitchBackend,
    SwitchSnapshot,
};
use tracing::warn;

use crate::ber::{Oid, Value};
use crate::client::Client;
use crate::web::WebPoe;

const DEADLINE: Duration = Duration::from_secs(30);

const SYS_DESCR: &[u32] = &[1, 3, 6, 1, 2, 1, 1, 1, 0];
const SYS_UPTIME: &[u32] = &[1, 3, 6, 1, 2, 1, 1, 3, 0];
const IF_DESCR: &[u32] = &[1, 3, 6, 1, 2, 1, 2, 2, 1, 2];
const IF_TYPE: &[u32] = &[1, 3, 6, 1, 2, 1, 2, 2, 1, 3];
const IF_ADMIN: &[u32] = &[1, 3, 6, 1, 2, 1, 2, 2, 1, 7];
const IF_OPER: &[u32] = &[1, 3, 6, 1, 2, 1, 2, 2, 1, 8];
const IF_HC_IN: &[u32] = &[1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 6];
const IF_HC_OUT: &[u32] = &[1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 10];
const IF_IN_DISCARDS: &[u32] = &[1, 3, 6, 1, 2, 1, 2, 2, 1, 13];
const IF_IN_ERRORS: &[u32] = &[1, 3, 6, 1, 2, 1, 2, 2, 1, 14];
const IF_OUT_DISCARDS: &[u32] = &[1, 3, 6, 1, 2, 1, 2, 2, 1, 19];
const IF_OUT_ERRORS: &[u32] = &[1, 3, 6, 1, 2, 1, 2, 2, 1, 20];
const IF_HC_IN_UCAST: &[u32] = &[1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 7];
const IF_HC_IN_MCAST: &[u32] = &[1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 8];
const IF_HC_IN_BCAST: &[u32] = &[1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 9];
const IF_HC_OUT_UCAST: &[u32] = &[1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 11];
const IF_HC_OUT_MCAST: &[u32] = &[1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 12];
const IF_HC_OUT_BCAST: &[u32] = &[1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 13];
const IF_HIGH_SPEED: &[u32] = &[1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 15];
const IF_ALIAS: &[u32] = &[1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 18];
const DOT3_FCS_ERRORS: &[u32] = &[1, 3, 6, 1, 2, 1, 10, 7, 2, 1, 3];
const DOT3_DUPLEX: &[u32] = &[1, 3, 6, 1, 2, 1, 10, 7, 2, 1, 19];
const BASE_PORT_IFINDEX: &[u32] = &[1, 3, 6, 1, 2, 1, 17, 1, 4, 1, 2];
const D_FDB_PORT: &[u32] = &[1, 3, 6, 1, 2, 1, 17, 4, 3, 1, 2];
const Q_FDB_PORT: &[u32] = &[1, 3, 6, 1, 2, 1, 17, 7, 1, 2, 2, 1, 2];
const Q_VLAN_FDB_ID: &[u32] = &[1, 3, 6, 1, 2, 1, 17, 7, 1, 4, 2, 1, 3];
/// pethPsePortAdminEnable and pethPsePortDetectionStatus, by <group>.<port>.
const POE_ADMIN: &[u32] = &[1, 3, 6, 1, 2, 1, 105, 1, 1, 1, 3];
const POE_STATUS: &[u32] = &[1, 3, 6, 1, 2, 1, 105, 1, 1, 1, 6];
/// pethMainPsePower: the PoE budget in watts, by <group>.
const POE_BUDGET: &[u32] = &[1, 3, 6, 1, 2, 1, 105, 1, 3, 1, 1, 2];
/// The LGS328MPC answers 2 for a port that delivers power and 1 for an idle
/// one, checked against its web page. RFC 3621 says 3 = deliveringPower and
/// 2 = searching: another model needs its own value here.
const LGS328MPC_DELIVERING: u64 = 2;

/// ifType of physical ports: ethernetCsmacd, and the obsolete gigabitEthernet.
const ETHERNET_TYPES: [u64; 2] = [6, 117];

/// Supported switches. Everything read is standard; only the port layout is
/// specific to a model.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SnmpModel {
    Lgs328mpc,
}

impl SnmpModel {
    pub fn from_name(s: &str) -> Option<Self> {
        s.trim()
            .eq_ignore_ascii_case("LGS328MPC")
            .then_some(Self::Lgs328mpc)
    }

    pub fn hardware(self) -> HardwareInfo {
        // 24 x 1G RJ45 PoE+, then 4 x 10G SFP+.
        HardwareInfo {
            vendor: "Linksys".into(),
            model: "LGS328MPC".into(),
            poe: true,
            ports: (1..=28)
                .map(|index| PortSpec {
                    index,
                    media: if index <= 24 {
                        PortMedia::Copper
                    } else {
                        PortMedia::Sfp
                    },
                    max_speed_mbps: if index <= 24 { 1_000 } else { 10_000 },
                })
                .collect(),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Report {
    pub snmp_requests: u32,
    pub elapsed_ms: u64,
    /// Interface behind each port, in port order: "ifIndex ifDescr".
    pub interfaces: Vec<String>,
    /// Ports whose PoE power was read from the web API.
    pub poe_watt_ports: usize,
}

pub struct SnmpBackend {
    model: SnmpModel,
    host: String,
    community: SecretString,
    /// ifIndex of port 1, 2, ...; empty = detect.
    if_indexes: Vec<u32>,
    /// PoE watts, when a web user is configured.
    web: Option<WebPoe>,
    /// One read at a time.
    lock: tokio::sync::Mutex<()>,
    report: Mutex<Report>,
}

type Column = BTreeMap<u32, Value>;

async fn column(c: &mut Client<'_>, root: &[u32]) -> Result<Column, BackendError> {
    Ok(c.walk(root)
        .await?
        .into_iter()
        .filter_map(|(ix, v)| match ix[..] {
            [i] => Some((i, v)),
            _ => None,
        })
        .collect())
}

async fn poe_table(c: &mut Client<'_>) -> Result<HashMap<u16, PoeState>, BackendError> {
    let admin = c.walk(POE_ADMIN).await?;
    let status = c.walk(POE_STATUS).await?;
    Ok(poe_states(&admin, &status))
}

/// The packet and error columns of all interfaces.
#[derive(Default)]
struct CounterColumns {
    rx_unicast: Column,
    rx_multicast: Column,
    rx_broadcast: Column,
    tx_unicast: Column,
    tx_multicast: Column,
    tx_broadcast: Column,
    rx_errors: Column,
    tx_errors: Column,
    rx_dropped: Column,
    tx_dropped: Column,
}

impl CounterColumns {
    async fn read(c: &mut Client<'_>) -> Result<Self, BackendError> {
        Ok(Self {
            rx_unicast: column(c, IF_HC_IN_UCAST).await?,
            rx_multicast: column(c, IF_HC_IN_MCAST).await?,
            rx_broadcast: column(c, IF_HC_IN_BCAST).await?,
            tx_unicast: column(c, IF_HC_OUT_UCAST).await?,
            tx_multicast: column(c, IF_HC_OUT_MCAST).await?,
            tx_broadcast: column(c, IF_HC_OUT_BCAST).await?,
            rx_errors: column(c, IF_IN_ERRORS).await?,
            tx_errors: column(c, IF_OUT_ERRORS).await?,
            rx_dropped: column(c, IF_IN_DISCARDS).await?,
            tx_dropped: column(c, IF_OUT_DISCARDS).await?,
        })
    }

    /// `None` when any counter of interface `i` is missing.
    fn of(&self, i: u32) -> Option<PortCounters> {
        let rx_multicast = number(&self.rx_multicast, i)?;
        let tx_multicast = number(&self.tx_multicast, i)?;
        let rx_broadcast = number(&self.rx_broadcast, i)?;
        let tx_broadcast = number(&self.tx_broadcast, i)?;
        let all = |a: u64, b: u64, c: u64| a.saturating_add(b).saturating_add(c);
        Some(PortCounters {
            rx_packets: all(number(&self.rx_unicast, i)?, rx_multicast, rx_broadcast),
            tx_packets: all(number(&self.tx_unicast, i)?, tx_multicast, tx_broadcast),
            rx_multicast,
            tx_multicast,
            rx_broadcast,
            tx_broadcast,
            rx_errors: number(&self.rx_errors, i)?,
            tx_errors: number(&self.tx_errors, i)?,
            rx_dropped: number(&self.rx_dropped, i)?,
            tx_dropped: number(&self.tx_dropped, i)?,
        })
    }
}

fn number(col: &Column, i: u32) -> Option<u64> {
    col.get(&i).and_then(Value::as_u64)
}

/// `<fdb id>.<6 MAC bytes>` (Q-BRIDGE) or `<6 MAC bytes>` (BRIDGE).
fn fdb_index(ix: &[u32]) -> Option<(Option<u32>, Mac)> {
    let (fdb, mac) = match ix.len() {
        6 => (None, ix),
        7 => (Some(ix[0]), &ix[1..]),
        _ => return None,
    };
    let mut o = [0u8; 6];
    for (d, s) in o.iter_mut().zip(mac) {
        *d = u8::try_from(*s).ok()?;
    }
    let mac = Mac::from_octets(o);
    (!mac.is_multicast() && mac != Mac::default()).then_some((fdb, mac))
}

/// PoE state by port number, from the two POWER-ETHERNET-MIB columns.
fn poe_states(admin: &[(Oid, Value)], status: &[(Oid, Value)]) -> HashMap<u16, PoeState> {
    let by_port = |rows: &[(Oid, Value)]| -> HashMap<u16, u64> {
        rows.iter()
            .filter_map(|(ix, v)| match ix[..] {
                [_group, port] => Some((u16::try_from(port).ok()?, v.as_u64()?)),
                _ => None,
            })
            .collect()
    };
    let admin = by_port(admin);
    by_port(status)
        .into_iter()
        .map(|(port, s)| {
            let state = PoeState {
                // TruthValue: false(2).
                enabled: admin.get(&port) != Some(&2),
                delivering: s == LGS328MPC_DELIVERING,
                milliwatts: None,
            };
            (port, state)
        })
        .collect()
}

impl SnmpBackend {
    pub fn new(
        model: SnmpModel,
        host: &str,
        community: SecretString,
        if_indexes: Vec<u32>,
    ) -> Self {
        Self {
            model,
            host: host.trim().to_string(),
            community,
            if_indexes,
            web: None,
            lock: tokio::sync::Mutex::new(()),
            report: Mutex::new(Report::default()),
        }
    }

    /// Also read the PoE watts, with this web user (read-only is enough).
    pub fn with_web_login(mut self, user: String, password: SecretString) -> Result<Self, String> {
        self.web = Some(WebPoe::new(&self.host, user, password)?);
        Ok(self)
    }

    pub fn last_report(&self) -> Report {
        self.report
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// ifIndex of each port, in port order.
    fn map_ports(&self, types: &Column, descr: &Column) -> Result<Vec<u32>, BackendError> {
        let want = self.model.hardware().port_count();
        if !self.if_indexes.is_empty() {
            if let Some(i) = self.if_indexes.iter().find(|i| !types.contains_key(i)) {
                return Err(BackendError::Parse(format!(
                    "switch.if_indexes: the switch has no interface {i}"
                )));
            }
            return Ok(self.if_indexes.clone());
        }
        let eth: Vec<u32> = types
            .iter()
            .filter(|(_, t)| t.as_u64().is_some_and(|t| ETHERNET_TYPES.contains(&t)))
            .map(|(i, _)| *i)
            .collect();
        if eth.len() != want {
            // Never guess: a wrong mapping would show the wrong ports.
            let all: Vec<String> = types
                .iter()
                .map(|(i, t)| {
                    format!(
                        "{i}={} (type {})",
                        descr.get(i).and_then(Value::as_text).unwrap_or_default(),
                        t.as_u64().unwrap_or(0)
                    )
                })
                .collect();
            return Err(BackendError::Parse(format!(
                "expected {want} Ethernet interfaces, found {}; set switch.if_indexes. Interfaces: {}",
                eth.len(),
                all.join(", ")
            )));
        }
        Ok(eth)
    }

    async fn mac_table(
        &self,
        c: &mut Client<'_>,
        map: &[u32],
    ) -> Result<Vec<MacEntry>, BackendError> {
        let base = column(c, BASE_PORT_IFINDEX).await?;
        let port_of = |bridge_port: u64| -> Option<u16> {
            let bp = u32::try_from(bridge_port).ok()?;
            let ifindex = number(&base, bp)?;
            let pos = map.iter().position(|i| u64::from(*i) == ifindex)?;
            u16::try_from(pos + 1).ok()
        };
        let mut rows = c.walk(Q_FDB_PORT).await?;
        let mut vlan_of: HashMap<u32, u32> = HashMap::new();
        if rows.is_empty() {
            rows = c.walk(D_FDB_PORT).await?;
        } else {
            // dot1qVlanFdbId is indexed by <time mark>.<vlan>.
            for (ix, v) in c.walk(Q_VLAN_FDB_ID).await? {
                if let ([_, vlan], Some(fdb)) = (&ix[..], v.as_u64()) {
                    if let Ok(fdb) = u32::try_from(fdb) {
                        vlan_of.entry(fdb).or_insert(*vlan);
                    }
                }
            }
        }
        Ok(rows
            .iter()
            .filter_map(|(ix, v)| {
                let (fdb, mac) = fdb_index(ix)?;
                let vlan = fdb.map_or(1, |f| vlan_of.get(&f).copied().unwrap_or(f));
                Some(MacEntry {
                    mac,
                    port: port_of(v.as_u64()?)?,
                    vlan: u16::try_from(vlan)
                        .ok()
                        .filter(|v| (1..=4094).contains(v))
                        .unwrap_or(1),
                })
            })
            .collect())
    }

    async fn read_all(&self) -> Result<SwitchSnapshot, BackendError> {
        let started = Instant::now();
        let mut c = Client::connect(&self.host, &self.community).await?;
        let sys: Vec<Oid> = vec![SYS_DESCR.to_vec(), SYS_UPTIME.to_vec()];
        let sys = c.get(&sys).await?;
        let types = column(&mut c, IF_TYPE).await?;
        let descr = column(&mut c, IF_DESCR).await?;
        let map = self.map_ports(&types, &descr)?;
        let admin = column(&mut c, IF_ADMIN).await?;
        let oper = column(&mut c, IF_OPER).await?;
        let speed = column(&mut c, IF_HIGH_SPEED).await?;
        let alias = column(&mut c, IF_ALIAS).await?;
        let duplex = column(&mut c, DOT3_DUPLEX).await?;
        let fcs = column(&mut c, DOT3_FCS_ERRORS).await?;
        let rx = column(&mut c, IF_HC_IN).await?;
        let tx = column(&mut c, IF_HC_OUT).await?;
        let taken_at = SystemTime::now();
        // Packet counters are a bonus too, see PoE below.
        let counters = match CounterColumns::read(&mut c).await {
            Ok(t) => t,
            Err(e) => {
                warn!(error = %e, "packet counters not readable: reported as 0");
                CounterColumns::default()
            }
        };
        // PoE is a bonus: ports must keep working without it.
        let mut poe = match poe_table(&mut c).await {
            Ok(t) => t,
            Err(e) => {
                warn!(error = %e, "PoE table not readable: no PoE state reported");
                HashMap::new()
            }
        };
        let poe_budget_w = if poe.is_empty() {
            None
        } else {
            let rows = c.walk(POE_BUDGET).await.unwrap_or_default();
            rows.first()
                .and_then(|(_, v)| u32::try_from(v.as_u64()?).ok())
        };
        let watts = match &self.web {
            Some(w) => w.read().await,
            None => HashMap::new(),
        };
        // After the watts: uses their web session.
        let system = match &self.web {
            Some(w) => w.read_system().await,
            None => Default::default(),
        };
        for (port, mw) in &watts {
            if let Some(p) = poe.get_mut(port) {
                p.milliwatts = Some(*mw);
            }
        }

        let mut ports = Vec::with_capacity(map.len());
        for (n, i) in map.iter().enumerate() {
            let missing =
                |what: &str| BackendError::Parse(format!("interface {i}: {what} is missing"));
            let up = number(&oper, *i).ok_or_else(|| missing("ifOperStatus"))? == 1;
            ports.push(PortState {
                index: n as u16 + 1,
                up,
                speed_mbps: if up {
                    number(&speed, *i)
                        .and_then(|s| u32::try_from(s).ok())
                        .ok_or_else(|| missing("ifHighSpeed"))?
                } else {
                    0
                },
                // halfDuplex(2); unknown(1) or no EtherLike-MIB: assume full.
                full_duplex: up && number(&duplex, *i) != Some(2),
                enabled: number(&admin, *i) != Some(2),
                rx_bytes: number(&rx, *i).ok_or_else(|| missing("ifHCInOctets"))?,
                tx_bytes: number(&tx, *i).ok_or_else(|| missing("ifHCOutOctets"))?,
                rx_crc_errors: number(&fcs, *i).unwrap_or(0),
                description: alias
                    .get(i)
                    .and_then(Value::as_text)
                    .filter(|s| !s.is_empty()),
                poe: poe.get(&(n as u16 + 1)).copied(),
                counters: counters.of(*i),
            });
        }
        // Clients are a bonus: ports must keep working without them.
        let mac_table = match self.mac_table(&mut c, &map).await {
            Ok(t) => t,
            Err(e) => {
                warn!(error = %e, "MAC address table not readable: no clients reported");
                Vec::new()
            }
        };
        *self.report.lock().unwrap_or_else(|e| e.into_inner()) = Report {
            snmp_requests: c.requests,
            elapsed_ms: started.elapsed().as_millis() as u64,
            interfaces: map
                .iter()
                .map(|i| {
                    let d = descr.get(i).and_then(Value::as_text).unwrap_or_default();
                    format!("{i} {d}")
                })
                .collect(),
            poe_watt_ports: watts.len(),
        };
        Ok(SwitchSnapshot {
            taken_at,
            model_read: sys[0].as_text().filter(|s| !s.is_empty()),
            firmware_read: None,
            ports,
            mac_table,
            uptime_s: sys[1].as_u64().map(|t| t / 100),
            poe_budget_w,
            system,
        })
    }
}

#[async_trait]
impl SwitchBackend for SnmpBackend {
    fn hardware(&self) -> HardwareInfo {
        self.model.hardware()
    }

    async fn read(&self) -> Result<SwitchSnapshot, BackendError> {
        let _one = self.lock.lock().await;
        tokio::time::timeout(DEADLINE, self.read_all())
            .await
            .map_err(|_| BackendError::Deadline)?
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn backend(ix: Vec<u32>) -> SnmpBackend {
        SnmpBackend::new(
            SnmpModel::Lgs328mpc,
            "192.0.2.10",
            SecretString::new("c".into()),
            ix,
        )
    }

    fn types(eth: impl Iterator<Item = u32>) -> Column {
        let mut c: Column = eth.map(|i| (i, Value::Int(6))).collect();
        c.insert(1000, Value::Int(161)); // LAG
        c.insert(3000, Value::Int(53)); // VLAN interface
        c
    }

    #[test]
    fn ports_are_the_ethernet_interfaces_in_order() {
        let m = backend(vec![])
            .map_ports(&types(49..77), &Column::new())
            .unwrap();
        assert_eq!(m, (49..77).collect::<Vec<_>>());
    }

    #[test]
    fn an_unexpected_layout_is_refused_not_guessed() {
        let e = backend(vec![])
            .map_ports(&types(1..30), &Column::new())
            .unwrap_err()
            .to_string();
        assert!(e.contains("found 29") && e.contains("if_indexes"), "{e}");
        let own: Vec<u32> = (2..30).collect();
        assert_eq!(
            backend(own.clone())
                .map_ports(&types(1..30), &Column::new())
                .unwrap(),
            own
        );
        assert!(backend((5..33).collect())
            .map_ports(&types(1..30), &Column::new())
            .is_err());
    }

    #[test]
    fn poe_states_of_the_lgs328mpc() {
        let rows = |v: &[(u32, i64)]| -> Vec<(Oid, Value)> {
            v.iter()
                .map(|(p, n)| (vec![1, *p], Value::Int(*n)))
                .collect()
        };
        let s = poe_states(
            &rows(&[(1, 1), (7, 1), (8, 2)]),
            &rows(&[(1, 1), (7, 2), (8, 1), (9, 3)]),
        );
        let on = |enabled, delivering| PoeState {
            enabled,
            delivering,
            milliwatts: None,
        };
        assert_eq!(s[&1], on(true, false));
        assert_eq!(s[&7], on(true, true));
        assert_eq!(s[&8], on(false, false));
        // Any other status is not "delivering".
        assert!(!s[&9].delivering);
        assert!(!s.contains_key(&25));
        assert!(poe_states(&[], &[]).is_empty());
    }

    #[test]
    fn packet_counters_add_up_and_are_never_partial() {
        let col = |v: u64| -> Column { [(7, Value::Int(v as i64))].into() };
        let mut c = CounterColumns {
            rx_unicast: col(100),
            rx_multicast: col(20),
            rx_broadcast: col(3),
            tx_unicast: col(400),
            tx_multicast: col(50),
            tx_broadcast: col(6),
            rx_errors: col(1),
            tx_errors: col(2),
            rx_dropped: col(3),
            tx_dropped: col(4),
        };
        let p = c.of(7).unwrap();
        assert_eq!((p.rx_packets, p.tx_packets), (123, 456));
        assert_eq!((p.rx_multicast, p.tx_multicast), (20, 50));
        assert_eq!((p.rx_broadcast, p.tx_broadcast), (3, 6));
        assert_eq!((p.rx_errors, p.tx_errors), (1, 2));
        assert_eq!((p.rx_dropped, p.tx_dropped), (3, 4));
        assert!(c.of(8).is_none());
        c.tx_unicast = Column::new();
        assert!(c.of(7).is_none());
    }

    #[test]
    fn fdb_indexes() {
        let mac: Mac = "00:00:5e:00:53:21".parse().unwrap();
        assert_eq!(fdb_index(&[20, 0, 0, 94, 0, 83, 33]), Some((Some(20), mac)));
        assert_eq!(fdb_index(&[0, 0, 94, 0, 83, 33]), Some((None, mac)));
        assert_eq!(fdb_index(&[1, 1, 0, 94, 0, 0, 1]), None); // multicast
        assert_eq!(fdb_index(&[0, 0, 94, 0, 83, 300]), None);
        assert_eq!(fdb_index(&[1, 2]), None);
    }
}
