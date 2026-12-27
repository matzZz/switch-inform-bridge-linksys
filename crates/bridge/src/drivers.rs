//! Driver registry: the only place that knows the concrete backends.
//! Adding a driver = a new crate implementing `SwitchBackend` + one arm here.

use std::sync::Arc;

use anyhow::{anyhow, bail, Result};
use switch_inform_core::{HardwareInfo, SwitchBackend};
use switch_inform_netgear_plus::{EmxModel, Limits, NetgearPlusBackend};
use switch_inform_snmp::{SnmpBackend, SnmpModel};
use tracing::warn;

use crate::config::Config;

pub struct Driver {
    pub backend: Arc<dyn SwitchBackend>,
    /// Report of the last session (requests, logout), as JSON.
    pub report: Box<dyn Fn() -> serde_json::Value + Send + Sync>,
}

fn netgear_model(cfg: &Config) -> Result<EmxModel> {
    EmxModel::from_name(&cfg.switch.model).ok_or_else(|| {
        anyhow!(
            "netgear-plus: unsupported model {:?} (GS810EMX, GS110EMX, XS512EM)",
            cfg.switch.model
        )
    })
}

fn snmp_model(cfg: &Config) -> Result<SnmpModel> {
    let model = SnmpModel::from_name(&cfg.switch.model)
        .ok_or_else(|| anyhow!("snmp: unsupported model {:?} (LGS328MPC)", cfg.switch.model))?;
    if cfg.switch.fixtures_dir.is_some() {
        bail!("snmp: switch.fixtures_dir is not supported");
    }
    let (n, want) = (cfg.switch.if_indexes.len(), model.hardware().port_count());
    if n != 0 && n != want {
        bail!("switch.if_indexes has {n} entries, this model has {want} ports");
    }
    Ok(model)
}

/// Static hardware description, without any I/O or secret.
pub fn hardware(cfg: &Config) -> Result<HardwareInfo> {
    match cfg.switch.driver.as_str() {
        "netgear-plus" => Ok(netgear_model(cfg)?.hardware()),
        "snmp" => Ok(snmp_model(cfg)?.hardware()),
        other => bail!("unknown switch.driver {other:?} (available: netgear-plus, snmp)"),
    }
}

pub fn build(cfg: &Config) -> Result<Driver> {
    match cfg.switch.driver.as_str() {
        "netgear-plus" => {
            let model = netgear_model(cfg)?;
            if !model.tested() {
                warn!(
                    model = model.name(),
                    "this model is UNTESTED with this bridge"
                );
            }
            let backend = Arc::new(match &cfg.switch.fixtures_dir {
                Some(dir) => {
                    warn!(dir = %dir.display(), "LAB MODE: serving fixture pages, no switch is contacted");
                    NetgearPlusBackend::fixtures(model, dir, Limits::default())
                }
                None => NetgearPlusBackend::http(
                    model,
                    cfg.password()?,
                    &cfg.switch.host,
                    Limits::default(),
                )
                .map_err(|e| anyhow!("{e}"))?,
            });
            let b2 = backend.clone();
            Ok(Driver {
                backend,
                report: Box::new(move || {
                    serde_json::to_value(b2.last_report()).unwrap_or_default()
                }),
            })
        }
        "snmp" => {
            let model = snmp_model(cfg)?;
            warn!(
                model = %cfg.switch.model,
                "this model is UNTESTED with this bridge"
            );
            let mut backend = SnmpBackend::new(
                model,
                &cfg.switch.host,
                cfg.password()?,
                cfg.switch.if_indexes.clone(),
            );
            if let Some((user, password)) = Config::web_login() {
                backend = backend
                    .with_web_login(user, password)
                    .map_err(|e| anyhow!("web client: {e}"))?;
            }
            let backend = Arc::new(backend);
            let b2 = backend.clone();
            Ok(Driver {
                backend,
                report: Box::new(move || {
                    serde_json::to_value(b2.last_report()).unwrap_or_default()
                }),
            })
        }
        other => bail!("unknown switch.driver {other:?} (available: netgear-plus, snmp)"),
    }
}
