use std::{
    collections::HashSet,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::{Duration, Instant},
};

use mdns_sd::{ServiceDaemon, ServiceEvent};
use serde::Deserialize;
use serde_json::json;
use unspool_proto::device;

use crate::{Error, UploadProgress, client::Sealed, send::Upload};

pub const SERVICE: &str = "_unspool._tcp.local.";
pub const DISCOVERY: Duration = Duration::from_millis(1500);

pub fn discover(peer: &str, wait: Duration) -> Option<SocketAddr> {
    let daemon = ServiceDaemon::new().ok()?;
    let events = daemon.browse(SERVICE).ok()?;
    let end = Instant::now() + wait;
    let mut found = None;
    while let Some(left) = end.checked_duration_since(Instant::now()) {
        match events.recv_timeout(left) {
            Ok(ServiceEvent::ServiceResolved(info))
                if info.get_property_val_str("id") == Some(peer) =>
            {
                let address = info.get_addresses_v4().into_iter().map(IpAddr::V4).next();
                found = address.map(|ip| SocketAddr::new(ip, info.get_port()));
                if found.is_some() {
                    break;
                }
            }
            Ok(_) => {}
            Err(_) => break,
        }
    }
    let _ = daemon.shutdown();
    found
}

fn network(error: reqwest::Error) -> Error {
    Error::Network {
        message: error.without_url().to_string(),
    }
}

#[derive(Deserialize)]
struct Receipt {
    accepted: bool,
    receipt: String,
}

pub fn push(
    address: SocketAddr,
    sealed: &Sealed,
    path: &str,
    key: &[u8; 32],
    progress: &Option<Arc<dyn UploadProgress>>,
) -> Result<bool, Error> {
    let http = reqwest::blocking::Client::builder()
        .connect_timeout(Duration::from_secs(2))
        .timeout(Duration::from_secs(30))
        .build()
        .map_err(network)?;
    let base = format!("http://{address}/lan/v1/transfers");
    let opened = http
        .post(&base)
        .json(&json!({"payload": sealed.payload, "signature": sealed.signature}))
        .send()
        .map_err(network)?;
    match opened.status().as_u16() {
        204 => {}
        409 => return Ok(false),
        code => return Err(Error::Status { code }),
    }
    let mut receipt = None;
    Upload {
        id: &sealed.id,
        key,
        path,
        size: sealed.size,
        chunks: sealed.chunks,
        stored: &HashSet::new(),
        progress,
    }
    .run(|index, chunk| {
        let response = http
            .put(format!("{base}/{}/chunks/{index}", sealed.id))
            .body(chunk.to_vec())
            .send()
            .map_err(network)?;
        let code = response.status().as_u16();
        if index + 1 < sealed.chunks {
            return if code == 204 {
                Ok(())
            } else {
                Err(Error::Status { code })
            };
        }
        if !matches!(code, 200 | 422) {
            return Err(Error::Status { code });
        }
        receipt = Some(response.json::<Receipt>().map_err(network)?);
        Ok(())
    })?;
    let receipt = receipt.ok_or_else(|| Error::invalid("no receipt"))?;
    if !device::verify(
        &sealed.target.peer_key,
        &device::receipt_message(&sealed.id, receipt.accepted),
        &receipt.receipt,
    ) {
        return Err(Error::invalid(
            "the receipt is not signed by the other device",
        ));
    }
    if receipt.accepted {
        Ok(true)
    } else {
        Err(Error::invalid("the other device rejected the file"))
    }
}
