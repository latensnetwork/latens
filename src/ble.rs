//! Bluetooth Low Energy store-and-forward relay. Compiled only with `--features bluetooth`.
//!
//! WHAT IT DOES
//!   Tier 4 of the transport stack. When the node or wallet can't reach any of I2P,
//!   Yggdrasil or Tor (see `relay::Connectivity`), txs are queued in a `RelayStore` and
//!   pushed (signed and proven) to nearby devices running this service. They
//!   check the proof, store the tx (deduped by tx hash, hop limit, TTL, size cap, see
//!   `relay::RelayStore`), and pass it on. Any device that is online submits it into the
//!   normal I2P/Yggdrasil/Tor + Dandelion++ path. Only transactions are relayed; blocks are not.
//!
//! WHAT IT DOES NOT DO: CONFIRM ANYTHING
//!   A relayed tx is NOT final. Until a device reaches the network and the tx is mined,
//!   the sender can still spend the same notes elsewhere. Nullifiers stop a double spend
//!   only once one of the spends is in a block. An offline recipient must treat a
//!   Bluetooth payment as "pending", never as received.
//!
//! PRIVACY TRADEOFF (why this is off by default)
//!   The rest of Latens is built so nobody learns where a node is. Bluetooth undoes
//!   that for anyone in radio range (~10-100 m):
//!     * advertising the Latens service UUID tells everyone nearby "an Latens user is
//!       here", and the adapter's BLE address / radio fingerprint can identify the device
//!       (BlueZ may rotate private addresses, but that isn't guaranteed);
//!     * a device that pushes a tx that nobody has seen before is very likely its origin,
//!       so a nearby listener can link a tx to a person standing there. Dandelion++ does
//!       not help against this;
//!     * BLE links here are not encrypted or authenticated: anyone nearby can read the
//!       relayed txs (they are public chain data anyway) and see who sent them.
//!   Turn it off at runtime with `--ble-fallback off`, or build without the feature.
//!
//! ROLES
//!   * sender (central): `btleplug`, cross-platform. Scans for the service UUID,
//!     connects, writes fixed-size chunks to the RX characteristic.
//!   * receiver (GATT server + advertising): `bluer` (BlueZ), Linux only. Other platforms
//!     can send but not receive.
//!
//! FRAMING: the same padded frames as the IP transports (`net::encode_frame`),
//! cut into 182-byte chunks (`relay::chunk_frame`), so every write has the same size.
//!
//! STATUS: compiles and the framing/relay logic is unit-tested, but this code has NOT
//! been tested on real Bluetooth radios.

use crate::chain::ZKTransaction;
use crate::net::{encode_frame, os_rng, Msg};
use crate::relay::{chunk_frame, BLE_CHUNK};
use rand::Rng;
use btleplug::api::{Central, Manager as _, Peripheral as _, ScanFilter, WriteType};
use btleplug::platform::Manager;
use std::time::Duration;
use tokio::sync::mpsc;
use tokio::time::{sleep, timeout};
use uuid::Uuid;

pub const SERVICE_UUID: Uuid = Uuid::from_u128(0x6f62_7363_7572_6100_8000_0080_5f9b_34fb);
pub const RX_CHAR_UUID: Uuid = Uuid::from_u128(0x6f62_7363_7572_6101_8000_0080_5f9b_34fb);
const MAX_DEVICES_PER_PUSH: usize = 4;

fn e<E: std::fmt::Display>(err: E) -> String {
    err.to_string()
}

/// Encodes `(tx, hops)` items as relay frames and pushes them to up to 4 nearby devices.
/// Returns how many devices accepted every chunk.
pub async fn push_txs(items: &[(ZKTransaction, u8)], scan_for: Duration) -> Result<usize, String> {
    let mut rng = os_rng();
    let frames: Vec<Vec<[u8; BLE_CHUNK]>> = items
        .iter()
        .filter_map(|(tx, hops)| {
            let f = encode_frame(&Msg::Relay { tx: tx.clone(), hops: *hops }).ok()?;
            chunk_frame(&f, rng.gen())
        })
        .collect();
    if frames.is_empty() {
        return Ok(0);
    }
    let manager = Manager::new().await.map_err(e)?;
    let adapter = manager
        .adapters()
        .await
        .map_err(e)?
        .into_iter()
        .next()
        .ok_or_else(|| "no Bluetooth adapter found".to_string())?;
    adapter.start_scan(ScanFilter { services: vec![SERVICE_UUID] }).await.map_err(e)?;
    sleep(scan_for).await;
    let peripherals = adapter.peripherals().await.map_err(e)?;
    let _ = adapter.stop_scan().await;

    let mut delivered = 0;
    for p in peripherals {
        if delivered >= MAX_DEVICES_PER_PUSH {
            break;
        }
        let advertises = matches!(p.properties().await, Ok(Some(props)) if props.services.contains(&SERVICE_UUID));
        if !advertises {
            continue;
        }
        if !matches!(timeout(Duration::from_secs(10), p.connect()).await, Ok(Ok(()))) {
            continue;
        }
        let mut ok = p.discover_services().await.is_ok();
        let ch = p.characteristics().into_iter().find(|c| c.uuid == RX_CHAR_UUID);
        match (&ch, ok) {
            (Some(ch), true) => {
                'frames: for chunks in &frames {
                    for c in chunks {
                        // With-response writes: slower, but chunks aren't silently dropped.
                        if p.write(ch, c, WriteType::WithResponse).await.is_err() {
                            ok = false;
                            break 'frames;
                        }
                    }
                }
            }
            _ => ok = false,
        }
        let _ = p.disconnect().await;
        if ok {
            delivered += 1;
        }
    }
    Ok(delivered)
}

/// Keeps the advertisement and GATT service alive; dropping it stops both.
#[cfg(target_os = "linux")]
pub struct ReceiverGuard {
    _adv: bluer::adv::AdvertisementHandle,
    _app: bluer::gatt::local::ApplicationHandle,
}

#[cfg(not(target_os = "linux"))]
pub struct ReceiverGuard;

/// Advertise the relay service and deliver every reassembled `Msg::Relay` to `out`.
/// Junk chunks and non-relay messages are dropped.
#[cfg(target_os = "linux")]
pub async fn start_receiver(out: mpsc::Sender<(ZKTransaction, u8)>) -> Result<ReceiverGuard, String> {
    use crate::net::{decode_frame, now_secs};
    use crate::relay::Reassembler;
    use bluer::adv::Advertisement;
    use bluer::gatt::local::{
        Application, Characteristic, CharacteristicWrite, CharacteristicWriteMethod, Service,
    };
    use futures::FutureExt;
    use std::sync::{Arc, Mutex};

    let session = bluer::Session::new().await.map_err(e)?;
    let adapter = session.default_adapter().await.map_err(e)?;
    adapter.set_powered(true).await.map_err(e)?;
    let adv = Advertisement {
        service_uuids: vec![SERVICE_UUID].into_iter().collect(),
        discoverable: Some(true),
        // No local_name: don't broadcast a human-readable device name.
        local_name: None,
        ..Default::default()
    };
    let adv_handle = adapter.advertise(adv).await.map_err(e)?;

    let reasm = Arc::new(Mutex::new(Reassembler::new()));
    let app = Application {
        services: vec![Service {
            uuid: SERVICE_UUID,
            primary: true,
            characteristics: vec![Characteristic {
                uuid: RX_CHAR_UUID,
                write: Some(CharacteristicWrite {
                    write: true,
                    write_without_response: true,
                    method: CharacteristicWriteMethod::Fun(Box::new(move |value, _req| {
                        let reasm = reasm.clone();
                        let out = out.clone();
                        async move {
                            let frame = reasm.lock().unwrap().push(&value, now_secs());
                            if let Some(frame) = frame {
                                if let Ok((Msg::Relay { tx, hops }, _)) = decode_frame(&frame) {
                                    let _ = out.try_send((tx, hops)); // full queue => drop
                                }
                            }
                            Ok(())
                        }
                        .boxed()
                    })),
                    ..Default::default()
                }),
                ..Default::default()
            }],
            ..Default::default()
        }],
        ..Default::default()
    };
    let app_handle = adapter.serve_gatt_application(app).await.map_err(e)?;
    Ok(ReceiverGuard { _adv: adv_handle, _app: app_handle })
}

#[cfg(not(target_os = "linux"))]
pub async fn start_receiver(_out: mpsc::Sender<(ZKTransaction, u8)>) -> Result<ReceiverGuard, String> {
    Err("receiving needs Linux/BlueZ in this build".into())
}
