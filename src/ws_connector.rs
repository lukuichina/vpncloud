// VpnCloud - Peer-to-Peer VPN
//
// Out-of-band WebSocket control plane.
//
// `ProxyConnection::connect`/`listen` (DNS + TCP + TLS + WebSocket upgrade) is
// blocking and used to stall the whole `GenericCloud` data-plane event loop
// whenever a `wss://` peer was (re)connected inline. This module moves that
// slow control-plane work into background threads: each `wss://` URL gets its
// own control worker performing the handshake with exponential back-off, and
// hands the already-connected `ProxyConnection` back to the main loop through
// a `crossbeam_channel`. The main loop mounts it as a transport without ever
// blocking on `poll_timeout_ms`.

use crate::channel_io::NetWake;
use crate::net::TransportId;
use crate::wsproxy::ProxyConnection;
use crossbeam_channel::{Receiver, Sender, bounded};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

/// Request to establish one WebSocket transport in the background control plane.
#[derive(Clone, Debug)]
pub struct WsConnectRequest {
    pub transport_id: TransportId,
    pub url: String,
    pub sni: Option<String>,
    pub insecure: bool,
}

/// Result of a completed WebSocket handshake, ready to be mounted by the data plane.
pub struct WsConnectResult {
    pub transport_id: TransportId,
    pub url: String,
    pub socket: ProxyConnection,
}

/// Spawn a background control-plane worker for one WebSocket URL.
///
/// The worker repeatedly performs the blocking `ProxyConnection::connect` /
/// `listen` handshake with exponential back-off (1s .. 15s). On success it
/// sends the ready `ProxyConnection` on `res_tx` and signals `wake` so the
/// main event loop can mount it without waiting for the next poll timeout.
///
/// `stop` allows an orderly shutdown (the worker exits promptly when set).
///
/// Returns `(req_tx, res_rx)`: submit `WsConnectRequest`s on `req_tx`, drain
/// finished `WsConnectResult`s on `res_rx` and mount them as transports.
pub fn spawn_ws_control_worker(
    wake: NetWake,
    stop: Arc<AtomicBool>,
) -> (Sender<WsConnectRequest>, Receiver<WsConnectResult>) {
    let (req_tx, req_rx) = bounded::<WsConnectRequest>(32);
    let (res_tx, res_rx) = bounded::<WsConnectResult>(32);

    thread::Builder::new()
        .name("vpncloud-ws-ctrl".to_string())
        .spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                let req = match req_rx.recv() {
                    Ok(r) => r,
                    Err(_) => break, // channel closed -> shutdown
                };
                if stop.load(Ordering::Relaxed) {
                    break;
                }

                let mut backoff = Duration::from_secs(1);
                'retry: loop {
                    if stop.load(Ordering::Relaxed) {
                        break 'retry;
                    }
                    let conn_res =
                        ProxyConnection::connect(&req.url, req.sni.as_deref(), req.insecure);

                    match conn_res {
                        Ok(socket) => {
                            info!(
                                "ws-ctrl: handshake done for {} (transport={:?})",
                                req.url, req.transport_id
                            );
                            let _ = res_tx.send(WsConnectResult {
                                transport_id: req.transport_id,
                                url: req.url.clone(),
                                socket,
                            });
                            // Wake the main loop so it mounts the transport without
                            // waiting for the next poll timeout.
                            wake.signal();
                            break 'retry;
                        }
                        Err(e) => {
                            warn!(
                                "ws-ctrl: handshake for {} failed: {}, retrying in {:?}",
                                req.url, e, backoff
                            );
                            // Interruptible sleep so shutdown stays prompt.
                            let mut elapsed = 0u64;
                            let step: u64 = 200;
                            let limit = backoff.as_millis() as u64;
                            while elapsed < limit && !stop.load(Ordering::Relaxed) {
                                let remaining = limit - elapsed;
                                let sleep_ms = step.min(remaining);
                                thread::sleep(Duration::from_millis(sleep_ms));
                                elapsed += sleep_ms;
                            }
                            backoff = (backoff * 2).min(Duration::from_secs(15));
                        }
                    }
                }
            }
        })
        .expect("failed to spawn ws control worker");

    (req_tx, res_rx)
}
