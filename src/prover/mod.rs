mod config;

pub use config::ProverConfig;

use async_io_stream::IoStream;
use enum_try_as_inner::EnumTryAsInner;
use futures::{io::AsyncReadExt as _, TryFutureExt};
use rangeset::set::RangeSet;
use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use tlsn::{
    config::{
        prove::ProveConfig,
        tls::TlsClientConfig,
        tls_commit::{mpc::MpcTlsConfig, TlsCommitConfig},
    },
    connection::ServerName,
    prover::state,
    webpki::{CertificateDer, PrivateKeyDer, RootCertStore},
    Session, SessionHandle,
};
use tracing::info;
use wasm_bindgen::{prelude::*, JsError};
use wasm_bindgen_futures::spawn_local;
use ws_stream_wasm::{WsMeta, WsStreamIo};

// Direct console.log for debugging (bypasses tracing, always visible)
#[wasm_bindgen]
extern "C" {
    #[wasm_bindgen(js_namespace = console)]
    fn log(s: &str);
}
macro_rules! console_log {
    ($($arg:tt)*) => { log(&format!("[WASM] {}", format!($($arg)*))) };
}

use tls_client_async::TlsConnection;

use crate::{io::FuturesIo, types::*};

type Result<T> = std::result::Result<T, JsError>;

/// The IO type returned by the session driver when using WebSocket transport.
type WsIo = IoStream<WsStreamIo, Vec<u8>>;

#[wasm_bindgen(js_name = Prover)]
pub struct JsProver {
    config: ProverConfig,
    state: State,
}

#[derive(EnumTryAsInner)]
#[derive_err(Debug)]
enum State {
    Initialized,
    CommitAccepted {
        prover: tlsn::prover::Prover<state::CommitAccepted>,
        handle: SessionHandle,
        socket_rx: futures::channel::oneshot::Receiver<std::result::Result<WsIo, tlsn::Error>>,
    },
    Committed {
        prover: tlsn::prover::Prover<state::Committed>,
        handle: SessionHandle,
        socket_rx: futures::channel::oneshot::Receiver<std::result::Result<WsIo, tlsn::Error>>,
    },
    Complete,
    Error,
}

impl std::fmt::Debug for State {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            State::Initialized => write!(f, "Initialized"),
            State::CommitAccepted { .. } => write!(f, "CommitAccepted"),
            State::Committed { .. } => write!(f, "Committed"),
            State::Complete => write!(f, "Complete"),
            State::Error => write!(f, "Error"),
        }
    }
}

impl State {
    fn take(&mut self) -> Self {
        std::mem::replace(self, State::Error)
    }
}

#[wasm_bindgen(js_class = Prover)]
impl JsProver {
    #[wasm_bindgen(constructor)]
    pub fn new(config: ProverConfig) -> Result<JsProver> {
        Ok(JsProver {
            config,
            state: State::Initialized,
        })
    }

    /// Set up the prover.
    ///
    /// Performs MPC setup and connects to the verifier via WebSocket.
    /// Uses a oneshot channel to reclaim the socket after MPC completes —
    /// needed to read the settlement result from the server.
    pub async fn setup(&mut self, verifier_url: &str) -> Result<()> {
        let State::Initialized = self.state.take() else {
            return Err(JsError::new("prover is not in initialized state"));
        };

        let tls_commit_config = TlsCommitConfig::builder()
            .protocol({
                let mut builder = MpcTlsConfig::builder()
                    .max_sent_data(self.config.max_sent_data)
                    .max_recv_data(self.config.max_recv_data);

                if let Some(value) = self.config.max_recv_data_online {
                    builder = builder.max_recv_data_online(value);
                }

                if let Some(value) = self.config.max_sent_records {
                    builder = builder.max_sent_records(value);
                }

                if let Some(value) = self.config.max_recv_records_online {
                    builder = builder.max_recv_records_online(value);
                }

                if let Some(value) = self.config.defer_decryption_from_start {
                    builder = builder.defer_decryption_from_start(value);
                }

                builder.network(self.config.network.into()).build()
            }?)
            .build()?;

        info!("connecting to verifier");

        let (_, verifier_conn) = WsMeta::connect(verifier_url, None).await?;

        info!("connected to verifier");

        let session = Session::new(verifier_conn.into_io());
        let (driver, mut handle) = session.split();

        // Use a oneshot channel to reclaim the socket after the session driver completes.
        // In WASM, spawn_local is fire-and-forget (no JoinHandle), so the oneshot
        // channel is the only way to get the socket back for reading the settlement result.
        let (socket_tx, socket_rx) = futures::channel::oneshot::channel();
        spawn_local(async move {
            let result = driver.await;
            let _ = socket_tx.send(result);
        });

        let prover_config = tlsn::config::prover::ProverConfig::builder().build()?;
        let prover = handle.new_prover(prover_config)?;

        let prover = prover
            .commit(tls_commit_config)
            .await
            .map_err(|e| JsError::new(&e.to_string()))?;

        self.state = State::CommitAccepted {
            prover,
            handle,
            socket_rx,
        };

        Ok(())
    }

    /// Send the HTTP request to the server.
    pub async fn send_request(
        &mut self,
        ws_proxy_url: &str,
        request: HttpRequest,
    ) -> Result<HttpResponse> {
        let State::CommitAccepted {
            prover,
            handle,
            socket_rx,
        } = self.state.take()
        else {
            return Err(JsError::new("prover is not in commit accepted state"));
        };

        let mut builder = TlsClientConfig::builder()
            .server_name(ServerName::Dns(
                self.config
                    .server_name
                    .clone()
                    .try_into()
                    .map_err(|_| JsError::new("invalid server name"))?,
            ))
            .root_store(RootCertStore::mozilla());

        if let Some((certs, key)) = self.config.client_auth.clone() {
            let certs = certs
                .into_iter()
                .map(|cert| {
                    // Try to parse as PEM-encoded, otherwise assume DER.
                    if let Ok(cert) = CertificateDer::from_pem_slice(&cert) {
                        cert
                    } else {
                        CertificateDer(cert)
                    }
                })
                .collect();
            let key = PrivateKeyDer(key);
            builder = builder.client_auth((certs, key));
        }

        let tls_config = builder.build()?;

        info!("connecting to server");

        let (_, server_conn) = WsMeta::connect(ws_proxy_url, None).await?;

        info!("connected to server");

        let (tls_conn, prover_fut) = prover
            .connect(tls_config, server_conn.into_io())
            .await
            .map_err(|e| JsError::new(&e.to_string()))?;

        info!("sending request");

        let (response, prover) = futures::try_join!(
            send_request(tls_conn, request),
            prover_fut.map_err(|e| JsError::new(&e.to_string()))
        )?;

        info!("response received");

        self.state = State::Committed {
            prover,
            handle,
            socket_rx,
        };

        Ok(response)
    }

    /// Returns the transcript.
    pub fn transcript(&self) -> Result<Transcript> {
        let State::Committed { prover, .. } = &self.state else {
            return Err(JsError::new("prover is not in committed state"));
        };

        Ok(Transcript::from(prover.transcript()))
    }

    /// Prove and settle: reveal selected transcript ranges to verifier, then
    /// receive the EIP-712 settlement signature from the oracle server.
    ///
    /// Flow:
    /// 1. Build ProveConfig with reveal ranges (everything except access tokens)
    /// 2. prove() — sends PartialTranscript to verifier (only revealed data)
    /// 3. Server verifies, decides settlement, signs EIP-712
    /// 4. Read settlement result from reclaimed socket
    pub async fn settle(&mut self, reveal: RevealRanges) -> Result<SettlementOutput> {
        let State::Committed {
            mut prover,
            handle,
            socket_rx,
        } = self.state.take()
        else {
            return Err(JsError::new("prover is not in committed state"));
        };

        console_log!("settle() called, building prove config...");

        // Build ProveConfig in a block to limit the transcript borrow scope.
        // ProveConfig::builder borrows prover.transcript(), but prove() consumes prover.
        let config = {
            let mut builder = ProveConfig::builder(prover.transcript());
            builder.server_identity();
            let sent_ranges: RangeSet<usize> = RangeSet::from(reveal.sent);
            let recv_ranges: RangeSet<usize> = RangeSet::from(reveal.recv);
            builder
                .reveal_sent(&sent_ranges)
                .map_err(|e| JsError::new(&format!("reveal_sent failed: {e}")))?;
            builder
                .reveal_recv(&recv_ranges)
                .map_err(|e| JsError::new(&format!("reveal_recv failed: {e}")))?;
            builder
                .build()
                .map_err(|e| JsError::new(&format!("prove config build failed: {e}")))?
        };

        console_log!("prove config built, sending proof to verifier...");

        // Prove: sends PartialTranscript (revealed ranges only) to verifier.
        // The verifier blocks on verify() until this message arrives.
        prover
            .prove(&config)
            .await
            .map_err(|e| JsError::new(&format!("prove failed: {e}")))?;

        // Close session handle and reclaim socket
        handle.close();

        console_log!("MPC closed, reclaiming socket...");

        let mut socket = socket_rx
            .await
            .map_err(|_| JsError::new("session driver channel cancelled"))?
            .map_err(|e| JsError::new(&format!("session driver error: {e}")))?;

        // Read settlement result from server: result_len(u64) | bincode(SettlementResult)
        let mut len_buf = [0u8; 8];
        socket
            .read_exact(&mut len_buf)
            .await
            .map_err(|e| JsError::new(&format!("failed to read result length: {e}")))?;
        let result_len = u64::from_le_bytes(len_buf) as usize;

        console_log!("reading settlement result ({} bytes)...", result_len);

        let mut result_bytes = vec![0u8; result_len];
        socket
            .read_exact(&mut result_bytes)
            .await
            .map_err(|e| JsError::new(&format!("failed to read result: {e}")))?;

        let result: SettlementResult = bincode::deserialize(&result_bytes)
            .map_err(|e| JsError::new(&format!("failed to deserialize settlement result: {e}")))?;

        console_log!(
            "settlement: asset_id={}, decision={}, sig=0x{}",
            result.asset_id,
            result.decision,
            hex::encode(&result.signature)
        );

        self.state = State::Complete;

        Ok(SettlementOutput {
            signature: format!("0x{}", hex::encode(&result.signature)),
            asset_id: result.asset_id,
            decision: result.decision,
            refund_reason: result.refund_reason,
        })
    }
}

async fn send_request(conn: TlsConnection, request: HttpRequest) -> Result<HttpResponse> {
    let conn = FuturesIo::new(conn);
    let request = hyper::Request::<Full<Bytes>>::try_from(request)?;

    let (mut request_sender, conn) = hyper::client::conn::http1::handshake(conn).await?;

    spawn_local(async move { conn.await.expect("connection runs to completion") });

    let response = request_sender.send_request(request).await?;

    let (response, body) = response.into_parts();

    // Consume the body to ensure the full response is read into the transcript.
    let _body = body.collect().await?;

    let headers: Vec<(String, Vec<u8>)> = response
        .headers
        .into_iter()
        .map(|(k, v)| {
            (
                k.map(|k| k.to_string()).unwrap_or_default(),
                v.as_bytes().to_vec(),
            )
        })
        .collect();

    Ok(HttpResponse {
        status: response.status.as_u16(),
        headers,
    })
}

