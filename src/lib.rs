//! WASM bindings for TLSNotary MPC-TLS prover + oracle settlement.
//!
//! This crate provides the browser-side TLSNotary prover that:
//! - `Prover::setup()` — connect to verifier, set up MPC-TLS
//! - `Prover::send_request()` — send HTTP request through MPC-TLS
//! - `Prover::settle()` — close MPC, receive EIP-712 settlement signature

#![cfg(target_arch = "wasm32")]
#![deny(unreachable_pub, unused_must_use, clippy::all)]
#![allow(non_snake_case)]

pub(crate) mod io;
mod log;
pub mod prover;
pub mod types;

pub use log::{LoggingConfig, LoggingLevel};

use wasm_bindgen::prelude::*;
use wasm_bindgen_futures::JsFuture;

/// Initializes the module.
///
/// Sets up browser console logging and spawns a rayon thread pool using
/// web workers for parallelism.
#[wasm_bindgen]
pub async fn initialize(
    logging_config: Option<LoggingConfig>,
    thread_count: usize,
) -> Result<(), JsValue> {
    log::init_logging(logging_config);

    JsFuture::from(web_spawn::start_spawner()).await?;

    // Initialize rayon global thread pool.
    rayon::ThreadPoolBuilder::new()
        .num_threads(thread_count)
        .spawn_handler(|thread| {
            // Drop join handle.
            let _ = web_spawn::spawn(move || thread.run());
            Ok(())
        })
        .build_global()
        .unwrap_throw();

    Ok(())
}

/// Diagnostic: test that rayon thread pool works by running a parallel sum.
#[wasm_bindgen]
pub fn test_rayon() -> u64 {
    use rayon::prelude::*;
    (0u64..1000).into_par_iter().sum()
}
