// Vendored tg-ws-proxy-rs: rustls 0.23.46 deprecates ClientConfig::builder() /
// ring::default_provider() in favour of builder_with_provider(); the upstream
// code still works, so silence those deprecation warnings for the vendored crate.
#![allow(deprecated)]

mod cf_h2;
pub mod check;
pub mod config;
pub mod crypto;
pub mod default_domains;
pub mod faketls;
pub mod inbound;
pub mod limits;
pub mod outbound;
pub mod pool;
pub mod proxy;
pub mod runtime;
pub mod server;
pub mod splitter;
#[cfg(target_os = "linux")]
mod transparent;
pub mod ws_client;
