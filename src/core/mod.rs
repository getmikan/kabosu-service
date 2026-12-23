pub mod command;
pub use command::IpcCommand;

pub mod structure;
pub use structure::{ClashConfig, CoreConfig, WriterConfig};

#[cfg(feature = "standalone")]
mod auth;
#[cfg(feature = "standalone")]
mod logger;
#[cfg(feature = "standalone")]
mod manager;
#[cfg(feature = "standalone")]
mod security;
#[cfg(feature = "standalone")]
mod server;
#[cfg(feature = "standalone")]
mod state;
#[cfg(feature = "standalone")]
mod tun_cleanup;
#[cfg(feature = "standalone")]
mod corp_vpn;
#[cfg(feature = "standalone")]
pub mod killswitch;
#[cfg(feature = "standalone")]
pub mod egress_guard;

#[cfg(feature = "standalone")]
pub use server::{run_ipc_server, stop_ipc_server};
#[cfg(all(feature = "standalone", windows))]
pub use security::reload_pinned_core_hashes;
