//! What every Kinko desktop program shares. The agent holds the unlocked keys
//! and answers apps over relays (NIP-46); the command line and the windows are
//! clients of its socket and never see a secret key unless it is exported.

pub mod agent;
pub mod files;
pub mod ipc;
pub mod relays;
pub mod service;
pub mod signer;
pub mod store;
pub mod text;
pub mod vault;

pub use nostr;

/// Milliseconds since 1970, as the phone app counts.
pub fn now_ms() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_millis() as i64)
}

pub fn random<const N: usize>() -> [u8; N] {
    let mut bytes = [0u8; N];
    getrandom::fill(&mut bytes).expect("the system gives no random numbers");
    bytes
}

pub fn random_hex<const N: usize>() -> String {
    random::<N>().iter().map(|b| format!("{b:02x}")).collect()
}
