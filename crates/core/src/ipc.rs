//! What the agent and its clients say to each other: one JSON line there, one
//! back. `Watch` keeps the line open and brings a line for every change.

use anyhow::{Context, Result, anyhow, bail};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;

use crate::store::Policy;

#[derive(Serialize, Deserialize)]
#[serde(tag = "do", rename_all = "snake_case")]
pub enum Call {
    Status,
    Create { passphrase: String },
    Unlock { passphrase: String },
    Lock,
    Quit,
    Passphrase { old: String, new: String },
    AccountNew { name: String },
    AccountImport { secret: String, password: Option<String>, name: String },
    AccountRename { account: String, name: String },
    AccountDefault { account: String },
    AccountRemove { account: String, passphrase: String },
    /// password: as ncryptsec under it; else the plain nsec and words.
    AccountExport { account: Option<String>, passphrase: String, password: Option<String> },
    /// Who a nostrconnect link belongs to, before anything is agreed.
    Look { link: String },
    Connect { link: String, account: Option<String>, policy: Policy, grant: bool },
    Invite { account: Option<String>, name: String, policy: Policy },
    Uninvite { account: String },
    Apps,
    AppChange { app: String, name: Option<String>, policy: Option<Policy> },
    AppRemove { app: String },
    RuleRemove { app: String, index: usize },
    Requests,
    /// remember: milliseconds, 0 for good, None only this once.
    Answer { id: String, allow: bool, remember: Option<i64> },
    Log { app: Option<String>, limit: usize },
    LogClear,
    Relays { set: Option<Vec<String>> },
    Stop { on: bool },
    Run { account: Option<String>, method: String, params: Vec<String> },
    Backup { password: Option<String> },
    Restore { backup: String, password: Option<String>, apps: bool },
    Watch,
}

#[derive(Serialize, Deserialize)]
pub struct Reply {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default)]
    pub value: serde_json::Value,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct AccountView {
    pub pubkey: String,
    pub npub: String,
    pub name: String,
    pub words: bool,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct RelayView {
    pub url: String,
    pub account: String,
    pub connected: bool,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct StatusView {
    pub version: String,
    pub vault: bool,
    pub unlocked: bool,
    pub stopped: bool,
    pub accounts: Vec<AccountView>,
    pub relays: Vec<RelayView>,
    pub apps: usize,
    pub requests: usize,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct RuleView {
    pub what: String,
    pub method: String,
    pub kind: i64,
    pub target: Option<String>,
    pub allow: bool,
    pub until: i64,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct AppView {
    pub id: String,
    pub pubkey: String,
    /// Short and stable, for typing.
    pub short: String,
    pub name: String,
    pub account: String,
    pub policy: Policy,
    pub last_used: i64,
    pub relays: Vec<String>,
    pub rules: Vec<RuleView>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RequestView {
    pub id: String,
    pub app: String,
    pub account: String,
    pub method: String,
    pub kind: i64,
    pub what: String,
    /// The gate target, if it is a gate login.
    pub target: Option<String>,
    pub content: String,
    pub peer: Option<String>,
    pub received: i64,
    pub expires: i64,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct LookView {
    pub name: String,
    pub url: Option<String>,
    pub client: String,
    pub relays: Vec<String>,
    pub wishes: Vec<String>,
    /// The same as method and kind (-1: any).
    pub asks: Vec<(String, i64)>,
    /// The account it was connected with before.
    pub before: Option<String>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct ExportView {
    pub secret: String,
    pub words: Option<String>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct NewView {
    pub account: AccountView,
    pub words: Option<String>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct RestoreView {
    pub accounts: usize,
    pub apps: usize,
}

/// One client's line to the agent.
pub struct Line {
    stream: BufReader<UnixStream>,
}

impl Line {
    pub async fn open(socket: &std::path::Path) -> std::io::Result<Self> {
        Ok(Self { stream: BufReader::new(UnixStream::connect(socket).await?) })
    }

    pub async fn call<T: DeserializeOwned>(&mut self, call: &Call) -> Result<T> {
        let mut line = zeroize::Zeroizing::new(serde_json::to_vec(call)?);
        line.push(b'\n');
        self.stream.get_mut().write_all(&line).await?;
        self.next().await?.context("the agent hung up")
    }

    /// The next line; None when the agent is gone.
    pub async fn next<T: DeserializeOwned>(&mut self) -> Result<Option<T>> {
        let mut line = zeroize::Zeroizing::new(String::new());
        if self.stream.read_line(&mut line).await? == 0 {
            return Ok(None);
        }
        let reply: Reply = serde_json::from_str(&line).map_err(|_| anyhow!("the agent speaks another version: restart it with \"kinko agent stop\""))?;
        if let Some(error) = reply.error {
            bail!(error);
        }
        Ok(Some(serde_json::from_value(reply.value)?))
    }
}
