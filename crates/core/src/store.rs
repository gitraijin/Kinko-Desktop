//! Connected apps, their rules and the log. An app is connected per account.
//! Names and values are those of the phone app, so its backups fit.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::{files, now_ms, text};

pub const DEFAULT_RELAYS: [&str; 3] = ["wss://relay.raijinhub.com", "wss://relay.primal.net", "wss://relay.damus.io"];
const LOG_LIMIT: usize = 2000;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Policy {
    /// Everyday things without asking.
    Basic,
    /// Ask every time.
    Manual,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct App {
    pub key: String,
    pub pubkey: String,
    pub name: String,
    pub policy: Policy,
    #[serde(default)]
    pub created_at: i64,
    #[serde(default)]
    pub last_used: i64,
}

impl App {
    pub fn id(&self) -> String {
        app_id(&self.key, &self.pubkey)
    }
}

pub fn app_id(key: &str, pubkey: &str) -> String {
    format!("{key}|{pubkey}")
}

/// kind -1: any kind. until 0: for good. scope: one Kinko Gate target, or "".
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Rule {
    pub app_id: String,
    #[serde(rename = "type")]
    pub method: String,
    pub kind: i64,
    pub allow: bool,
    #[serde(default)]
    pub until: i64,
    #[serde(default)]
    pub scope: String,
    #[serde(default)]
    pub label: String,
}

impl Rule {
    fn live(&self, now: i64) -> bool {
        self.until == 0 || self.until > now
    }

    fn same(&self, o: &Rule) -> bool {
        self.app_id == o.app_id && self.method == o.method && self.kind == o.kind && self.scope == o.scope
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Invite {
    pub secret: String,
    pub pubkey: String,
    pub name: String,
    pub policy: Policy,
    pub created_at: i64,
}

/// The other end of a NIP-46 connection.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Peer {
    pub client: String,
    pub pubkey: String,
    pub relays: Vec<String>,
    #[serde(default)]
    pub nip04: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LogEntry {
    pub time: i64,
    pub app_id: String,
    pub app: String,
    #[serde(rename = "type")]
    pub method: String,
    pub kind: i64,
    /// approved, rejected, auto, auto_rejected, error
    pub result: String,
    pub detail: String,
}

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct State {
    pub apps: Vec<App>,
    pub rules: Vec<Rule>,
    pub relays: Vec<String>,
    pub invites: Vec<Invite>,
    pub peers: Vec<Peer>,
    /// Everything is refused while it is on.
    pub stopped: bool,
}

pub struct Store {
    dir: PathBuf,
    pub state: State,
    log: Vec<LogEntry>,
}

impl Store {
    pub fn open(home: &Path) -> Result<Self> {
        let state: State = match files::read(&home.join("apps.json"))? {
            Some(data) => serde_json::from_slice(&data).context("apps.json is damaged")?,
            None => State { relays: DEFAULT_RELAYS.map(String::from).to_vec(), ..State::default() },
        };
        // The log is not worth a failed start.
        let log = files::read(&home.join("log.json")).ok().flatten().and_then(|d| serde_json::from_slice(&d).ok()).unwrap_or_default();
        Ok(Self { dir: home.into(), state, log })
    }

    /// Changes the state; if it cannot be written, it stays as it was.
    pub fn change<T>(&mut self, f: impl FnOnce(&mut State) -> T) -> Result<T> {
        let mut next = self.state.clone();
        let out = f(&mut next);
        let now = now_ms();
        next.rules.retain(|r| r.live(now));
        files::write(&self.dir.join("apps.json"), &serde_json::to_vec_pretty(&next)?)?;
        self.state = next;
        Ok(out)
    }

    pub fn log(&mut self, app: Option<&App>, method: &str, kind: i64, result: &str, detail: &str) {
        self.log.insert(0, LogEntry {
            time: now_ms(),
            app_id: app.map(App::id).unwrap_or_default(),
            app: app.map(|a| a.name.clone()).unwrap_or_else(|| "kinko".into()),
            method: method.into(),
            kind,
            result: result.into(),
            detail: text::line(detail, 200),
        });
        self.log.truncate(LOG_LIMIT);
        self.save_log();
    }

    fn save_log(&self) {
        if let Err(e) = serde_json::to_vec(&self.log).map_err(Into::into).and_then(|d| files::write(&self.dir.join("log.json"), &d)) {
            eprintln!("kinko: {e:#}");
        }
    }

    pub fn entries(&self, app: Option<&str>, limit: usize) -> Vec<LogEntry> {
        self.log.iter().filter(|e| app.is_none_or(|a| e.app_id == a)).take(limit).cloned().collect()
    }

    pub fn clear_log(&mut self, app: Option<&str>) {
        self.log.retain(|e| app.is_some_and(|a| e.app_id != a));
        self.save_log();
    }

    /// Log entries follow an app that came back under a new key.
    pub fn move_log(&mut self, from: &str, to: &str) {
        self.log.iter_mut().filter(|e| e.app_id == from).for_each(|e| e.app_id = to.into());
        self.save_log();
    }
}

impl State {
    pub fn app(&self, id: &str) -> Option<&App> {
        self.apps.iter().find(|a| a.id() == id)
    }

    pub fn peer(&self, client: &str, pubkey: &str) -> Option<&Peer> {
        self.peers.iter().find(|p| p.client == client && p.pubkey == pubkey)
    }

    pub fn connect(&mut self, key: &str, pubkey: &str, name: &str, policy: Policy) -> App {
        let now = now_ms();
        let id = app_id(key, pubkey);
        if let Some(app) = self.apps.iter_mut().find(|a| a.id() == id) {
            app.policy = policy;
            app.last_used = now;
            return app.clone();
        }
        let app = App { key: key.into(), pubkey: pubkey.into(), name: name.into(), policy, created_at: now, last_used: now };
        self.apps.push(app.clone());
        app
    }

    pub fn touch(&mut self, id: &str) {
        if let Some(app) = self.apps.iter_mut().find(|a| a.id() == id) {
            app.last_used = now_ms();
        }
    }

    /// The rule for this kind and scope, else the one for any kind. A request
    /// about one gate target only takes a rule for that target.
    pub fn rule(&self, app: &str, method: &str, kind: i64, scope: &str) -> Option<&Rule> {
        let now = now_ms();
        let live = || self.rules.iter().filter(|r| r.app_id == app && r.method == method && r.live(now));
        live().find(|r| kind != -1 && r.kind == kind && r.scope == scope).or_else(|| live().find(|r| r.kind == -1 && r.scope.is_empty() && scope.is_empty()))
    }

    pub fn set_rule(&mut self, rule: Rule) {
        self.rules.retain(|r| !r.same(&rule));
        self.rules.push(rule);
    }

    /// Disconnects an app: its rules and its connection go, too.
    pub fn remove_app(&mut self, id: &str) {
        if let Some(app) = self.app(id).cloned() {
            self.peers.retain(|p| !(p.pubkey == app.pubkey && app.key == peer_key(&p.client)));
        }
        self.apps.retain(|a| a.id() != id);
        self.rules.retain(|r| r.app_id != id);
    }

    pub fn remove_account(&mut self, pubkey: &str) {
        for id in self.apps.iter().filter(|a| a.pubkey == pubkey).map(App::id).collect::<Vec<_>>() {
            self.remove_app(&id);
        }
        self.peers.retain(|p| p.pubkey != pubkey);
        self.invites.retain(|i| i.pubkey != pubkey);
    }

    /// The same app came back under a new key, as websites do after each logout:
    /// its rules move over instead of staying behind with a dead double.
    pub fn rekey(&mut self, old: &str, key: &str) {
        let Some(i) = self.apps.iter().position(|a| a.id() == old) else { return };
        let new = app_id(key, &self.apps[i].pubkey);
        if new == old || self.app(&new).is_some() {
            return;
        }
        let (client, pubkey) = (self.apps[i].key.clone(), self.apps[i].pubkey.clone());
        self.peers.retain(|p| !(p.pubkey == pubkey && client == peer_key(&p.client)));
        self.apps[i].key = key.into();
        self.rules.iter_mut().filter(|r| r.app_id == old).for_each(|r| r.app_id = new.clone());
    }

    /// Apps and rules as the phone app writes them. No keys, no log.
    pub fn backup(&self) -> Value {
        json!({
            "store": { "apps": self.apps, "permissions": self.rules, "budgets": [] },
            "bunker": { "relays": self.relays, "clients": self.peers },
        })
    }

    /// Apps back from a backup, for accounts in `accounts`. What is connected
    /// already keeps its own settings. Returns how many came back.
    pub fn restore(&mut self, backup: &Value, accounts: &[String]) -> usize {
        fn list<T: serde::de::DeserializeOwned>(v: &Value) -> Vec<T> {
            v.as_array().into_iter().flatten().filter_map(|x| T::deserialize(x).ok()).collect()
        }
        let peers: Vec<Peer> = list(&backup["bunker"]["clients"]);
        let mut back = vec![];
        for mut app in list::<App>(&backup["store"]["apps"]) {
            // Apps of the phone itself mean nothing here, only those on relays.
            let Some(peer) = peers.iter().find(|p| p.pubkey == app.pubkey && app.key == peer_key(&p.client)) else { continue };
            if !accounts.contains(&app.pubkey) || self.app(&app.id()).is_some() {
                continue;
            }
            let relays: Vec<String> = peer.relays.iter().filter_map(|r| crate::relays::normalize(r)).collect();
            if relays.is_empty() {
                continue;
            }
            app.name = text::line(&app.name, 60);
            back.push(app.id());
            self.peers.retain(|p| !(p.client == peer.client && p.pubkey == peer.pubkey));
            self.peers.push(Peer { relays, ..peer.clone() });
            self.apps.push(app);
        }
        for rule in list::<Rule>(&backup["store"]["permissions"]) {
            if back.contains(&rule.app_id) {
                self.set_rule(rule);
            }
        }
        back.len()
    }
}

pub fn peer_key(client: &str) -> String {
    format!("nip46:{client}")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(app: &str, kind: i64, scope: &str, until: i64) -> Rule {
        Rule { app_id: app.into(), method: "sign_event".into(), kind, allow: true, until, scope: scope.into(), label: String::new() }
    }

    #[test]
    fn rules_fit_narrowly() {
        let mut s = State::default();
        s.set_rule(rule("a", 1, "", 0));
        assert!(s.rule("a", "sign_event", 1, "").is_some());
        assert!(s.rule("a", "sign_event", 0, "").is_none());
        assert!(s.rule("b", "sign_event", 1, "").is_none());
        s.set_rule(rule("a", 21027, "login:one", now_ms() + 60_000));
        assert!(s.rule("a", "sign_event", 21027, "login:one").is_some());
        assert!(s.rule("a", "sign_event", 21027, "login:two").is_none());
        s.set_rule(rule("a", 0, "", now_ms() - 1));
        assert!(s.rule("a", "sign_event", 0, "").is_none(), "run out");
        // "any kind" never covers a gate login
        s.set_rule(rule("a", -1, "", 0));
        assert!(s.rule("a", "sign_event", 0, "").is_some());
        assert!(s.rule("a", "sign_event", 21027, "login:two").is_none());
    }

    #[test]
    fn phone_backup() {
        let (me, app) = ("a".repeat(64), "b".repeat(64));
        let key = peer_key(&app);
        let backup = json!({ "kinko": 1, "store": {
            "apps": [
                { "key": key, "pubkey": me, "name": "News", "policy": "basic", "createdAt": 5, "lastUsed": 6 },
                { "key": "com.example.app", "pubkey": me, "name": "On the phone", "policy": "manual", "createdAt": 5, "lastUsed": 6 }],
            "permissions": [{ "appId": app_id(&key, &me), "type": "sign_event", "kind": 0, "allow": false, "until": 0, "scope": "", "label": "" }], "budgets": [] },
            "bunker": { "relays": ["wss://r.example"], "clients": [{ "client": app, "pubkey": me, "relays": ["wss://r.example"], "nip04": false }] } });
        let mut s = State::default();
        assert_eq!(s.restore(&backup, &["c".repeat(64)]), 0, "not without the key");
        assert_eq!(s.restore(&backup, std::slice::from_ref(&me)), 1);
        assert_eq!(s.restore(&backup, std::slice::from_ref(&me)), 0, "not twice");
        assert!(!s.rule(&app_id(&key, &me), "sign_event", 0, "").unwrap().allow);
        let mut again = State::default();
        assert_eq!(again.restore(&s.backup(), std::slice::from_ref(&me)), 1);
        assert_eq!((again.apps, again.rules, again.peers), (s.apps.clone(), s.rules.clone(), s.peers.clone()));

        s.rekey(&app_id(&key, &me), "nip46:new");
        assert!(s.rule(&app_id("nip46:new", &me), "sign_event", 0, "").is_some() && s.peers.is_empty());
        s.remove_account(&me);
        assert!(s.apps.is_empty() && s.rules.is_empty());
    }
}
