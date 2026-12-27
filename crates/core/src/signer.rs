//! Which requests run by themselves, which are refused and which ask, and then
//! the signing and encrypting. The rules are those of the phone app.

use anyhow::{Context, Result, anyhow, bail};
use nostr::nips::{nip04, nip44};
use nostr::prelude::*;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::store::{Policy, State, app_id};

pub const SIGN: &str = "sign_event";
pub const METHODS: [&str; 5] = [SIGN, "nip04_encrypt", "nip04_decrypt", "nip44_encrypt", "nip44_decrypt"];
/// An approval for Kinko Gate.
pub const GATE: i64 = 21027;

/// What an ordinary client signs all day: notes, reposts, reactions, DMs,
/// comments, zap requests, logins, uploads, app data. The profile, the follow
/// list, relay lists and deletions are not among them.
const BASIC_KINDS: [i64; 13] = [1, 4, 6, 7, 13, 16, 1111, 9734, 22242, 24133, 24242, 27235, 30078];

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Request {
    pub method: String,
    /// The event, or the text to encrypt or decrypt.
    pub content: String,
    /// The other side of an encryption.
    pub peer: Option<String>,
    pub kind: i64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    Allow,
    Reject,
    Ask,
}

pub struct Scope {
    pub id: String,
    pub label: String,
    /// Only a check whether a login still holds.
    pub renew: bool,
}

impl Request {
    pub fn new(method: &str, params: &[String]) -> Result<Self> {
        if !METHODS.contains(&method) {
            bail!("unsupported method");
        }
        let first = params.first().context("a parameter is missing")?;
        if method == SIGN {
            let event: Value = serde_json::from_str(first).map_err(|_| anyhow!("this is no event"))?;
            let kind = event["kind"].as_u64().filter(|k| *k <= 65535).context("the event has no kind")?;
            return Ok(Self { method: method.into(), content: first.clone(), peer: None, kind: kind as i64 });
        }
        let peer = PublicKey::parse(first).map_err(|_| anyhow!("this is no public key"))?.to_hex();
        let content = params.get(1).context("a parameter is missing")?.clone();
        Ok(Self { method: method.into(), content, peer: Some(peer), kind: -1 })
    }

    /// Kinko Gate names what an approval is for; a remembered choice holds for that alone.
    pub fn scope(&self) -> Option<Scope> {
        if self.method != SIGN || self.kind != GATE {
            return None;
        }
        let event: Value = serde_json::from_str(&self.content).ok()?;
        let tag = |name: &str| {
            let tags = event["tags"].as_array()?;
            tags.iter().find(|t| t[0] == name && t[1].is_string())?[1].as_str().map(|s| crate::text::line(s, 200))
        };
        tag("gate").filter(|g| !g.is_empty())?;
        let or = |a: Option<String>, b: &str| a.filter(|s| !s.is_empty()).unwrap_or_else(|| b.into());
        let target = tag("target").unwrap_or_default();
        let machine = tag("machine").unwrap_or_default();
        let action = tag("action").unwrap_or_default();
        let (id, label) = if action == "ssh" {
            let (host, login) = (or(Some(machine), &target), tag("login").unwrap_or_default());
            (format!("ssh:{host}:{login}"), format!("SSH {login}@{host}"))
        } else {
            let service = or(tag("service"), &target);
            (format!("login:{target}"), if machine.is_empty() { service } else { format!("{service} · {machine}") })
        };
        Some(Scope { id, label, renew: action == "renew" })
    }

    /// One line for the log.
    pub fn detail(&self) -> String {
        if let Some(scope) = self.scope() {
            return scope.label;
        }
        if self.method != SIGN {
            return String::new();
        }
        serde_json::from_str::<Value>(&self.content).ok().and_then(|e| e["content"].as_str().map(|c| crate::text::line(c, 120))).unwrap_or_default()
    }
}

pub fn is_basic(method: &str, kind: i64) -> bool {
    method != SIGN || BASIC_KINDS.contains(&kind)
}

pub fn decide(state: &State, app: &str, req: &Request) -> Decision {
    if state.stopped {
        return Decision::Reject;
    }
    let Some(app) = state.app(app) else { return Decision::Reject };
    let scope = req.scope();
    let rule = state.rule(&app.id(), &req.method, req.kind, scope.as_ref().map_or("", |s| &s.id));
    if scope.is_some_and(|s| s.renew) {
        return if rule.is_some_and(|r| r.allow) { Decision::Allow } else { Decision::Reject };
    }
    match rule {
        Some(r) if r.allow => Decision::Allow,
        Some(_) => Decision::Reject,
        None if app.policy == Policy::Basic && is_basic(&req.method, req.kind) => Decision::Allow,
        None => Decision::Ask,
    }
}

/// Signs or encrypts. The answer is the signed event or the text.
pub fn execute(state: &State, app_key: &str, req: &Request, keys: &Keys) -> Result<String> {
    if req.method == SIGN {
        return Ok(sign(&with_expiry(state, app_key, req, keys), keys)?.as_json());
    }
    let peer = PublicKey::from_hex(req.peer.as_deref().context("the other side is missing")?)?;
    let secret = keys.secret_key();
    let failed = |_| anyhow!("this cannot be decrypted");
    Ok(match req.method.as_str() {
        "nip04_encrypt" => nip04::encrypt(secret, &peer, &req.content)?,
        "nip04_decrypt" => nip04::decrypt(secret, &peer, &req.content).map_err(failed)?,
        "nip44_encrypt" => nip44::encrypt(secret, &peer, &req.content, nip44::Version::default())?,
        "nip44_decrypt" => nip44::decrypt(secret, &peer, &req.content).map_err(failed)?,
        _ => bail!("unsupported method"),
    })
}

/// Apps leave out what the signer knows: the author and, some of them, the time.
fn sign(event: &str, keys: &Keys) -> Result<Event> {
    let event: Value = serde_json::from_str(event)?;
    let me = keys.public_key();
    if let Some(author) = event["pubkey"].as_str().filter(|a| !a.is_empty())
        && author != me.to_hex()
    {
        bail!("the event belongs to another account");
    }
    let mut tags = vec![];
    for tag in event["tags"].as_array().into_iter().flatten() {
        let parts: Option<Vec<String>> = tag.as_array().and_then(|t| t.iter().map(|x| x.as_str().map(String::from)).collect());
        tags.push(Tag::parse(parts.context("a tag of the event is not right")?)?);
    }
    let kind = event["kind"].as_u64().and_then(|k| u16::try_from(k).ok()).context("the event has no kind")?;
    let time = event["created_at"].as_u64().map_or_else(Timestamp::now, Timestamp::from);
    let content = event["content"].as_str().unwrap_or_default();
    Ok(UnsignedEvent::new(me, time, Kind::from(kind), tags, content).finalize(keys)?)
}

/// Under a rule with an end, Kinko Gate is told that end: the login ends with it.
fn with_expiry(state: &State, app_key: &str, req: &Request, keys: &Keys) -> String {
    let plain = || req.content.clone();
    let Some(scope) = req.scope() else { return plain() };
    let id = app_id(app_key, &keys.public_key().to_hex());
    let Some(rule) = state.rule(&id, &req.method, req.kind, &scope.id) else { return plain() };
    if !rule.allow || rule.until <= 0 || rule.scope != scope.id {
        return plain();
    }
    let Ok(mut event) = serde_json::from_str::<Value>(&req.content) else { return plain() };
    match event["tags"].as_array_mut() {
        Some(tags) => tags.push(json!(["expires", (rule.until / 1000).to_string()])),
        None => return plain(),
    }
    event.to_string()
}

/// "sign_event:1,nip44_encrypt" of a nostrconnect link. Gate logins are never granted ahead.
pub fn wishes(perms: &str) -> Vec<(String, i64)> {
    let mut out = vec![];
    for wish in perms.split(',') {
        let (method, kind) = wish.trim().split_once(':').map_or((wish.trim(), None), |(m, k)| (m, Some(k)));
        let kind = match kind {
            None => -1,
            Some(k) => match k.parse::<u16>() {
                Ok(k) => k as i64,
                Err(_) => continue,
            },
        };
        let wish = (method.to_string(), if method == SIGN { kind } else { -1 });
        if METHODS.contains(&method) && kind != GATE && !out.contains(&wish) {
            out.push(wish);
        }
    }
    out
}

pub fn kind_name(kind: i64) -> &'static str {
    match kind {
        0 => "profile",
        1 => "note",
        3 => "follow list",
        4 => "direct message (old)",
        5 => "deletion",
        6 | 16 => "repost",
        7 => "reaction",
        13 => "sealed message",
        1059 => "gift wrap",
        1063 => "file",
        1111 => "comment",
        1311 => "live chat",
        1984 => "report",
        9734 => "zap request",
        10002 => "relay list",
        10000 => "mute list",
        10050 => "message relays",
        21027 => "Kinko Gate login",
        22242 => "relay login",
        24133 => "remote signing",
        24242 => "file upload",
        27235 => "website login",
        30023 => "article",
        30078 => "app data",
        _ => "",
    }
}

/// "sign a note (kind 1)", "decrypt a message".
pub fn describe(method: &str, kind: i64) -> String {
    match method {
        SIGN if kind < 0 => "sign anything".into(),
        SIGN => match kind_name(kind) {
            "" => format!("sign kind {kind}"),
            name => format!("sign: {name} (kind {kind})"),
        },
        "nip04_encrypt" | "nip44_encrypt" => "encrypt a message".into(),
        "nip04_decrypt" | "nip44_decrypt" => "decrypt a message".into(),
        "get_public_key" => "connect".into(),
        other => crate::text::line(other, 40),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::Rule;

    fn gate(action: &str, target: &str) -> Request {
        let event = json!({ "kind": GATE, "content": "", "tags": [["gate", "Home"], ["action", action], ["target", target], ["service", "Grafana"], ["machine", "one"], ["login", "me"]] });
        Request::new(SIGN, &[event.to_string()]).unwrap()
    }

    #[test]
    fn decides() {
        let keys = Keys::generate();
        let me = keys.public_key().to_hex();
        let mut s = State::default();
        let req = |kind: i64| Request::new(SIGN, &[json!({ "kind": kind, "content": "hi", "tags": [] }).to_string()]).unwrap();
        assert_eq!(decide(&s, "x", &req(1)), Decision::Reject, "a stranger");
        let app = s.connect("nip46:x", &me, "X", Policy::Manual).id();
        assert_eq!(decide(&s, &app, &req(1)), Decision::Ask);
        s.connect("nip46:x", &me, "X", Policy::Basic);
        assert_eq!(decide(&s, &app, &req(1)), Decision::Allow);
        for kind in [0, 3, 5, 10002, GATE] {
            assert_eq!(decide(&s, &app, &req(kind)), Decision::Ask, "{kind}");
        }
        s.stopped = true;
        assert_eq!(decide(&s, &app, &req(1)), Decision::Reject);
        s.stopped = false;

        assert_eq!(decide(&s, &app, &gate("login", "g.example")), Decision::Ask);
        assert_eq!(decide(&s, &app, &gate("renew", "g.example")), Decision::Reject, "a check never asks");
        let until = crate::now_ms() + 3_600_000;
        s.set_rule(Rule { app_id: app.clone(), method: SIGN.into(), kind: GATE, allow: true, until, scope: "login:g.example".into(), label: String::new() });
        assert_eq!(decide(&s, &app, &gate("renew", "g.example")), Decision::Allow);
        assert_eq!(decide(&s, &app, &gate("login", "other")), Decision::Ask);
        let signed = execute(&s, "nip46:x", &gate("login", "g.example"), &keys).unwrap();
        assert!(signed.contains(&format!("[\"expires\",\"{}\"]", until / 1000)));
        assert_eq!(gate("ssh", "t").scope().unwrap().label, "SSH me@one");
    }

    #[test]
    fn signs_and_encrypts() {
        let (a, b) = (Keys::generate(), Keys::generate());
        let s = State::default();
        let run = |keys: &Keys, method: &str, params: &[String]| execute(&s, "k", &Request::new(method, params)?, keys);
        let event = json!({ "kind": 1, "content": "a \"b\"\n", "tags": [["t", "x"]], "created_at": 1_700_000_000 });
        let signed = Event::from_json(run(&a, SIGN, &[event.to_string()]).unwrap()).unwrap();
        signed.verify().unwrap();
        assert_eq!((signed.pubkey, signed.created_at.as_secs(), signed.tags.len()), (a.public_key(), 1_700_000_000, 1));
        let foreign = json!({ "kind": 1, "content": "", "tags": [], "pubkey": b.public_key().to_hex() });
        assert!(run(&a, SIGN, &[foreign.to_string()]).is_err());
        for bad in ["", "{}", "[]", "{\"kind\":70000}", "{\"kind\":1,\"tags\":[[1]]}"] {
            assert!(run(&a, SIGN, &[bad.into()]).is_err(), "{bad}");
        }
        for nip in ["nip04", "nip44"] {
            let sealed = run(&a, &format!("{nip}_encrypt"), &[b.public_key().to_hex(), "grüße".into()]).unwrap();
            assert_eq!(run(&b, &format!("{nip}_decrypt"), &[a.public_key().to_hex(), sealed]).unwrap(), "grüße");
        }
    }

    #[test]
    fn reads_wishes() {
        assert_eq!(wishes("sign_event:1, nip44_encrypt,sign_event:21027,sign_event:x,pay_invoice,sign_event:1,"), [(SIGN.to_string(), 1), ("nip44_encrypt".to_string(), -1)]);
        assert!(wishes("").is_empty());
    }
}
