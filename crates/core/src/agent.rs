//! The program in the background: it holds the unlocked vault, answers apps
//! over the relays, and does what its clients on the socket ask for.

use std::collections::{BTreeSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result, anyhow, bail};
use nostr::nips::{nip04, nip44};
use nostr::prelude::*;
use serde::Serialize;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{Mutex, Notify, broadcast, mpsc};
use zeroize::Zeroizing;

use crate::ipc::*;
use crate::relays::{Incoming, Relays, normalize};
use crate::signer::{self, Decision, GATE, Request, SIGN};
use crate::store::{App, Invite, Peer, Policy, Rule, State, Store, app_id, peer_key};
use crate::vault::{self, Account, Vault};
use crate::{files, now_ms, random_hex, text};

/// An app has given up by then.
const PATIENCE: i64 = 3 * 60_000;
const INVITE_LIFE: i64 = 24 * 3_600_000;
const MOST_PENDING: usize = 100;
const LONGEST_GATE: i64 = 7 * 86_400_000;
const LONGEST_LINE: u64 = 4 << 20;

/// Where an answer goes.
#[derive(Clone)]
struct Back {
    account: String,
    client: PublicKey,
    relays: Vec<String>,
    nip04: bool,
    id: String,
}

struct Pending {
    id: String,
    app: String,
    back: Back,
    request: Request,
    received: i64,
}

struct Inner {
    store: Store,
    vault: Option<Vault>,
    relays: Relays,
    pending: Vec<Pending>,
    seen: VecDeque<EventId>,
}

pub struct Agent {
    home: PathBuf,
    inner: Mutex<Inner>,
    changed: broadcast::Sender<()>,
    quit: Notify,
    notify: bool,
}

/// Runs until somebody stops it. `notify`: tell the desktop about requests.
pub async fn run(home: &Path, notify: bool) -> Result<()> {
    files::private_dir(home)?;
    let lock = std::fs::File::create(home.join("agent.lock"))?;
    if lock.try_lock().is_err() {
        bail!("the agent runs already");
    }
    let socket = files::socket(home);
    files::private_dir(socket.parent().context("no folder")?)?;
    // With the lock in hand, a socket that is still there belongs to nobody.
    match std::fs::remove_file(&socket) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e).context("the old socket cannot be removed"),
        _ => {}
    }
    let listener = UnixListener::bind(&socket).with_context(|| format!("cannot listen on {}", socket.display()))?;
    std::fs::set_permissions(&socket, std::os::unix::fs::PermissionsExt::from_mode(0o600))?;

    let (inbox, mut incoming) = mpsc::channel(256);
    let inner = Inner { store: Store::open(home)?, vault: None, relays: Relays::new(inbox), pending: vec![], seen: VecDeque::new() };
    let agent = Arc::new(Agent { home: home.into(), inner: Mutex::new(inner), changed: broadcast::channel(16).0, quit: Notify::new(), notify });

    let reader = {
        let agent = agent.clone();
        tokio::spawn(async move {
            while let Some(message) = incoming.recv().await {
                if let Err(e) = agent.receive(message).await {
                    eprintln!("kinko: a request was not right: {e:#}");
                }
            }
        })
    };
    let sweeper = {
        let agent = agent.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(5)).await;
                agent.sweep().await;
            }
        })
    };
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    loop {
        tokio::select! {
            peer = listener.accept() => {
                let Ok((stream, _)) = peer else { continue };
                // SAFETY: geteuid cannot fail and touches nothing.
                if stream.peer_cred().map(|c| c.uid()).ok() != Some(unsafe { libc::geteuid() }) {
                    continue;
                }
                let agent = agent.clone();
                tokio::spawn(async move { agent.serve(stream).await.ok(); });
            }
            _ = agent.quit.notified() => break,
            _ = tokio::signal::ctrl_c() => break,
            _ = term.recv() => break,
        }
    }
    reader.abort();
    sweeper.abort();
    let mut inner = agent.inner.lock().await;
    inner.vault = None;
    inner.relays.close_all().await;
    std::fs::remove_file(&socket).ok();
    Ok(())
}

/// Keeps the keys out of core dumps and away from other programs' debuggers.
pub fn harden() {
    // SAFETY: plain system calls on this process, with a valid pointer.
    unsafe {
        let none = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
        libc::setrlimit(libc::RLIMIT_CORE, &none);
        #[cfg(target_os = "linux")]
        libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
        #[cfg(target_os = "macos")]
        libc::ptrace(libc::PT_DENY_ATTACH, 0, std::ptr::null_mut(), 0);
    }
}

fn view(account: &Account) -> AccountView {
    AccountView { pubkey: account.pubkey.clone(), npub: vault::npub(&account.pubkey), name: account.name.clone(), words: account.has_words() }
}

fn ok<T: Serialize>(value: T) -> Result<Value> {
    Ok(serde_json::to_value(value)?)
}

/// scrypt takes a moment: other tasks go on meanwhile.
fn slowly<T>(f: impl FnOnce() -> T) -> T {
    tokio::task::block_in_place(f)
}

impl Inner {
    fn vault(&self) -> Result<&Vault> {
        self.vault.as_ref().context("Kinko is locked: kinko unlock")
    }

    fn vault_mut(&mut self) -> Result<&mut Vault> {
        self.vault.as_mut().context("Kinko is locked: kinko unlock")
    }

    fn keys(&self, pubkey: &str) -> Result<Keys> {
        self.vault()?.accounts.iter().find(|a| a.pubkey == pubkey).context("this account is not here")?.keys()
    }

    fn name_of(&self, pubkey: &str) -> String {
        let known = self.vault.as_ref().and_then(|v| v.accounts.iter().find(|a| a.pubkey == pubkey));
        known.map_or_else(|| vault::npub(pubkey)[..12].to_string(), |a| a.name.clone())
    }

    /// The relays every account has to be on, from its apps and open invites.
    async fn refresh(&mut self) -> Result<()> {
        let mut wanted = vec![];
        if let Some(vault) = &self.vault {
            for account in &vault.accounts {
                let mut urls: BTreeSet<String> =
                    self.store.state.peers.iter().filter(|p| p.pubkey == account.pubkey).flat_map(|p| p.relays.iter().filter_map(|r| normalize(r))).collect();
                if self.store.state.invites.iter().any(|i| i.pubkey == account.pubkey) {
                    urls.extend(self.store.state.relays.iter().filter_map(|r| normalize(r)));
                }
                wanted.push((account.keys()?, urls));
            }
        }
        self.relays.update(wanted).await
    }

    fn reply(&self, back: &Back, result: Result<String, String>) -> Result<()> {
        let keys = self.keys(&back.account)?;
        let message = match result {
            Ok(result) => json!({ "id": back.id, "result": result }),
            Err(error) => json!({ "id": back.id, "result": "", "error": error }),
        }
        .to_string();
        let sealed = if back.nip04 {
            nip04::encrypt(keys.secret_key(), &back.client, message)?
        } else {
            nip44::encrypt(keys.secret_key(), &back.client, message, nip44::Version::default())?
        };
        let event = EventBuilder::new(Kind::NostrConnect, sealed).tag(Tag::public_key(back.client)).finalize(&keys)?;
        self.relays.send(&back.account, back.relays.clone(), event);
        Ok(())
    }

    /// Does an allowed request and answers it.
    fn fulfil(&mut self, app: &App, back: &Back, request: &Request, how: &str) -> Result<()> {
        let done = self.keys(&back.account).and_then(|keys| signer::execute(&self.store.state, &app.key, request, &keys));
        // Kinko Gate checks a login every few minutes: not a line for each.
        let quiet = request.scope().is_some_and(|s| s.renew);
        match &done {
            Ok(_) if quiet => {}
            Ok(_) => self.store.log(Some(app), &request.method, request.kind, how, &request.detail()),
            Err(e) => self.store.log(Some(app), &request.method, request.kind, "error", &e.to_string()),
        }
        self.reply(back, done.map_err(|e| e.to_string()))
    }

    fn find_app(&self, who: &str) -> Result<App> {
        let apps = &self.store.state.apps;
        let who = who.trim();
        let hits: Vec<&App> = match apps.iter().find(|a| a.id() == who) {
            Some(app) => vec![app],
            None => apps.iter().filter(|a| a.name.eq_ignore_ascii_case(who) || (who.len() >= 4 && a.key.trim_start_matches("nip46:").starts_with(who))).collect(),
        };
        match hits[..] {
            [app] => Ok(app.clone()),
            [] => bail!("there is no app \"{}\"", text::line(who, 80)),
            _ => bail!("more than one app is called like this: use its ID from \"kinko apps\""),
        }
    }
}

/// What a nostrconnect:// link says.
struct Connecting {
    client: PublicKey,
    relays: Vec<String>,
    secret: Option<String>,
    name: String,
    url: Option<String>,
    wishes: Vec<(String, i64)>,
}

fn parse_link(link: &str) -> Result<Connecting> {
    let link = link.trim();
    let rest = link.strip_prefix("nostrconnect://").context("this is no nostrconnect:// link")?;
    let (client, query) = rest.split_once('?').context("the link names no relay")?;
    let client = PublicKey::parse(client.trim_end_matches('/')).map_err(|_| anyhow!("the link has no valid key"))?;
    let parsed = Url::parse(&format!("http://x/?{query}")).map_err(|_| anyhow!("the link is not right"))?;
    let all = |name: &str| parsed.query_pairs().filter(|(k, _)| k == name).map(|(_, v)| v.into_owned()).collect::<Vec<_>>();
    let one = |name: &str| all(name).into_iter().next().filter(|v| !v.trim().is_empty());
    let mut relays: Vec<String> = all("relay").iter().filter_map(|r| normalize(r)).collect();
    relays.dedup();
    relays.truncate(10);
    if relays.is_empty() {
        bail!("the link names no relay");
    }
    let old: Value = one("metadata").and_then(|m| serde_json::from_str(&m).ok()).unwrap_or_default();
    let url = one("url").or_else(|| old["url"].as_str().map(String::from)).map(|u| text::line(&u, 200));
    let host = url.as_deref().and_then(|u| Url::parse(u).ok()).and_then(|u| u.host_str().map(String::from));
    let name = one("name").or_else(|| old["name"].as_str().map(String::from)).map(|n| text::line(&n, 60)).filter(|n| !n.is_empty());
    Ok(Connecting { client, relays, secret: one("secret"), name: name.or(host).unwrap_or_else(|| "NIP-46".into()), url, wishes: signer::wishes(&one("perms").unwrap_or_default()) })
}

/// Earlier connections of the same app: its key, or its name, since websites
/// make a new key after each logout.
fn earlier(state: &State, link: &Connecting) -> Vec<App> {
    let key = peer_key(&link.client.to_hex());
    let mut hits: Vec<App> = state.apps.iter().filter(|a| a.key == key || a.name == link.name).cloned().collect();
    hits.sort_by_key(|a| (a.key != key, -a.last_used));
    hits
}

impl Agent {
    fn tell(&self) {
        self.changed.send(()).ok();
    }

    /// Forgets requests nobody waits for any more, and old invites.
    async fn sweep(&self) {
        let mut inner = self.inner.lock().await;
        let now = now_ms();
        let before = inner.pending.len();
        inner.pending.retain(|p| now - p.received < PATIENCE);
        let mut changed = inner.pending.len() != before;
        if inner.store.state.invites.iter().any(|i| now - i.created_at > INVITE_LIFE) {
            inner.store.change(|s| s.invites.retain(|i| now - i.created_at <= INVITE_LIFE)).ok();
            inner.refresh().await.ok();
            changed = true;
        }
        if changed {
            self.tell();
        }
    }

    // ------------------------------------------------------------ from apps

    async fn receive(&self, message: Incoming) -> Result<()> {
        let Incoming { account, relay, event } = message;
        let mut inner = self.inner.lock().await;
        if inner.seen.contains(&event.id) || event.kind != Kind::NostrConnect {
            return Ok(());
        }
        // Old requests, played again after a reconnect, are not for now.
        if event.created_at.as_secs() as i64 + 120 < now_ms() / 1000 {
            return Ok(());
        }
        event.verify()?;
        inner.seen.push_back(event.id);
        if inner.seen.len() > 1000 {
            inner.seen.pop_front();
        }
        if !event.tags.iter().any(|t| matches!(t.as_slice(), [p, me, ..] if p == "p" && *me == account)) {
            return Ok(());
        }
        let keys = inner.keys(&account)?;
        let old = event.content.contains("?iv=");
        let plain = Zeroizing::new(if old {
            nip04::decrypt(keys.secret_key(), &event.pubkey, &event.content)?
        } else {
            nip44::decrypt(keys.secret_key(), &event.pubkey, &event.content)?
        });
        let rpc: Value = serde_json::from_str(&plain)?;
        let id = rpc["id"].as_str().filter(|i| i.len() <= 200).context("a request without an id")?.to_string();
        let method = rpc["method"].as_str().context("a request without a method")?.to_string();
        let params: Vec<String> = rpc["params"].as_array().into_iter().flatten().map(|p| p.as_str().map_or_else(|| p.to_string(), String::from)).collect();

        let client = event.pubkey.to_hex();
        let known = inner.store.state.peer(&client, &account).cloned();
        let relays = known.as_ref().map(|p| p.relays.clone()).filter(|r| !r.is_empty()).unwrap_or_else(|| vec![relay.clone()]);
        let back = Back { account: account.clone(), client: event.pubkey, relays, nip04: old, id };
        let no = |inner: &Inner, why: &str| inner.reply(&back, Err(why.into()));
        let app = inner.store.state.app(&app_id(&peer_key(&client), &account)).cloned();
        let Some(app) = app.filter(|_| known.is_some()) else {
            // Strangers get in with an open invite and nothing else.
            if method != "connect" {
                return no(&inner, "unauthorized");
            }
            let secret = params.get(1).filter(|s| !s.is_empty());
            let invite = inner.store.state.invites.iter().find(|i| i.pubkey == account && Some(&i.secret) == secret && now_ms() - i.created_at <= INVITE_LIFE).cloned();
            let Some(invite) = invite else { return no(&inner, "unauthorized") };
            let app = inner.store.change(|s| {
                s.invites.retain(|i| i.secret != invite.secret);
                let mut relays = s.relays.clone();
                relays.extend(normalize(&relay).filter(|r| !relays.contains(r)));
                s.peers.push(Peer { client: client.clone(), pubkey: account.clone(), relays, nip04: old });
                s.connect(&peer_key(&client), &account, &invite.name, invite.policy)
            })?;
            inner.store.log(Some(&app), "get_public_key", -1, "approved", "bunker link");
            inner.refresh().await?;
            inner.reply(&back, Ok("ack".into()))?;
            self.desktop("Connected", &app.name);
            self.tell();
            return Ok(());
        };
        match method.as_str() {
            "connect" => return inner.reply(&back, Ok("ack".into())),
            "ping" => return inner.reply(&back, Ok("pong".into())),
            "get_public_key" => return inner.reply(&back, Ok(account)),
            // The phone app can pay. Here there is no wallet: the app takes its own.
            "pay_invoice" => return no(&inner, "rejected: no wallet"),
            _ => {}
        }
        let request = match Request::new(&method, &params) {
            Ok(request) => request,
            Err(e) => return no(&inner, &e.to_string()),
        };
        self.follow_gate_name(&mut inner, &app, &request);
        match signer::decide(&inner.store.state, &app.id(), &request) {
            Decision::Allow => {
                inner.store.change(|s| s.touch(&app.id()))?;
                inner.fulfil(&app, &back, &request, "auto")?;
            }
            Decision::Reject => {
                inner.store.log(Some(&app), &request.method, request.kind, "auto_rejected", &request.detail());
                no(&inner, "rejected")?;
            }
            Decision::Ask => {
                if inner.pending.len() >= MOST_PENDING {
                    return no(&inner, "too many requests are waiting");
                }
                let what = request.scope().map_or_else(|| signer::describe(&request.method, request.kind), |s| format!("log in: {}", s.label));
                inner.pending.push(Pending { id: random_hex::<4>(), app: app.id(), back, request, received: now_ms() });
                self.desktop(&app.name, &what);
            }
        }
        self.tell();
        Ok(())
    }

    /// Kinko Gate names itself in its requests: the app is called the same.
    fn follow_gate_name(&self, inner: &mut Inner, app: &App, request: &Request) {
        if request.scope().is_none() {
            return;
        }
        let event: Value = serde_json::from_str(&request.content).unwrap_or_default();
        let name = event["tags"].as_array().and_then(|t| t.iter().find(|t| t[0] == "gate")).and_then(|t| t[1].as_str()).map(|n| text::line(n, 60)).unwrap_or_default();
        if !name.is_empty() && name != app.name {
            let id = app.id();
            inner.store.change(|s| s.apps.iter_mut().filter(|a| a.id() == id).for_each(|a| a.name = name.clone())).ok();
        }
    }

    /// A message of the desktop, if there is one. It never holds up the agent.
    fn desktop(&self, title: &str, body: &str) {
        if !self.notify {
            return;
        }
        let (title, body) = (text::line(title, 60), text::line(body, 120));
        let mut command = if cfg!(target_os = "macos") {
            let mut c = tokio::process::Command::new("/usr/bin/osascript");
            // Given as arguments, not as part of the script: nothing in them is run.
            c.args(["-e", "on run argv", "-e", "display notification (item 2 of argv) with title \"Kinko\" subtitle (item 1 of argv)", "-e", "end run", "--"]).args([&title, &body]);
            c
        } else {
            let mut c = tokio::process::Command::new("notify-send");
            let body = body.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;");
            c.args(["--app-name=Kinko", "--icon=com.raijinhub.Kinko", "--hint=string:desktop-entry:com.raijinhub.Kinko", "--", &format!("Kinko: {title}"), &body]);
            c
        };
        command.stdin(std::process::Stdio::null()).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null());
        if let Ok(mut child) = command.spawn() {
            tokio::spawn(async move { child.wait().await.ok(); });
        }
    }

    // ------------------------------------------------------------ from the socket

    async fn serve(self: Arc<Self>, stream: UnixStream) -> Result<()> {
        let (read, mut write) = stream.into_split();
        let mut read = BufReader::new(read);
        loop {
            let mut line = Zeroizing::new(String::new());
            if (&mut read).take(LONGEST_LINE).read_line(&mut line).await? == 0 {
                return Ok(());
            }
            let call = serde_json::from_str::<Call>(&line);
            if matches!(call, Ok(Call::Watch)) {
                let mut news = self.changed.subscribe();
                loop {
                    let value = ok(self.requests(&*self.inner.lock().await))?;
                    answer(&mut write, Ok(value)).await?;
                    // Missed some: one look at the present state makes up for it.
                    if let Err(broadcast::error::RecvError::Closed) = news.recv().await {
                        return Ok(());
                    }
                }
            }
            let result = match call {
                Ok(call) => self.call(call).await,
                Err(_) => Err(anyhow!("the agent does not know this call: it runs in another version")),
            };
            answer(&mut write, result).await?;
        }
    }

    fn requests(&self, inner: &Inner) -> Vec<RequestView> {
        let views = inner.pending.iter().map(|p| {
            let app = inner.store.state.app(&p.app);
            RequestView {
                id: p.id.clone(),
                app: app.map(|a| a.name.clone()).unwrap_or_default(),
                account: inner.name_of(&p.back.account),
                method: p.request.method.clone(),
                kind: p.request.kind,
                what: signer::describe(&p.request.method, p.request.kind),
                target: p.request.scope().map(|s| s.label),
                content: p.request.content.clone(),
                peer: p.request.peer.clone(),
                received: p.received,
                expires: p.received + PATIENCE,
            }
        });
        views.collect()
    }

    async fn call(&self, call: Call) -> Result<Value> {
        let mut guard = self.inner.lock().await;
        let inner = &mut *guard;
        let out = match call {
            Call::Status => {
                let accounts = inner.vault.as_ref().map(|v| v.accounts.iter().map(view).collect()).unwrap_or_default();
                return ok(StatusView {
                    version: env!("CARGO_PKG_VERSION").into(),
                    vault: Vault::exists(&self.home),
                    unlocked: inner.vault.is_some(),
                    stopped: inner.store.state.stopped,
                    accounts,
                    relays: inner.relays.view().await,
                    apps: inner.store.state.apps.len(),
                    requests: inner.pending.len(),
                });
            }
            Call::Create { passphrase } => {
                let passphrase = Zeroizing::new(passphrase);
                inner.vault = Some(slowly(|| Vault::create(&self.home, &passphrase))?);
                ok(())
            }
            Call::Unlock { passphrase } => {
                let passphrase = Zeroizing::new(passphrase);
                let vault = slowly(|| Vault::open(&self.home, &passphrase))?;
                if inner.vault.is_none() {
                    inner.vault = Some(vault);
                    inner.refresh().await?;
                }
                ok(())
            }
            Call::Lock => {
                inner.pending.clear();
                inner.vault = None;
                inner.relays.close_all().await;
                ok(())
            }
            Call::Quit => {
                self.quit.notify_one();
                ok(())
            }
            Call::Passphrase { old, new } => {
                let (old, new) = (Zeroizing::new(old), Zeroizing::new(new));
                let vault = inner.vault_mut()?;
                slowly(|| vault.change_passphrase(&old, &new))?;
                ok(())
            }
            Call::AccountNew { name } => {
                let (account, words) = inner.vault_mut()?.generate(&name)?;
                ok(NewView { account: view(&account), words: Some(words.to_string()) })
            }
            Call::AccountImport { secret, password, name } => {
                let (secret, password) = (Zeroizing::new(secret), password.map(Zeroizing::new));
                let vault = inner.vault_mut()?;
                let account = slowly(|| vault.import(&secret, password.as_ref().map(|p| p.as_str()), &name))?;
                ok(NewView { account: view(&account), words: None })
            }
            Call::AccountRename { account, name } => {
                let pubkey = inner.vault()?.find(Some(&account))?.pubkey.clone();
                ok(inner.vault_mut()?.rename(&pubkey, &name)?)
            }
            Call::AccountDefault { account } => {
                let pubkey = inner.vault()?.find(Some(&account))?.pubkey.clone();
                ok(inner.vault_mut()?.make_default(&pubkey)?)
            }
            Call::AccountRemove { account, passphrase } => {
                let passphrase = Zeroizing::new(passphrase);
                let vault = inner.vault()?;
                slowly(|| vault.verify(&passphrase))?;
                let pubkey = vault.find(Some(&account))?.pubkey.clone();
                inner.vault_mut()?.remove(&pubkey)?;
                inner.pending.retain(|p| p.back.account != pubkey);
                inner.store.change(|s| s.remove_account(&pubkey))?;
                inner.refresh().await?;
                ok(())
            }
            Call::AccountExport { account, passphrase, password } => {
                let (passphrase, password) = (Zeroizing::new(passphrase), password.map(Zeroizing::new));
                let vault = inner.vault()?;
                slowly(|| vault.verify(&passphrase))?;
                let account = vault.find(account.as_deref())?;
                let keys = account.keys()?;
                let out = match password {
                    Some(password) => ExportView { secret: slowly(|| vault::ncryptsec(&keys, &password))?, words: None },
                    None => ExportView { secret: keys.secret_key().to_bech32()?, words: account.words().map(String::from) },
                };
                inner.store.log(None, "export", -1, "approved", &inner.name_of(&keys.public_key().to_hex()));
                ok(out)
            }
            Call::Look { link } => {
                let link = parse_link(&link)?;
                let before = earlier(&inner.store.state, &link).first().map(|a| inner.name_of(&a.pubkey));
                return ok(LookView {
                    name: link.name,
                    url: link.url,
                    client: link.client.to_hex(),
                    relays: link.relays,
                    wishes: link.wishes.iter().map(|(m, k)| signer::describe(m, *k)).collect(),
                    asks: link.wishes,
                    before,
                });
            }
            Call::Connect { link, account, policy, grant } => {
                let link = parse_link(&link)?;
                let account = inner.vault()?.find(account.as_deref())?.pubkey.clone();
                ok(self.pair(inner, link, &account, policy, grant).await?)
            }
            Call::Invite { account, name, policy } => {
                let pubkey = inner.vault()?.find(account.as_deref())?.pubkey.clone();
                let name = Some(text::line(&name, 60)).filter(|n| !n.is_empty()).unwrap_or_else(|| "Bunker".into());
                let secret = random_hex::<16>();
                let relays = inner.store.state.relays.clone();
                inner.store.change(|s| s.invites.push(Invite { secret: secret.clone(), pubkey: pubkey.clone(), name, policy, created_at: now_ms() }))?;
                inner.refresh().await?;
                let relays: Vec<RelayUrl> = relays.iter().filter_map(|r| RelayUrl::parse(r).ok()).collect();
                ok(NostrConnectUri::Bunker { remote_signer_public_key: PublicKey::from_hex(&pubkey)?, relays, secret: Some(secret) }.to_string())
            }
            Call::Uninvite { account } => {
                let pubkey = inner.vault()?.find(Some(&account))?.pubkey.clone();
                inner.store.change(|s| s.invites.retain(|i| i.pubkey != pubkey))?;
                inner.refresh().await?;
                ok(())
            }
            Call::Apps => {
                let state = &inner.store.state;
                let apps = state.apps.iter().map(|a| AppView {
                    id: a.id(),
                    pubkey: a.pubkey.clone(),
                    short: a.key.trim_start_matches("nip46:").chars().take(8).collect(),
                    name: a.name.clone(),
                    account: inner.name_of(&a.pubkey),
                    policy: a.policy,
                    last_used: a.last_used,
                    relays: state.peers.iter().find(|p| p.pubkey == a.pubkey && a.key == peer_key(&p.client)).map(|p| p.relays.clone()).unwrap_or_default(),
                    rules: rules(state, &a.id()).map(|r| RuleView { what: rule_name(r), method: r.method.clone(), kind: r.kind, target: (!r.scope.is_empty()).then(|| r.label.clone()), allow: r.allow, until: r.until }).collect(),
                });
                return ok(apps.collect::<Vec<_>>());
            }
            Call::AppChange { app, name, policy } => {
                let id = inner.find_app(&app)?.id();
                let name = name.map(|n| text::line(&n, 60)).filter(|n| !n.is_empty());
                inner.store.change(|s| {
                    if let Some(app) = s.apps.iter_mut().find(|a| a.id() == id) {
                        app.name = name.unwrap_or_else(|| app.name.clone());
                        app.policy = policy.unwrap_or(app.policy);
                    }
                })?;
                ok(())
            }
            Call::AppRemove { app } => {
                let id = inner.find_app(&app)?.id();
                inner.pending.retain(|p| p.app != id);
                inner.store.change(|s| s.remove_app(&id))?;
                inner.store.clear_log(Some(&id));
                inner.refresh().await?;
                ok(())
            }
            Call::RuleRemove { app, index } => {
                let id = inner.find_app(&app)?.id();
                let rule = rules(&inner.store.state, &id).nth(index).cloned().context("there is no such rule")?;
                inner.store.change(|s| s.rules.retain(|r| *r != rule))?;
                ok(())
            }
            Call::Requests => return ok(self.requests(inner)),
            Call::Answer { id, allow, remember } => ok(self.decide(inner, &id, allow, remember)?),
            Call::Log { app, limit } => {
                let app = app.map(|a| inner.find_app(&a)).transpose()?.map(|a| a.id());
                return ok(inner.store.entries(app.as_deref(), limit));
            }
            Call::LogClear => {
                inner.store.clear_log(None);
                ok(())
            }
            Call::Relays { set: None } => return ok(&inner.store.state.relays),
            Call::Relays { set: Some(list) } => {
                let mut urls = vec![];
                for relay in &list {
                    let url = normalize(relay).with_context(|| format!("{} is no relay address (wss://...)", text::line(relay, 80)))?;
                    if !urls.contains(&url) {
                        urls.push(url);
                    }
                }
                if urls.is_empty() {
                    bail!("at least one relay is needed");
                }
                inner.store.change(|s| s.relays = urls.clone())?;
                inner.refresh().await?;
                ok(urls)
            }
            Call::Stop { on } => {
                inner.store.change(|s| s.stopped = on)?;
                if on {
                    for p in std::mem::take(&mut inner.pending) {
                        inner.reply(&p.back, Err("rejected".into())).ok();
                    }
                }
                ok(())
            }
            Call::Run { account, method, params } => {
                let keys = inner.vault()?.find(account.as_deref())?.keys()?;
                let request = Request::new(&method, &params)?;
                let out = signer::execute(&State::default(), "", &request, &keys)?;
                inner.store.log(None, &request.method, request.kind, "approved", &request.detail());
                ok(out)
            }
            Call::Backup { password } => {
                let mut backup = inner.store.state.backup();
                backup["kinko"] = json!(1);
                backup["exportedAt"] = json!(now_ms());
                if let Some(password) = password.map(Zeroizing::new) {
                    let vault = inner.vault()?;
                    let keys: Result<Vec<Value>> = slowly(|| {
                        vault.accounts.iter().map(|a| Ok(json!({ "pubkey": a.pubkey, "name": a.name, "ncryptsec": vault::ncryptsec(&a.keys()?, &password)? }))).collect()
                    });
                    backup["accounts"] = json!(keys?);
                }
                ok(serde_json::to_string_pretty(&backup)?)
            }
            Call::Restore { backup, password, apps } => ok(self.restore(inner, &backup, password.map(Zeroizing::new), apps).await?),
            Call::Watch => bail!("not here"),
        };
        self.tell();
        out
    }

    async fn pair(&self, inner: &mut Inner, link: Connecting, account: &str, policy: Policy, grant: bool) -> Result<String> {
        let client = link.client.to_hex();
        let key = peer_key(&client);
        let before = earlier(&inner.store.state, &link).into_iter().find(|a| a.pubkey == account && a.key != key);
        let app = inner.store.change(|s| {
            if let Some(old) = &before {
                s.rekey(&old.id(), &key);
            }
            s.peers.retain(|p| !(p.client == client && p.pubkey == account));
            s.peers.push(Peer { client: client.clone(), pubkey: account.into(), relays: link.relays.clone(), nip04: false });
            let app = s.connect(&key, account, &link.name, policy);
            for (method, kind) in link.wishes.iter().filter(|_| grant) {
                s.set_rule(Rule { app_id: app.id(), method: method.clone(), kind: *kind, allow: true, until: 0, scope: String::new(), label: String::new() });
            }
            app
        })?;
        if let Some(old) = &before {
            inner.store.move_log(&old.id(), &app.id());
        }
        inner.store.log(Some(&app), "get_public_key", -1, "approved", "nostrconnect link");
        inner.refresh().await?;
        // The app knows us by its own secret, which comes back to it.
        let back = Back { account: account.into(), client: link.client, relays: link.relays, nip04: false, id: random_hex::<8>() };
        inner.reply(&back, Ok(link.secret.unwrap_or_else(|| "ack".into())))?;
        Ok(app.name)
    }

    fn decide(&self, inner: &mut Inner, id: &str, allow: bool, remember: Option<i64>) -> Result<()> {
        let i = inner.pending.iter().position(|p| p.id == id && now_ms() - p.received < PATIENCE).context("this request is gone: the app does not wait any more")?;
        let app = inner.store.state.app(&inner.pending[i].app).cloned().context("the app is not connected any more")?;
        if let Some(time) = remember {
            let request = &inner.pending[i].request;
            let scope = request.scope();
            if request.kind == GATE && (scope.is_none() || allow && !(1..=LONGEST_GATE).contains(&time)) {
                bail!("a login can be allowed for 7 days at most");
            }
            let until = if time > 0 { now_ms().saturating_add(time) } else { 0 };
            let (scope, label) = scope.map(|s| (s.id, s.label)).unwrap_or_default();
            let rule = Rule { app_id: app.id(), method: request.method.clone(), kind: request.kind, allow, until, scope, label };
            inner.store.change(|s| s.set_rule(rule))?;
        }
        let first = inner.pending.remove(i);
        self.settle(inner, &app, first, allow)?;
        // What is remembered now may answer others of the same app, too.
        if remember.is_some() {
            for p in std::mem::take(&mut inner.pending) {
                match signer::decide(&inner.store.state, &p.app, &p.request) {
                    decision if decision != Decision::Ask && p.app == app.id() => self.settle(inner, &app, p, decision == Decision::Allow)?,
                    _ => inner.pending.push(p),
                }
            }
        }
        Ok(())
    }

    fn settle(&self, inner: &mut Inner, app: &App, p: Pending, allow: bool) -> Result<()> {
        if allow {
            inner.store.change(|s| s.touch(&p.app))?;
            return inner.fulfil(app, &p.back, &p.request, "approved");
        }
        inner.store.log(Some(app), &p.request.method, p.request.kind, "rejected", &p.request.detail());
        inner.reply(&p.back, Err("rejected".into()))
    }

    async fn restore(&self, inner: &mut Inner, backup: &str, password: Option<Zeroizing<String>>, apps: bool) -> Result<RestoreView> {
        let backup: Value = serde_json::from_str(backup).map_err(|_| anyhow!("this is no Kinko backup"))?;
        if backup["kinko"] != 1 {
            bail!("this is no Kinko backup");
        }
        let mut accounts = 0;
        let keys = backup["accounts"].as_array().cloned().unwrap_or_default();
        if !keys.is_empty() {
            let password = password.context("the backup holds keys: its password is needed")?;
            let vault = inner.vault_mut()?;
            for (i, key) in keys.iter().enumerate() {
                let secret = key["ncryptsec"].as_str().context("the backup is damaged")?;
                if vault.accounts.iter().any(|a| Some(a.pubkey.as_str()) == key["pubkey"].as_str()) {
                    continue;
                }
                let name = key["name"].as_str().map(|n| text::line(n, 50)).filter(|n| !n.is_empty()).unwrap_or_else(|| format!("Account {}", i + 1));
                let taken = |n: &str| vault.accounts.iter().any(|a| a.name.eq_ignore_ascii_case(n));
                let name = (1..).map(|n| if n == 1 { name.clone() } else { format!("{name} {n}") }).find(|n| !taken(n)).unwrap_or_default();
                slowly(|| vault.import(secret, Some(&password), &name))?;
                accounts += 1;
            }
        }
        let mine: Vec<String> = inner.vault()?.accounts.iter().map(|a| a.pubkey.clone()).collect();
        let apps = if apps { inner.store.change(|s| s.restore(&backup, &mine))? } else { 0 };
        inner.refresh().await?;
        Ok(RestoreView { accounts, apps })
    }
}

fn rules<'a>(state: &'a State, app: &'a str) -> impl Iterator<Item = &'a Rule> {
    let now = now_ms();
    state.rules.iter().filter(move |r| r.app_id == app && (r.until == 0 || r.until > now))
}

fn rule_name(rule: &Rule) -> String {
    if !rule.scope.is_empty() {
        return format!("log in: {}", text::line(if rule.label.is_empty() { &rule.scope } else { &rule.label }, 100));
    }
    if rule.method == SIGN { signer::describe(&rule.method, rule.kind) } else { rule.method.replace('_', " ") }
}

async fn answer(write: &mut (impl AsyncWriteExt + Unpin), result: Result<Value>) -> Result<()> {
    let reply = match result {
        Ok(value) => Reply { error: None, value },
        Err(e) => Reply { error: Some(format!("{e:#}")), value: Value::Null },
    };
    let mut line = Zeroizing::new(serde_json::to_vec(&reply)?);
    line.push(b'\n');
    write.write_all(&line).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn links() {
        let key = Keys::generate().public_key();
        let l = parse_link(&format!("nostrconnect://{key}?relay=wss%3A%2F%2Fr.example&relay=wss%3A%2F%2Fr.example%2F&secret=s&name=My%20App&perms=sign_event%3A1&url=https%3A%2F%2Fa.example")).unwrap();
        assert_eq!((l.name.as_str(), l.relays.len(), l.secret.as_deref(), l.wishes.len()), ("My App", 1, Some("s"), 1));
        let l = parse_link(&format!("nostrconnect://{key}?relay=wss://r.example&url=https://a.example/x")).unwrap();
        assert_eq!((l.name.as_str(), l.secret), ("a.example", None));
        for bad in ["", "bunker://x", "nostrconnect://x?relay=wss://r", &format!("nostrconnect://{key}"), &format!("nostrconnect://{key}?relay=http://r.example")] {
            assert!(parse_link(bad).is_err(), "{bad}");
        }
    }
}
