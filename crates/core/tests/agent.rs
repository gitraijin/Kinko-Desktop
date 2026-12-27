//! The agent with a relay in memory and the NIP-46 client other programs use.

use std::path::Path;
use std::time::Duration;

use kinko_core::ipc::*;
use kinko_core::store::Policy;
use kinko_core::{agent, files};
use nostr_connect::prelude::*;
use nostr_sdk::prelude::*;

async fn line(home: &Path) -> Line {
    for _ in 0..100 {
        if let Ok(line) = Line::open(&files::socket(home)).await {
            return line;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("no agent");
}

async fn waiting(line: &mut Line, n: usize) -> Vec<RequestView> {
    for _ in 0..200 {
        let r: Vec<RequestView> = line.call(&Call::Requests).await.unwrap();
        if r.len() == n {
            return r;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let log: Vec<kinko_core::store::LogEntry> = line.call(&Call::Log { app: None, limit: 9 }).await.unwrap();
    panic!("not {n} requests: {log:#?}");
}

fn event(me: PublicKey, kind: u16, text: &str) -> UnsignedEvent {
    UnsignedEvent::new(me, Timestamp::now(), Kind::from(kind), [], text)
}

#[tokio::test(flavor = "multi_thread")]
async fn signs_for_apps() {
    let home = std::env::temp_dir().join(format!("kinko-agent-{}", kinko_core::random_hex::<6>()));
    // SAFETY: the only test in this program, before anything else runs.
    unsafe { std::env::set_var("KINKO_HOME", &home) };
    let relay = LocalRelay::builder().build();
    relay.run().await.unwrap();
    let url = relay.url().await.to_string();

    let first = { let home = home.clone(); tokio::spawn(async move { agent::run(&home, false).await }) };
    let mut k = line(&home).await;
    assert!(agent::run(&home, false).await.is_err(), "only one agent");
    let s: StatusView = k.call(&Call::Status).await.unwrap();
    assert!(!s.vault && !s.unlocked);
    assert!(k.call::<NewView>(&Call::AccountNew { name: "Main".into() }).await.is_err(), "no vault yet");
    k.call::<()>(&Call::Create { passphrase: "correct horse".into() }).await.unwrap();
    let new: NewView = k.call(&Call::AccountNew { name: "Main".into() }).await.unwrap();
    let me = PublicKey::from_hex(&new.account.pubkey).unwrap();
    k.call::<Vec<String>>(&Call::Relays { set: Some(vec![url.clone()]) }).await.unwrap();

    // bunker://
    let link: String = k.call(&Call::Invite { account: None, name: "Notes".into(), policy: Policy::Basic }).await.unwrap();
    let patience = Duration::from_secs(20);
    let app = NostrConnect::new(NostrConnectUri::parse(&link).unwrap(), Keys::generate(), patience, None).unwrap();
    assert_eq!(app.get_public_key_async().await.unwrap(), me);
    let signed = event(me, 1, "hello").finalize_async(&app).await.unwrap();
    signed.verify().unwrap();
    assert_eq!((signed.pubkey, signed.content.as_str()), (me, "hello"));
    let other = Keys::generate();
    let sealed = app.nip44_encrypt_async(&other.public_key(), "psst").await.unwrap();
    assert_eq!(nip44::decrypt(other.secret_key(), &me, &sealed).unwrap(), "psst");

    // The link is used up.
    let thief = NostrConnect::new(NostrConnectUri::parse(&link).unwrap(), Keys::generate(), Duration::from_secs(5), None).unwrap();
    assert!(thief.get_public_key_async().await.is_err());
    assert_eq!(k.call::<Vec<AppView>>(&Call::Apps).await.unwrap().len(), 1);

    // The profile asks, "always" answers all that wait.
    let ask = |app: &NostrConnect, kind: u16| {
        let app = app.clone();
        tokio::spawn(async move { event(me, kind, "{}").finalize_async(&app).await })
    };
    let (one, two) = (ask(&app, 0), ask(&app, 0));
    let r = waiting(&mut k, 2).await;
    assert_eq!((r[0].app.as_str(), r[0].kind, r[0].account.as_str()), ("Notes", 0, "Main"));
    k.call::<()>(&Call::Answer { id: r[0].id.clone(), allow: true, remember: Some(0) }).await.unwrap();
    one.await.unwrap().unwrap().verify().unwrap();
    two.await.unwrap().unwrap();
    waiting(&mut k, 0).await;
    let no = ask(&app, 5);
    let r = waiting(&mut k, 1).await;
    k.call::<()>(&Call::Answer { id: r[0].id.clone(), allow: false, remember: None }).await.unwrap();
    assert!(no.await.unwrap().is_err());
    assert!(k.call::<()>(&Call::Answer { id: r[0].id.clone(), allow: true, remember: None }).await.is_err(), "answered once");

    // nostrconnect://
    let keys = Keys::generate();
    let uri = NostrConnectUri::client(keys.public_key(), [RelayUrl::parse(&url).unwrap()], "Web\u{202e}site");
    let web = NostrConnect::new(uri.clone(), keys, patience, None).unwrap();
    let asking = tokio::spawn(async move { (web.get_public_key_async().await, web) });
    tokio::time::sleep(Duration::from_millis(500)).await;
    let look: LookView = k.call(&Call::Look { link: uri.to_string() }).await.unwrap();
    assert_eq!(look.name, "Website");
    k.call::<String>(&Call::Connect { link: uri.to_string(), account: None, policy: Policy::Manual, grant: false }).await.unwrap();
    // A copy made before pairing would not know that it is paired.
    let (answer, web) = asking.await.unwrap();
    assert_eq!(answer.unwrap(), me);
    let note = ask(&web, 1);
    let r = waiting(&mut k, 1).await;
    k.call::<()>(&Call::Answer { id: r[0].id.clone(), allow: true, remember: Some(3_600_000) }).await.unwrap();
    note.await.unwrap().unwrap();
    ask(&web, 1).await.unwrap().unwrap();

    // Emergency stop.
    k.call::<()>(&Call::Stop { on: true }).await.unwrap();
    assert!(ask(&app, 1).await.unwrap().is_err());
    k.call::<()>(&Call::Stop { on: false }).await.unwrap();
    ask(&app, 1).await.unwrap().unwrap();

    // Locked it does nothing; open again the apps are still connected.
    k.call::<()>(&Call::Lock).await.unwrap();
    assert!(k.call::<String>(&Call::Run { account: None, method: "sign_event".into(), params: vec!["{\"kind\":1}".into()] }).await.is_err());
    assert!(k.call::<()>(&Call::Unlock { passphrase: "wrong horse".into() }).await.is_err());
    let backup_fails = k.call::<String>(&Call::Backup { password: Some("backup pw".into()) }).await;
    assert!(backup_fails.is_err());
    k.call::<()>(&Call::Quit).await.unwrap();
    first.await.unwrap().unwrap();
    { let home = home.clone(); tokio::spawn(async move { agent::run(&home, false).await }) };
    let mut k = line(&home).await;
    k.call::<()>(&Call::Unlock { passphrase: "correct horse".into() }).await.unwrap();
    ask(&app, 1).await.unwrap().unwrap();

    // A disconnected app is a stranger.
    let backup: String = k.call(&Call::Backup { password: Some("backup pw".into()) }).await.unwrap();
    let apps: Vec<AppView> = k.call(&Call::Apps).await.unwrap();
    assert_eq!(apps.len(), 2);
    k.call::<()>(&Call::AppRemove { app: "notes".into() }).await.unwrap();
    assert!(ask(&web, 1).await.unwrap().is_ok());

    // Everything back from the backup.
    assert!(k.call::<()>(&Call::AccountRemove { account: "Main".into(), passphrase: "wrong horse".into() }).await.is_err());
    k.call::<()>(&Call::AccountRemove { account: "Main".into(), passphrase: "correct horse".into() }).await.unwrap();
    assert!(k.call::<Vec<AppView>>(&Call::Apps).await.unwrap().is_empty());
    assert!(k.call::<RestoreView>(&Call::Restore { backup: backup.clone(), password: Some("no".into()), apps: true }).await.is_err());
    let back: RestoreView = k.call(&Call::Restore { backup, password: Some("backup pw".into()), apps: true }).await.unwrap();
    assert_eq!((back.accounts, back.apps), (1, 2));
    ask(&app, 1).await.unwrap().unwrap();
    k.call::<()>(&Call::Quit).await.unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    std::fs::remove_dir_all(home).unwrap();
}
