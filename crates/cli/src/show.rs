//! How things look in a terminal. Whatever an app wrote is cleaned first.

use chrono::{Local, TimeZone};
use kinko_core::ipc::*;
use kinko_core::store::{LogEntry, Policy};
use kinko_core::{now_ms, text, vault};

fn time(ms: i64) -> String {
    Local.timestamp_millis_opt(ms).single().map(|t| t.format("%Y-%m-%d %H:%M").to_string()).unwrap_or_default()
}

fn left(until: i64) -> String {
    match (until - now_ms()) / 60_000 {
        _ if until == 0 => "always".into(),
        m if m < 60 => format!("{} min left", m.max(0) + 1),
        m if m < 48 * 60 => format!("{} h left", m / 60),
        m => format!("{} days left", m / 1440),
    }
}

pub fn status(s: &StatusView) {
    let state = match (s.vault, s.unlocked) {
        (false, _) => "no vault yet: kinko account new NAME",
        (_, false) => "locked: kinko unlock",
        _ if s.stopped => "stopped, everything is refused: kinko stop off",
        _ => "unlocked",
    };
    println!("Kinko {}  {state}", s.version);
    if s.unlocked {
        accounts(&s.accounts);
        for r in &s.relays {
            let account = s.accounts.iter().find(|a| a.pubkey == r.account).map_or("", |a| &a.name);
            println!("{}  {}  ({account})", if r.connected { "connected   " } else { "not reached " }, r.url);
        }
    }
    println!("{} apps, {} requests waiting", s.apps, s.requests);
}

pub fn accounts(accounts: &[AccountView]) {
    if accounts.is_empty() {
        println!("No account yet: kinko account new NAME");
    }
    let width = accounts.iter().map(|a| a.name.chars().count()).max().unwrap_or(0);
    for a in accounts {
        println!("{:width$}  {}", a.name, a.npub);
    }
}

pub fn words(words: &str) {
    let words: Vec<&str> = words.split(' ').collect();
    for (row, chunk) in words.chunks(4).enumerate() {
        println!("{}", chunk.iter().enumerate().map(|(i, w)| format!("{:>2} {w:<10}", row * 4 + i + 1)).collect::<String>().trim_end());
    }
}

pub fn apps(apps: &[AppView]) {
    if apps.is_empty() {
        println!("No app is connected. With its link: kinko connect, or make one for it: kinko bunker");
    }
    for a in apps {
        let mode = if a.policy == Policy::Basic { "everyday things without asking" } else { "asks every time" };
        println!("{}  {}\n    account {}, {mode}, last used {}", a.short, text::line(&a.name, 60), a.account, time(a.last_used));
        for (i, r) in a.rules.iter().enumerate() {
            println!("    {}. {} {}, {}", i + 1, if r.allow { "allowed:" } else { "refused:" }, r.what, left(r.until));
        }
    }
}

pub fn request(r: &RequestView) {
    println!("{}  {} wants, as {}:", r.id, text::line(&r.app, 60), r.account);
    match &r.target {
        Some(target) => println!("    log in: {target}"),
        None => println!("    {}", r.what),
    }
    if r.method == "sign_event" && r.target.is_none() {
        let event: serde_json::Value = serde_json::from_str(&r.content).unwrap_or_default();
        for line in text::clean(event["content"].as_str().unwrap_or_default(), 1500, true).lines().take(30) {
            println!("    | {line}");
        }
        let tags = event["tags"].as_array().map_or(&[][..], |t| t);
        for tag in tags.iter().take(12) {
            let parts: Vec<&str> = tag.as_array().into_iter().flatten().filter_map(|x| x.as_str()).collect();
            println!("    # {}", text::line(&parts.join(" "), 160));
        }
        if tags.len() > 12 {
            println!("    # and {} more tags", tags.len() - 12);
        }
    }
    if let Some(peer) = &r.peer {
        println!("    with {}", vault::npub(peer));
    }
    if r.method.ends_with("_encrypt") {
        println!("    | {}", text::line(&r.content, 300));
    }
}

pub fn log(log: &[LogEntry]) {
    if log.is_empty() {
        println!("Nothing yet.");
    }
    for e in log {
        let what = kinko_core::signer::describe(&e.method, e.kind);
        println!("{}  {:13}  {}  {what}{}", time(e.time), e.result.replace('_', " "), text::line(&e.app, 40), if e.detail.is_empty() { String::new() } else { format!("  {}", e.detail) });
    }
}
