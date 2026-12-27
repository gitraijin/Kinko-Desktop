//! An app that asks for things, for trying Kinko out:
//! cargo run -p kinko-core --example app -- 'bunker://...'

use std::time::Duration;

use nostr_connect::prelude::*;

#[tokio::main]
async fn main() -> std::result::Result<(), Box<dyn std::error::Error>> {
    let link = std::env::args().nth(1).ok_or("the link is missing")?;
    let app = NostrConnect::new(NostrConnectUri::parse(&link)?, Keys::generate(), Duration::from_secs(170), None)?;
    let me = app.get_public_key_async().await?;
    println!("connected as {}", me.to_bech32()?);
    let gate = [["gate", "Home"], ["action", "login"], ["target", "monitor.example"], ["service", "Grafana"], ["machine", "monitor01"]];
    let asks = [
        (0, "{\"name\":\"Raider\",\"about\":\"Nostr & Bitcoin <3\"}", vec![]),
        (21027, "", gate.iter().map(|t| Tag::parse(t.iter().copied())).collect::<std::result::Result<_, _>>()?),
        (1, "Good morning!", vec![Tag::hashtag("coffee")]),
    ];
    let asks = asks.map(|(kind, text, tags)| {
        let app = app.clone();
        tokio::spawn(async move {
            let done = UnsignedEvent::new(me, Timestamp::now(), Kind::from(kind), tags, text).finalize_async(&app).await;
            println!("kind {kind}: {}", done.map_or_else(|e| e.to_string(), |_| "signed".into()));
        })
    });
    for ask in asks {
        ask.await?;
    }
    Ok(())
}
