//! The connections to the relays. Every account has its own, logs in as itself
//! (NIP-42) and only appears on the relays of its apps.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use nostr_sdk::prelude::*;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use crate::ipc::RelayView;

pub struct Incoming {
    pub account: String,
    pub relay: String,
    pub event: Event,
}

struct Link {
    client: Client,
    urls: BTreeSet<String>,
    reader: JoinHandle<()>,
}

pub struct Relays {
    links: BTreeMap<String, Link>,
    inbox: mpsc::Sender<Incoming>,
}

/// ws:// or wss://, written the same way every time.
pub fn normalize(url: &str) -> Option<String> {
    let url = url.trim();
    let url = RelayUrl::parse(url).ok()?.to_string();
    Some(url.trim_end_matches('/').to_string())
}

impl Relays {
    pub fn new(inbox: mpsc::Sender<Incoming>) -> Self {
        Self { links: BTreeMap::new(), inbox }
    }

    /// Connects what is missing and leaves what nobody needs any more.
    pub async fn update(&mut self, wanted: Vec<(Keys, BTreeSet<String>)>) -> anyhow::Result<()> {
        let names: BTreeSet<String> = wanted.iter().filter(|(_, urls)| !urls.is_empty()).map(|(k, _)| k.public_key().to_hex()).collect();
        for gone in self.links.keys().filter(|k| !names.contains(*k)).cloned().collect::<Vec<_>>() {
            self.close(&gone).await;
        }
        for (keys, urls) in wanted.into_iter().filter(|(_, urls)| !urls.is_empty()) {
            let me = keys.public_key().to_hex();
            if !self.links.contains_key(&me) {
                let client = Client::builder().authenticator(SignerAuthenticator::new(keys.clone())).build();
                let (inbox, account, mut news) = (self.inbox.clone(), me.clone(), client.notifications());
                let reader = tokio::spawn(async move {
                    while let Some(n) = news.next().await {
                        match n {
                            ClientNotification::Event { relay_url, event, .. } if event.kind == Kind::NostrConnect => {
                                let relay = relay_url.to_string();
                                if inbox.send(Incoming { account: account.clone(), relay, event: *event }).await.is_err() {
                                    break;
                                }
                            }
                            ClientNotification::Shutdown => break,
                            _ => {}
                        }
                    }
                });
                self.links.insert(me.clone(), Link { client, urls: BTreeSet::new(), reader });
            }
            let Some(link) = self.links.get_mut(&me) else { continue };
            if link.urls == urls {
                continue;
            }
            for url in link.urls.difference(&urls) {
                link.client.remove_relay(url.as_str()).force().await.ok();
            }
            for url in urls.difference(&link.urls) {
                link.client.add_relay(url.as_str()).await?;
            }
            link.urls = urls;
            link.client.connect().await;
            // A minute back: an app may have asked just before we were there.
            let filter = Filter::new().kind(Kind::NostrConnect).pubkey(keys.public_key()).since(Timestamp::now() - Duration::from_secs(60));
            link.client.subscribe(filter).with_id(SubscriptionId::new("kinko")).await?;
        }
        Ok(())
    }

    async fn close(&mut self, account: &str) {
        if let Some(link) = self.links.remove(account) {
            link.reader.abort();
            link.client.shutdown().await;
        }
    }

    pub async fn close_all(&mut self) {
        for account in self.links.keys().cloned().collect::<Vec<_>>() {
            self.close(&account).await;
        }
    }

    /// Sends in the background. Right after pairing the relays are not there
    /// yet, so it keeps trying for a while.
    pub fn send(&self, account: &str, urls: Vec<String>, event: Event) {
        let Some(link) = self.links.get(account) else { return };
        let client = link.client.clone();
        tokio::spawn(async move {
            for _ in 0..20 {
                match client.send_event(&event).to(urls.iter().map(String::as_str)).await {
                    Ok(out) if !out.success.is_empty() => return,
                    _ => tokio::time::sleep(Duration::from_secs(1)).await,
                }
            }
            eprintln!("kinko: an answer reached none of its relays");
        });
    }

    pub async fn view(&self) -> Vec<RelayView> {
        let mut out = vec![];
        for (account, link) in &self.links {
            for (url, relay) in link.client.relays().await {
                out.push(RelayView { url: url.to_string(), account: account.clone(), connected: relay.status() == RelayStatus::Connected });
            }
        }
        out.sort_by(|a, b| (&a.account, &a.url).cmp(&(&b.account, &b.url)));
        out
    }
}
