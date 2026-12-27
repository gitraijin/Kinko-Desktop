//! A relay in memory on ws://127.0.0.1:7788, for trying things out:
//! cargo run -p kinko-core --example relay

use nostr_sdk::prelude::*;

#[tokio::main]
async fn main() -> std::result::Result<(), Box<dyn std::error::Error>> {
    let relay = LocalRelay::builder().port(7788).build();
    relay.run().await?;
    println!("{}", relay.url().await);
    tokio::signal::ctrl_c().await?;
    Ok(())
}
