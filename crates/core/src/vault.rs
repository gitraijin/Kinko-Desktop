//! The secret keys: one file, sealed with XChaCha20-Poly1305 under a key that
//! scrypt makes from the passphrase.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow, bail};
use base64::{Engine, engine::general_purpose::STANDARD as B64};
use chacha20poly1305::{KeyInit, XChaCha20Poly1305, XNonce, aead::{Aead, Payload}};
use nostr::prelude::*;
use serde::{Deserialize, Serialize};
use unicode_normalization::UnicodeNormalization;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{files, now_ms, random};

const LOG_N: u8 = 17;
const R: u32 = 8;
const P: u32 = 1;

#[derive(Serialize, Deserialize)]
struct Sealed {
    kinko_vault: u32,
    log_n: u8,
    r: u32,
    p: u32,
    salt: String,
    nonce: String,
    data: String,
}

impl Sealed {
    /// Bound into the seal, so nobody can swap the header.
    fn header(&self) -> Vec<u8> {
        format!("kinko-vault:{}:{}:{}:{}:{}", self.kinko_vault, self.log_n, self.r, self.p, self.salt).into_bytes()
    }
}

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct Account {
    #[zeroize(skip)]
    pub pubkey: String,
    #[zeroize(skip)]
    pub name: String,
    secret: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    mnemonic: Option<String>,
    #[zeroize(skip)]
    pub created_at: i64,
}

impl Account {
    fn new(keys: &Keys, name: &str, mnemonic: Option<String>) -> Self {
        Self { pubkey: keys.public_key().to_hex(), name: name.into(), secret: keys.secret_key().to_secret_hex(), mnemonic, created_at: now_ms() }
    }

    pub fn keys(&self) -> Result<Keys> {
        Ok(Keys::parse(&self.secret)?)
    }

    pub fn has_words(&self) -> bool {
        self.mnemonic.is_some()
    }

    pub fn words(&self) -> Option<&str> {
        self.mnemonic.as_deref()
    }
}

pub struct Vault {
    path: PathBuf,
    key: Zeroizing<[u8; 32]>,
    salt: [u8; 16],
    log_n: u8,
    pub accounts: Vec<Account>,
}

fn derive(passphrase: &str, salt: &[u8], log_n: u8, r: u32, p: u32) -> Result<Zeroizing<[u8; 32]>> {
    let pass: Zeroizing<String> = Zeroizing::new(passphrase.nfkc().collect());
    let mut key = Zeroizing::new([0u8; 32]);
    let params = scrypt::Params::new(log_n, r, p, 32).map_err(|e| anyhow!("scrypt: {e}"))?;
    scrypt::scrypt(pass.as_bytes(), salt, &params, &mut *key).map_err(|e| anyhow!("scrypt: {e}"))?;
    Ok(key)
}

impl Vault {
    pub fn file(home: &Path) -> PathBuf {
        home.join("vault.json")
    }

    pub fn exists(home: &Path) -> bool {
        // Unreadable counts as there: nothing may overwrite it.
        Self::file(home).try_exists().unwrap_or(true)
    }

    pub fn create(home: &Path, passphrase: &str) -> Result<Self> {
        if Self::exists(home) {
            bail!("there is a vault already");
        }
        check_passphrase(passphrase)?;
        let salt = random();
        let vault = Self { path: Self::file(home), key: derive(passphrase, &salt, LOG_N, R, P)?, salt, log_n: LOG_N, accounts: vec![] };
        vault.save()?;
        Ok(vault)
    }

    pub fn open(home: &Path, passphrase: &str) -> Result<Self> {
        let path = Self::file(home);
        let data = files::read(&path)?.context("there is no vault yet")?;
        let sealed: Sealed = serde_json::from_slice(&data).context("the vault file is damaged")?;
        if sealed.kinko_vault != 1 {
            bail!("the vault was made by a newer Kinko");
        }
        // The file decides how much memory scrypt takes: up to 1 GiB, no more.
        if !(14..=20).contains(&sealed.log_n) || sealed.r != R || sealed.p != P {
            bail!("the vault file is damaged");
        }
        let salt: [u8; 16] = B64.decode(&sealed.salt)?.try_into().map_err(|_| anyhow!("the vault file is damaged"))?;
        let nonce: [u8; 24] = B64.decode(&sealed.nonce)?.try_into().map_err(|_| anyhow!("the vault file is damaged"))?;
        let key = derive(passphrase, &salt, sealed.log_n, R, P)?;
        let plain = XChaCha20Poly1305::new((&*key).into())
            .decrypt(XNonce::from_slice(&nonce), Payload { msg: &B64.decode(&sealed.data)?, aad: &sealed.header() })
            .map(Zeroizing::new)
            .map_err(|_| anyhow!("wrong passphrase"))?;
        let accounts = serde_json::from_slice(&plain).context("the vault is damaged")?;
        Ok(Self { path, key, salt, log_n: sealed.log_n, accounts })
    }

    fn save(&self) -> Result<()> {
        let plain = Zeroizing::new(serde_json::to_vec(&self.accounts)?);
        let nonce: [u8; 24] = random();
        let mut sealed = Sealed { kinko_vault: 1, log_n: self.log_n, r: R, p: P, salt: B64.encode(self.salt), nonce: B64.encode(nonce), data: String::new() };
        let data = XChaCha20Poly1305::new((&*self.key).into())
            .encrypt(XNonce::from_slice(&nonce), Payload { msg: &plain, aad: &sealed.header() })
            .map_err(|_| anyhow!("cannot seal the vault"))?;
        sealed.data = B64.encode(data);
        files::write(&self.path, &serde_json::to_vec_pretty(&sealed)?)
    }

    /// Changes the accounts; if they cannot be written, they stay as they were.
    fn change<T>(&mut self, f: impl FnOnce(&mut Vec<Account>) -> Result<T>) -> Result<T> {
        let before = self.accounts.clone();
        let out = f(&mut self.accounts).and_then(|v| self.save().map(|()| v));
        if out.is_err() {
            self.accounts = before;
        }
        out
    }

    pub fn change_passphrase(&mut self, old: &str, new: &str) -> Result<()> {
        if *derive(old, &self.salt, self.log_n, R, P)? != *self.key {
            bail!("wrong passphrase");
        }
        check_passphrase(new)?;
        let salt = random();
        let key = derive(new, &salt, LOG_N, R, P)?;
        let before = (std::mem::replace(&mut self.key, key), std::mem::replace(&mut self.salt, salt), std::mem::replace(&mut self.log_n, LOG_N));
        self.save().inspect_err(|_| (self.key, self.salt, self.log_n) = before)
    }

    pub fn verify(&self, passphrase: &str) -> Result<()> {
        if *derive(passphrase, &self.salt, self.log_n, R, P)? != *self.key {
            bail!("wrong passphrase");
        }
        Ok(())
    }

    /// A new key from 24 words (NIP-06). The words are its backup.
    pub fn generate(&mut self, name: &str) -> Result<(Account, Zeroizing<String>)> {
        let entropy = Zeroizing::new(random::<32>());
        let words = Zeroizing::new(bip39::Mnemonic::from_entropy(&*entropy)?.to_string());
        let account = self.add(&Keys::from_mnemonic(words.as_str(), None)?, name, Some(words.to_string()))?;
        Ok((account, words))
    }

    /// nsec, hex, recovery words, or ncryptsec with its password.
    pub fn import(&mut self, secret: &str, password: Option<&str>, name: &str) -> Result<Account> {
        let secret = Zeroizing::new(secret.trim().to_string());
        if secret.starts_with("ncryptsec1") {
            let encrypted = EncryptedSecretKey::from_bech32(&secret).map_err(|_| anyhow!("this is no valid ncryptsec"))?;
            let password = password.context("an ncryptsec needs its password")?;
            let key = encrypted.decrypt(password).map_err(|_| anyhow!("wrong password for this ncryptsec"))?;
            return self.add(&Keys::new(key), name, None);
        }
        if secret.split_whitespace().count() > 1 {
            let words = Zeroizing::new(secret.split_whitespace().collect::<Vec<_>>().join(" ").to_lowercase());
            let keys = Keys::from_mnemonic(words.as_str(), None).map_err(|_| anyhow!("these recovery words are not right"))?;
            return self.add(&keys, name, Some(words.to_string()));
        }
        let keys = Keys::parse(&secret).map_err(|_| anyhow!("this is no nsec, hex key, ncryptsec or recovery words"))?;
        self.add(&keys, name, None)
    }

    fn add(&mut self, keys: &Keys, name: &str, mnemonic: Option<String>) -> Result<Account> {
        let account = Account::new(keys, &crate::text::line(name, 60), mnemonic);
        if self.accounts.iter().any(|a| a.pubkey == account.pubkey) {
            bail!("this account is in Kinko already");
        }
        if account.name.is_empty() {
            bail!("the account needs a name");
        }
        if self.accounts.iter().any(|a| a.name.eq_ignore_ascii_case(&account.name)) {
            bail!("there is an account with this name already");
        }
        self.change(|list| {
            list.push(account.clone());
            Ok(())
        })?;
        Ok(account)
    }

    pub fn rename(&mut self, pubkey: &str, name: &str) -> Result<()> {
        let name = crate::text::line(name, 60);
        if name.is_empty() || self.accounts.iter().any(|a| a.pubkey != pubkey && a.name.eq_ignore_ascii_case(&name)) {
            bail!("this name is empty or taken");
        }
        self.change(|list| {
            list.iter_mut().find(|a| a.pubkey == pubkey).context("unknown account")?.name = name;
            Ok(())
        })
    }

    /// The first account is the one meant when none is named.
    pub fn make_default(&mut self, pubkey: &str) -> Result<()> {
        self.change(|list| {
            let i = list.iter().position(|a| a.pubkey == pubkey).context("unknown account")?;
            list[..=i].rotate_right(1);
            Ok(())
        })
    }

    pub fn remove(&mut self, pubkey: &str) -> Result<()> {
        self.change(|list| {
            list.retain(|a| a.pubkey != pubkey);
            Ok(())
        })
    }

    /// By name, npub, hex or the start of either; None is the default account.
    pub fn find(&self, who: Option<&str>) -> Result<&Account> {
        let Some(who) = who.map(str::trim).filter(|w| !w.is_empty()) else {
            return self.accounts.first().context("there is no account yet: kinko account new");
        };
        if let Some(a) = self.accounts.iter().find(|a| a.name.eq_ignore_ascii_case(who) || a.pubkey == who) {
            return Ok(a);
        }
        let hit: Vec<_> = self.accounts.iter().filter(|a| who.len() >= 6 && (a.pubkey.starts_with(who) || npub(&a.pubkey).starts_with(who))).collect();
        match hit[..] {
            [one] => Ok(one),
            [] => bail!("there is no account \"{}\"", crate::text::line(who, 80)),
            _ => bail!("more than one account begins like this"),
        }
    }
}

pub fn check_passphrase(passphrase: &str) -> Result<()> {
    if passphrase.chars().count() < 8 {
        bail!("the passphrase needs at least 8 characters");
    }
    Ok(())
}

pub fn npub(pubkey: &str) -> String {
    PublicKey::from_hex(pubkey).ok().and_then(|p| p.to_bech32().ok()).unwrap_or_else(|| pubkey.into())
}

/// One key for a backup: ncryptsec as the phone app writes it (NIP-49, log_n 16).
pub fn ncryptsec(keys: &Keys, password: &str) -> Result<String> {
    Ok(EncryptedSecretKey::new(keys.secret_key(), password, 16, KeySecurity::Unknown)?.to_bech32()?)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn home() -> PathBuf {
        std::env::temp_dir().join(format!("kinko-vault-{}", crate::random_hex::<8>()))
    }

    #[test]
    fn keeps_accounts() {
        let dir = home();
        assert!(Vault::create(&dir, "short").is_err());
        let mut v = Vault::create(&dir, "correct horse").unwrap();
        assert!(Vault::create(&dir, "correct horse").is_err(), "never over an existing one");
        let (a, words) = v.generate("Main").unwrap();
        assert_eq!(words.split(' ').count(), 24);
        // NIP-06 test vector
        let b = v.import("leader monkey parrot ring guide accident before fence cannon height naive bean", None, "Vector").unwrap();
        assert_eq!(b.pubkey, "17162c921dc4d2518f9a101db33695df1afb56ab82f5ff3e5da6eec3ca5cd917");
        assert!(v.import("leader monkey parrot ring guide accident before fence cannon height naive naive", None, "x").is_err());
        assert!(v.import(&words, None, "again").is_err(), "the same key twice");
        assert!(v.generate("main").is_err(), "the same name twice");
        v.make_default(&b.pubkey).unwrap();
        drop(v);

        assert_eq!(Vault::open(&dir, "wrong horse").err().unwrap().to_string(), "wrong passphrase");
        let mut v = Vault::open(&dir, "correct horse").unwrap();
        assert_eq!(v.find(None).unwrap().pubkey, b.pubkey);
        assert_eq!(v.find(Some("main")).unwrap().pubkey, a.pubkey);
        assert_eq!(v.find(Some(&npub(&a.pubkey)[..12])).unwrap().pubkey, a.pubkey);
        assert!(v.find(Some("nobody")).is_err());
        assert!(v.change_passphrase("wrong horse", "battery staple").is_err());
        v.change_passphrase("correct horse", "battery staple").unwrap();
        assert!(Vault::open(&dir, "correct horse").is_err());
        assert_eq!(Vault::open(&dir, "battery staple").unwrap().accounts.len(), 2);

        let file = std::fs::read_to_string(Vault::file(&dir)).unwrap();
        assert!(!file.contains(&a.pubkey) && !file.contains("leader"));
        let changed = file.replace("\"log_n\": 17", "\"log_n\": 16");
        assert_ne!(file, changed);
        std::fs::write(Vault::file(&dir), changed).unwrap();
        assert!(Vault::open(&dir, "battery staple").is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn ncryptsec_there_and_back() {
        let dir = home();
        let mut v = Vault::create(&dir, "correct horse").unwrap();
        let keys = Keys::generate();
        let sealed = ncryptsec(&keys, "pw").unwrap();
        assert!(v.import(&sealed, None, "a").is_err());
        assert!(v.import(&sealed, Some("no"), "a").is_err());
        assert_eq!(v.import(&sealed, Some("pw"), "a").unwrap().pubkey, keys.public_key().to_hex());
        std::fs::remove_dir_all(dir).unwrap();
    }
}
