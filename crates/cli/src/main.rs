//! kinko: keeps Nostr keys and signs for apps. Every command talks to the agent,
//! which is started when it is needed.

mod show;

use std::io::{IsTerminal, Read, Write};
use std::path::PathBuf;

use anyhow::{Context, Result, bail};
use clap::{Args, CommandFactory, Parser, Subcommand, ValueEnum};
use kinko_core::ipc::*;
use kinko_core::store::{LogEntry, Policy};
use kinko_core::{agent, files, service, text};
use serde::Serialize;
use serde::de::DeserializeOwned;
use zeroize::Zeroizing;

/// What makes this program the agent.
const AGENT: [&str; 2] = ["agent", "run"];

#[derive(Parser)]
#[command(name = "kinko", version, about = "Keeps your Nostr keys and signs for your apps", arg_required_else_help = true)]
struct Cli {
    /// Answer as JSON, for scripts
    #[arg(long, global = true)]
    json: bool,
    #[command(subcommand)]
    command: Command,
}

#[derive(Clone, Copy, ValueEnum)]
enum Mode {
    /// Ask every time
    Ask,
    /// Sign everyday things (notes, reactions, messages, logins) without asking
    Basic,
}

impl From<Mode> for Policy {
    fn from(mode: Mode) -> Self {
        match mode {
            Mode::Ask => Policy::Manual,
            Mode::Basic => Policy::Basic,
        }
    }
}

#[derive(Clone, Copy, ValueEnum)]
enum Switch {
    On,
    Off,
}

#[derive(Args)]
struct Remember {
    /// Remember it for this long: 15m, 1h, 7d
    #[arg(long = "for", value_name = "TIME", conflicts_with = "always", value_parser = |s: &str| text::duration(s).ok_or("say it like 15m, 1h or 7d"))]
    time: Option<i64>,
    /// Remember it for good
    #[arg(long)]
    always: bool,
}

impl Remember {
    fn get(&self) -> Option<i64> {
        if self.always { Some(0) } else { self.time }
    }
}

#[derive(Subcommand)]
enum Command {
    /// What is running, and what is waiting for you
    Status,
    /// Open the vault with your passphrase
    Unlock,
    /// Close the vault: nothing is signed until you unlock it
    Lock,
    /// Change the passphrase of the vault
    Passphrase,
    /// Your keys
    #[command(subcommand)]
    Account(AccountCommand),
    /// Connect an app with its nostrconnect:// link
    Connect {
        /// The link; asked for if left out
        link: Option<String>,
        #[arg(long)]
        account: Option<String>,
        #[arg(long, value_enum)]
        mode: Option<Mode>,
        /// Allow what the app asks for in its link
        #[arg(long)]
        grant: bool,
        /// Do not ask back
        #[arg(long, short)]
        yes: bool,
    },
    /// Make a bunker:// link to paste into an app (works once, for a day)
    Bunker {
        /// What the app shall be called here
        #[arg(default_value = "Bunker")]
        name: String,
        #[arg(long)]
        account: Option<String>,
        #[arg(long, value_enum, default_value = "ask")]
        mode: Mode,
        /// Withdraw all open links of the account instead
        #[arg(long)]
        withdraw: bool,
    },
    /// The connected apps and their rules
    Apps,
    /// Change one connected app
    #[command(subcommand)]
    App(AppCommand),
    /// Requests that wait for you
    Requests,
    /// Allow a waiting request
    Approve {
        id: String,
        #[command(flatten)]
        remember: Remember,
    },
    /// Refuse a waiting request
    Reject {
        id: String,
        #[command(flatten)]
        remember: Remember,
    },
    /// Stay here and decide requests as they come
    Watch,
    /// Sign an event (JSON as argument or from stdin)
    Sign {
        event: Option<String>,
        #[arg(long)]
        account: Option<String>,
    },
    /// Encrypt stdin for somebody (NIP-44)
    Encrypt {
        /// npub or hex
        to: String,
        #[arg(long)]
        account: Option<String>,
    },
    /// Decrypt stdin from somebody (NIP-44)
    Decrypt {
        /// npub or hex
        from: String,
        #[arg(long)]
        account: Option<String>,
    },
    /// What was signed and refused
    Log {
        #[arg(long)]
        app: Option<String>,
        #[arg(long, short = 'n', default_value_t = 30)]
        lines: usize,
        #[arg(long, conflicts_with = "app")]
        clear: bool,
    },
    /// The relays of new bunker links; give addresses to replace them
    Relays { urls: Vec<String> },
    /// Emergency stop: refuse everything while it is on
    Stop {
        #[arg(value_enum, default_value = "on")]
        switch: Switch,
    },
    /// Write a backup of apps and rules, and of the keys under a password
    Backup {
        file: PathBuf,
        /// Leave the keys out
        #[arg(long)]
        no_keys: bool,
    },
    /// Read a backup, also one from Kinko on the phone
    Restore {
        file: PathBuf,
        /// Bring back the connected apps, too. Only if the other Kinko no longer answers them
        #[arg(long)]
        apps: bool,
    },
    /// The program in the background
    #[command(subcommand)]
    Agent(AgentCommand),
    /// Print the completions for your shell
    Completions { shell: clap_complete::Shell },
}

#[derive(Subcommand)]
enum AccountCommand {
    /// Your accounts; the first one is meant when you name none
    List,
    /// Make a new key with 24 recovery words
    New { name: String },
    /// Bring in an nsec, hex key, ncryptsec or recovery words (asked for, or from stdin)
    Import { name: String },
    Rename { account: String, name: String },
    /// Make it the first one
    Default { account: String },
    /// Show the secret key, as ncryptsec under a password or in plain
    Export {
        account: Option<String>,
        /// The plain nsec, and the recovery words if there are any
        #[arg(long)]
        plain: bool,
    },
    /// Delete the key from this computer
    Remove { account: String },
}

#[derive(Subcommand)]
enum AppCommand {
    /// Ask every time, or sign everyday things without asking
    Mode { app: String, #[arg(value_enum)] mode: Mode },
    Rename { app: String, name: String },
    /// Take back a remembered choice, by its number in "kinko apps"
    Forget { app: String, number: usize },
    /// Disconnect it
    Remove { app: String },
}

#[derive(Subcommand)]
enum AgentCommand {
    /// Run it here in the foreground
    Run {
        /// Do not show requests as desktop notifications
        #[arg(long)]
        quiet: bool,
    },
    /// End it; the vault is locked then
    Stop,
    /// Start it at every login (systemd or launchd). It stays locked until you unlock it
    Install,
    /// Do not start it at login any more
    Uninstall,
}

fn main() {
    let cli = Cli::parse();
    let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build();
    let done = runtime.context("cannot start").and_then(|r| r.block_on(run(cli)));
    if let Err(e) = done {
        // The reader of a pipe has seen enough.
        if e.downcast_ref::<std::io::Error>().is_some_and(|e| e.kind() == std::io::ErrorKind::BrokenPipe) {
            return;
        }
        eprintln!("kinko: {e:#}");
        std::process::exit(1);
    }
}

async fn line() -> Result<Line> {
    service::line(&AGENT).await
}

fn secret_prompt(question: &str) -> Result<Zeroizing<String>> {
    if !std::io::stdin().is_terminal() {
        bail!("this needs a terminal, to ask for a passphrase");
    }
    Ok(Zeroizing::new(rpassword::prompt_password(format!("{question}: "))?))
}

fn new_secret(question: &str) -> Result<Zeroizing<String>> {
    let first = secret_prompt(question)?;
    if *first != *secret_prompt("Again")? {
        bail!("the two are not the same");
    }
    Ok(first)
}

fn ask(question: &str) -> Result<String> {
    print!("{question} ");
    std::io::stdout().flush()?;
    let mut answer = String::new();
    if std::io::stdin().read_line(&mut answer)? == 0 {
        bail!("no answer");
    }
    Ok(answer.trim().to_string())
}

fn yes(question: &str) -> Result<bool> {
    Ok(matches!(ask(&format!("{question} [y/N]"))?.to_lowercase().as_str(), "y" | "yes"))
}

fn stdin_text() -> Result<Zeroizing<String>> {
    let mut text = Zeroizing::new(String::new());
    std::io::stdin().read_to_string(&mut text)?;
    Ok(text)
}

/// The passphrase: KINKO_PASSPHRASE_FILE for machines without a person, else asked for.
fn passphrase() -> Result<Zeroizing<String>> {
    if let Some(file) = std::env::var_os("KINKO_PASSPHRASE_FILE") {
        let text = Zeroizing::new(std::fs::read_to_string(&file).with_context(|| format!("cannot read {}", file.to_string_lossy()))?);
        return Ok(Zeroizing::new(text.trim_end_matches(['\n', '\r']).to_string()));
    }
    secret_prompt("Passphrase")
}

/// An open vault: makes one the first time, else asks for the passphrase.
async fn unlock(line: &mut Line) -> Result<()> {
    let status: StatusView = line.call(&Call::Status).await?;
    if status.unlocked {
        return Ok(());
    }
    if status.vault {
        return line.call(&Call::Unlock { passphrase: passphrase()?.to_string() }).await;
    }
    let passphrase = if std::env::var_os("KINKO_PASSPHRASE_FILE").is_some() {
        passphrase()?
    } else {
        eprintln!("Kinko keeps your keys in a vault. Choose a passphrase for it; nobody can recover it.");
        new_secret("New passphrase")?
    };
    line.call(&Call::Create { passphrase: passphrase.to_string() }).await
}

struct Out(bool);

impl Out {
    /// The value as JSON, or what `f` prints.
    fn show<T: Serialize>(&self, value: &T, f: impl FnOnce(&T)) -> Result<()> {
        if self.0 {
            println!("{}", serde_json::to_string_pretty(value)?);
        } else {
            f(value);
        }
        Ok(())
    }

    fn say(&self, text: &str) {
        if !self.0 {
            println!("{text}");
        }
    }
}

async fn open() -> Result<Line> {
    let mut line = line().await?;
    unlock(&mut line).await?;
    Ok(line)
}

async fn get<T: DeserializeOwned>(call: Call) -> Result<T> {
    line().await?.call(&call).await
}

async fn run(cli: Cli) -> Result<()> {
    let out = Out(cli.json);
    match cli.command {
        Command::Status => {
            let status: StatusView = get(Call::Status).await?;
            out.show(&status, show::status)
        }
        Command::Unlock => {
            open().await?;
            out.say("Kinko is unlocked.");
            Ok(())
        }
        Command::Lock => {
            get::<()>(Call::Lock).await?;
            out.say("Kinko is locked.");
            Ok(())
        }
        Command::Passphrase => {
            let mut line = open().await?;
            let old = secret_prompt("Passphrase now")?;
            let new = new_secret("New passphrase")?;
            line.call::<()>(&Call::Passphrase { old: old.to_string(), new: new.to_string() }).await?;
            out.say("The passphrase is changed.");
            Ok(())
        }
        Command::Account(command) => account(command, &out).await,
        Command::Connect { link, account, mode, grant, yes: sure } => connect(link, account, mode, grant, sure, &out).await,
        Command::Bunker { name, account, mode, withdraw } => {
            let mut line = open().await?;
            if withdraw {
                let status: StatusView = line.call(&Call::Status).await?;
                let account = account.or_else(|| status.accounts.first().map(|a| a.pubkey.clone())).context("there is no account yet")?;
                line.call::<()>(&Call::Uninvite { account }).await?;
                out.say("The open links are withdrawn.");
                return Ok(());
            }
            let link: String = line.call(&Call::Invite { account, name, policy: mode.into() }).await?;
            out.show(&link, |link| {
                println!("{link}");
                eprintln!("Paste it into the app. It works once and for one day; whoever has it first is connected.");
            })
        }
        Command::Apps => {
            let apps: Vec<AppView> = get(Call::Apps).await?;
            out.show(&apps, |a| show::apps(a))
        }
        Command::App(command) => {
            let (call, done) = match command {
                AppCommand::Mode { app, mode } => (Call::AppChange { app, name: None, policy: Some(mode.into()) }, "Changed."),
                AppCommand::Rename { app, name } => (Call::AppChange { app, name: Some(name), policy: None }, "Renamed."),
                AppCommand::Forget { app, number } => (Call::RuleRemove { app, index: number.checked_sub(1).context("the numbers begin at 1")? }, "Forgotten."),
                AppCommand::Remove { app } => (Call::AppRemove { app }, "Disconnected."),
            };
            get::<()>(call).await?;
            out.say(done);
            Ok(())
        }
        Command::Requests => {
            let requests: Vec<RequestView> = get(Call::Requests).await?;
            out.show(&requests, |r| {
                if r.is_empty() {
                    println!("Nothing is waiting.");
                }
                r.iter().for_each(show::request);
            })
        }
        Command::Approve { id, remember } => {
            get::<()>(Call::Answer { id, allow: true, remember: remember.get() }).await?;
            out.say("Allowed.");
            Ok(())
        }
        Command::Reject { id, remember } => {
            get::<()>(Call::Answer { id, allow: false, remember: remember.get() }).await?;
            out.say("Refused.");
            Ok(())
        }
        Command::Watch => watch().await,
        Command::Sign { event, account } => {
            let event = match event {
                Some(event) => Zeroizing::new(event),
                None => stdin_text()?,
            };
            let signed: String = open().await?.call(&Call::Run { account, method: "sign_event".into(), params: vec![event.to_string()] }).await?;
            println!("{signed}");
            Ok(())
        }
        Command::Encrypt { to, account } => crypt("nip44_encrypt", to, account).await,
        Command::Decrypt { from, account } => crypt("nip44_decrypt", from, account).await,
        Command::Log { clear: true, .. } => {
            get::<()>(Call::LogClear).await?;
            out.say("The log is empty.");
            Ok(())
        }
        Command::Log { app, lines, .. } => {
            let log: Vec<LogEntry> = get(Call::Log { app, limit: lines }).await?;
            out.show(&log, |l| show::log(l))
        }
        Command::Relays { urls } => {
            let relays: Vec<String> = get(Call::Relays { set: Some(urls).filter(|u| !u.is_empty()) }).await?;
            out.show(&relays, |r| r.iter().for_each(|r| println!("{r}")))
        }
        Command::Stop { switch } => {
            let on = matches!(switch, Switch::On);
            get::<()>(Call::Stop { on }).await?;
            out.say(if on { "Stopped: every request is refused until \"kinko stop off\"." } else { "Kinko answers again." });
            Ok(())
        }
        Command::Backup { file, no_keys } => {
            let mut line = open().await?;
            if file.exists() {
                bail!("{} is there already", file.display());
            }
            let password = if no_keys { None } else { Some(new_secret("Password for the backup")?.to_string()) };
            let backup: String = line.call(&Call::Backup { password }).await?;
            write_new(&file, backup.as_bytes())?;
            out.say(if no_keys { "Written, without keys." } else { "Written. Keep the password apart from the file." });
            Ok(())
        }
        Command::Restore { file, apps } => {
            let backup = Zeroizing::new(std::fs::read_to_string(&file).with_context(|| format!("cannot read {}", file.display()))?);
            let mut line = open().await?;
            let keys = backup.contains("ncryptsec1");
            let password = if keys { Some(secret_prompt("Password of the backup")?.to_string()) } else { None };
            let back: RestoreView = line.call(&Call::Restore { backup: backup.to_string(), password, apps }).await?;
            out.show(&back, |b| println!("Back: {} accounts, {} apps.", b.accounts, b.apps))
        }
        Command::Agent(command) => match command {
            AgentCommand::Run { quiet } => {
                agent::harden();
                agent::run(&files::home()?, !quiet).await
            }
            AgentCommand::Stop => {
                if let Ok(mut line) = Line::open(&files::socket(&files::home()?)).await {
                    // An agent of another version may not understand more than this.
                    line.call::<()>(&Call::Quit).await?;
                }
                out.say("The agent does not run.");
                Ok(())
            }
            AgentCommand::Install => {
                service::install(&AGENT).await?;
                out.say("The agent runs and starts at every login. It stays locked until \"kinko unlock\".");
                Ok(())
            }
            AgentCommand::Uninstall => {
                service::uninstall()?;
                out.say("The agent does not start at login any more. Commands still start it when they need it.");
                Ok(())
            }
        },
        Command::Completions { shell } => {
            clap_complete::generate(shell, &mut Cli::command(), "kinko", &mut std::io::stdout());
            Ok(())
        }
    }
}

/// Never over a file that is there, and only for its owner.
fn write_new(file: &std::path::Path, data: &[u8]) -> Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(file).with_context(|| format!("cannot write {}", file.display()))?;
    f.write_all(data)?;
    f.sync_all()?;
    Ok(())
}

async fn crypt(method: &str, peer: String, account: Option<String>) -> Result<()> {
    let text = stdin_text()?;
    let decrypt = method == "nip44_decrypt";
    let text = if decrypt { text.trim().to_string() } else { text.to_string() };
    let done: String = open().await?.call(&Call::Run { account, method: method.into(), params: vec![peer, text] }).await?;
    // Decrypted text goes out as it came in; on a terminal without what could trick it.
    if decrypt && std::io::stdout().is_terminal() {
        println!("{}", text::clean(&done, usize::MAX - 1, true));
    } else if decrypt {
        print!("{done}");
    } else {
        println!("{done}");
    }
    Ok(())
}

async fn account(command: AccountCommand, out: &Out) -> Result<()> {
    let mut line = open().await?;
    match command {
        AccountCommand::List => {
            let status: StatusView = line.call(&Call::Status).await?;
            out.show(&status.accounts, |a| show::accounts(a))
        }
        AccountCommand::New { name } => {
            let new: NewView = line.call(&Call::AccountNew { name }).await?;
            out.show(&new, |new| {
                println!("{}  {}\n", new.account.name, new.account.npub);
                println!("These 24 words are the backup of the key. Write them on paper, in this order:\n");
                show::words(new.words.as_deref().unwrap_or_default());
                println!("\nWhoever has the words has the account. \"kinko account export --plain\" shows them again.");
            })
        }
        AccountCommand::Import { name } => {
            let secret = if std::io::stdin().is_terminal() { secret_prompt("nsec, ncryptsec or recovery words")? } else { Zeroizing::new(stdin_text()?.trim().to_string()) };
            let password = if secret.starts_with("ncryptsec1") { Some(secret_prompt("Password of the ncryptsec")?.to_string()) } else { None };
            let new: NewView = line.call(&Call::AccountImport { secret: secret.to_string(), password, name }).await?;
            out.show(&new.account, |a| println!("{}  {}", a.name, a.npub))
        }
        AccountCommand::Rename { account, name } => {
            line.call::<()>(&Call::AccountRename { account, name }).await?;
            out.say("Renamed.");
            Ok(())
        }
        AccountCommand::Default { account } => {
            line.call::<()>(&Call::AccountDefault { account }).await?;
            out.say("It is the first one now.");
            Ok(())
        }
        AccountCommand::Export { account, plain } => {
            let passphrase = passphrase()?;
            let password = if plain { None } else { Some(new_secret("Password for the ncryptsec")?.to_string()) };
            let export: ExportView = line.call(&Call::AccountExport { account, passphrase: passphrase.to_string(), password }).await?;
            out.show(&export, |e| {
                println!("{}", e.secret);
                if let Some(words) = &e.words {
                    println!();
                    show::words(words);
                }
            })
        }
        AccountCommand::Remove { account } => {
            let status: StatusView = line.call(&Call::Status).await?;
            let hit = status.accounts.iter().find(|a| a.name.eq_ignore_ascii_case(&account) || a.npub == account || a.pubkey == account).context("name the account in full")?;
            eprintln!("{}  {}\nWithout a backup this key is gone for good, and its apps are disconnected.", hit.name, hit.npub);
            let passphrase = passphrase()?;
            if ask("Type the name of the account to delete it:")? != hit.name {
                bail!("nothing deleted");
            }
            line.call::<()>(&Call::AccountRemove { account: hit.pubkey.clone(), passphrase: passphrase.to_string() }).await?;
            out.say("Deleted.");
            Ok(())
        }
    }
}

async fn connect(link: Option<String>, account: Option<String>, mode: Option<Mode>, grant: bool, sure: bool, out: &Out) -> Result<()> {
    let link = match link {
        Some(link) => link,
        None => ask("The app's nostrconnect:// link:")?,
    };
    let mut line = open().await?;
    let look: LookView = line.call(&Call::Look { link: link.clone() }).await?;
    let status: StatusView = line.call(&Call::Status).await?;
    // The account used before, else the first one.
    let account = account.or_else(|| look.before.clone()).or_else(|| status.accounts.first().map(|a| a.name.clone())).context("there is no account yet: kinko account new")?;
    let (mut mode, mut grant) = (mode, grant);
    if !sure {
        println!("App      {}{}", look.name, look.url.as_ref().map(|u| format!("  ({u})")).unwrap_or_default());
        println!("Account  {account}");
        println!("Relays   {}", look.relays.join(", "));
        if !look.wishes.is_empty() {
            println!("Wants    {}", look.wishes.join(", "));
        }
        println!("The name is what the app says about itself.");
        if !yes("Connect it?")? {
            bail!("not connected");
        }
        if mode.is_none() && yes("Sign everyday things (notes, reactions, messages, logins) without asking?")? {
            mode = Some(Mode::Basic);
        }
        if !grant && !look.wishes.is_empty() {
            grant = yes("Always allow what it wants (the line above)?")?;
        }
    }
    let name: String = line.call(&Call::Connect { link, account: Some(account), policy: mode.unwrap_or(Mode::Ask).into(), grant }).await?;
    out.say(&format!("{name} is connected. Requests: kinko watch"));
    Ok(())
}

async fn watch() -> Result<()> {
    if !std::io::stdin().is_terminal() {
        bail!("this needs a terminal; for scripts there is \"kinko requests --json\"");
    }
    let mut news = open().await?;
    let mut asked: Vec<String> = vec![];
    println!("Waiting for requests. Ctrl+C ends it; the agent goes on.");
    let mut requests: Vec<RequestView> = news.call(&Call::Watch).await?;
    loop {
        asked.retain(|id| requests.iter().any(|r| r.id == *id));
        if let Some(r) = requests.iter().find(|r| !asked.contains(&r.id)).cloned() {
            asked.push(r.id.clone());
            show::request(&r);
            decide(&r).await?;
            requests = get(Call::Requests).await?;
            continue;
        }
        // The line may be older than the last answer: it only says that there is something new.
        news.next::<serde_json::Value>().await?.context("the agent has ended")?;
        requests = get(Call::Requests).await?;
    }
}

async fn decide(r: &RequestView) -> Result<()> {
    loop {
        let gate = r.target.is_some();
        let answer = ask(if gate { "[y] once  [1h, 7d ...] for this long  [n] no  [s] later:" } else { "[y] once  [1h, 7d ...] for this long  [a] always  [n] no  [never]  [s] later:" })?;
        let (allow, remember) = match answer.as_str() {
            "y" | "yes" => (true, None),
            "n" | "no" => (false, None),
            "a" | "always" if !gate => (true, Some(0)),
            "never" => (false, Some(0)),
            "s" => return Ok(()),
            other => match text::duration(other) {
                Some(time) => (true, Some(time)),
                None => continue,
            },
        };
        match get::<()>(Call::Answer { id: r.id.clone(), allow, remember }).await {
            Ok(()) => println!("{}\n", if allow { "Allowed." } else { "Refused." }),
            Err(e) => println!("{e:#}\n"),
        }
        return Ok(());
    }
}
