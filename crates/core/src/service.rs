//! Starting the agent: when a program needs it, or at every login. Every program
//! carries it; `args` is how this one is told to be the agent.

use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use anyhow::{Context, Result, bail};
use crate::files;
use crate::ipc::{Call, Line};

const UNIT: &str = "kinko.service";
const LABEL: &str = "com.raijin.kinko.agent";

/// The agent's line; the agent is started if it does not run.
pub async fn line(args: &[&str]) -> Result<Line> {
    let home = files::home()?;
    let socket = files::socket(&home);
    if let Ok(line) = Line::open(&socket).await {
        return Ok(line);
    }
    spawn(&home, args)?;
    for _ in 0..100 {
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        if let Ok(line) = Line::open(&socket).await {
            return Ok(line);
        }
    }
    bail!("the agent does not start, see {}", home.join("agent.log").display())
}

fn spawn(home: &Path, args: &[&str]) -> Result<()> {
    files::private_dir(home)?;
    let log = std::fs::OpenOptions::new().create(true).write(true).truncate(true).mode(0o600).open(home.join("agent.log"))?;
    let mut command = Command::new(std::env::current_exe()?);
    command.args(args).current_dir("/").stdin(Stdio::null()).stdout(Stdio::null()).stderr(log);
    // SAFETY: setsid is safe to call between fork and exec. The agent outlives this terminal.
    unsafe {
        command.pre_exec(|| if libc::setsid() < 0 { Err(std::io::Error::last_os_error()) } else { Ok(()) });
    }
    command.spawn().context("cannot start the agent")?;
    Ok(())
}

fn user_file(path: &str) -> Result<PathBuf> {
    Ok(PathBuf::from(std::env::var_os("HOME").context("HOME is not set")?).join(path))
}

fn tool(name: &str, args: &[&str]) -> Result<()> {
    let out = Command::new(name).args(args).output().with_context(|| format!("cannot run {name}"))?;
    if !out.status.success() {
        bail!("{name}: {}", String::from_utf8_lossy(&out.stderr).trim());
    }
    Ok(())
}

fn uid() -> u32 {
    // SAFETY: getuid cannot fail.
    unsafe { libc::getuid() }
}

/// Whether it starts at every login.
pub fn installed() -> bool {
    let file = if cfg!(target_os = "macos") { format!("Library/LaunchAgents/{LABEL}.plist") } else { format!(".config/systemd/user/{UNIT}") };
    user_file(&file).is_ok_and(|f| f.exists())
}

pub async fn install(args: &[&str]) -> Result<()> {
    let exe = std::env::current_exe()?;
    let exe = exe.to_str().context("the path of kinko is not plain text")?;
    if exe.contains(['"', '\\', '%', '$', '\n', '<', '&']) {
        bail!("the path of kinko has characters a service cannot take: {exe}");
    }
    // The one that may run now gives way to the service.
    if let Ok(mut line) = Line::open(&files::socket(&files::home()?)).await {
        line.call::<()>(&Call::Quit).await?;
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    }
    if cfg!(target_os = "macos") {
        let file = user_file(&format!("Library/LaunchAgents/{LABEL}.plist"))?;
        let rest: String = args.iter().map(|a| format!("<string>{a}</string>")).collect();
        let plist = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\"><dict>\n<key>Label</key><string>{LABEL}</string>\n<key>ProgramArguments</key><array><string>{exe}</string>{rest}</array>\n<key>RunAtLoad</key><true/>\n<key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict>\n</dict></plist>\n"
        );
        std::fs::create_dir_all(file.parent().context("no folder")?)?;
        std::fs::write(&file, plist)?;
        let file = file.to_string_lossy();
        let domain = format!("gui/{}", uid());
        tool("launchctl", &["bootout", &format!("{domain}/{LABEL}")]).ok();
        tool("launchctl", &["bootstrap", &domain, &file])?;
    } else {
        let file = user_file(&format!(".config/systemd/user/{UNIT}"))?;
        let rest = args.join(" ");
        let unit = format!(
            "[Unit]\nDescription=Kinko, the Nostr signer\n\n[Service]\nExecStart=\"{exe}\" {rest}\nRestart=on-failure\nNoNewPrivileges=yes\nLimitCORE=0\n\n[Install]\nWantedBy=default.target\n"
        );
        std::fs::create_dir_all(file.parent().context("no folder")?)?;
        std::fs::write(&file, unit)?;
        tool("systemctl", &["--user", "daemon-reload"])?;
        tool("systemctl", &["--user", "enable", UNIT])?;
        tool("systemctl", &["--user", "restart", UNIT])?;
    }
    Ok(())
}

pub fn uninstall() -> Result<()> {
    let file = if cfg!(target_os = "macos") {
        tool("launchctl", &["bootout", &format!("gui/{}/{LABEL}", uid())]).ok();
        user_file(&format!("Library/LaunchAgents/{LABEL}.plist"))?
    } else {
        tool("systemctl", &["--user", "disable", "--now", UNIT]).ok();
        user_file(&format!(".config/systemd/user/{UNIT}"))?
    };
    match std::fs::remove_file(&file) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e.into()),
        _ => {}
    }
    Ok(())
}
