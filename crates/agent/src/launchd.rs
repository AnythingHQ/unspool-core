use std::{fs, path::PathBuf, process::Command};

use anyhow::{Context, Result, bail};

use crate::store::{Home, home_dir};

pub const LABEL: &str = "app.unspool.agent";

fn escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

pub fn plist(exe: &str, log: &str, env: &[(&str, &str)]) -> String {
    let env: String = env
        .iter()
        .map(|(k, v)| {
            format!(
                "\n        <key>{}</key>\n        <string>{}</string>",
                escape(k),
                escape(v)
            )
        })
        .collect();
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>{LABEL}</string>
    <key>ProgramArguments</key>
    <array>
        <string>{exe}</string>
        <string>run</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>ThrottleInterval</key>
    <integer>10</integer>
    <key>ProcessType</key>
    <string>Interactive</string>
    <key>StandardOutPath</key>
    <string>{log}</string>
    <key>StandardErrorPath</key>
    <string>{log}</string>
    <key>EnvironmentVariables</key>
    <dict>{env}
    </dict>
</dict>
</plist>
"#,
        exe = escape(exe),
        log = escape(log),
    )
}

fn plist_path() -> Result<PathBuf> {
    Ok(home_dir()?.join(format!("Library/LaunchAgents/{LABEL}.plist")))
}

fn launchctl(args: &[&str]) -> Result<bool> {
    Ok(Command::new("/bin/launchctl")
        .args(args)
        .status()
        .context("cannot run launchctl")?
        .success())
}

fn bootout(target: &str) {
    let _ = Command::new("/bin/launchctl")
        .args(["bootout", target])
        .stderr(std::process::Stdio::null())
        .status();
}

fn domain() -> Result<String> {
    let output = Command::new("/usr/bin/id").arg("-u").output()?;
    Ok(format!(
        "gui/{}",
        String::from_utf8_lossy(&output.stdout).trim()
    ))
}

pub fn install(home: &Home) -> Result<()> {
    if !cfg!(target_os = "macos") {
        bail!("launchd is only available on macOS");
    }
    let exe = std::env::current_exe()?.canonicalize()?;
    let log = home.path("agent.log");
    let mut env = Vec::new();
    let dir = std::env::var("UNSPOOL_AGENT_DIR").ok();
    if let Some(dir) = &dir {
        env.push(("UNSPOOL_AGENT_DIR", dir.as_str()));
    }
    let dest = std::env::var("UNSPOOL_DEST").ok();
    if let Some(dest) = &dest {
        env.push(("UNSPOOL_DEST", dest.as_str()));
    }
    let path = plist_path()?;
    fs::create_dir_all(path.parent().context("no parent")?)?;
    fs::create_dir_all(home.dir())?;
    fs::write(
        &path,
        plist(&exe.to_string_lossy(), &log.to_string_lossy(), &env),
    )?;
    let domain = domain()?;
    let target = format!("{domain}/{LABEL}");
    bootout(&target);
    if !launchctl(&["bootstrap", &domain, &path.to_string_lossy()])? {
        bail!("launchctl refused {}", path.display());
    }
    println!("Installed {}; logs go to {}", path.display(), log.display());
    Ok(())
}

pub fn uninstall() -> Result<()> {
    let path = plist_path()?;
    bootout(&format!("{}/{LABEL}", domain()?));
    match fs::remove_file(&path) {
        Ok(()) => println!("Removed {}", path.display()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => println!("Not installed"),
        Err(error) => return Err(error.into()),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plist_runs_the_agent_at_login_and_restarts_it() {
        let text = plist(
            "/Applications/Un<spool>&/unspool-agent",
            "/tmp/a.log",
            &[("K", "v&")],
        );
        assert!(text.contains("<string>/Applications/Un&lt;spool&gt;&amp;/unspool-agent</string>"));
        assert!(text.contains("<key>RunAtLoad</key>\n    <true/>"));
        assert!(text.contains("<key>KeepAlive</key>\n    <true/>"));
        assert!(text.contains("<key>K</key>\n        <string>v&amp;</string>"));
        assert!(text.contains(&format!("<string>{LABEL}</string>")));
    }
}
