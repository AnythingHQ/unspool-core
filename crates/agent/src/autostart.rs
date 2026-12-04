use anyhow::{Result, bail};

use crate::{launchd, store::Home};

#[cfg(windows)]
const KEY: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run";
#[cfg(windows)]
const VALUE: &str = "UnspoolAgent";

#[cfg_attr(not(windows), allow(dead_code))]
pub fn run_command(exe: &str) -> String {
    format!("\"{exe}\" run")
}

pub fn install(home: &Home) -> Result<()> {
    if cfg!(windows) {
        return registry(true);
    }
    launchd::install(home)
}

pub fn uninstall() -> Result<()> {
    if cfg!(windows) {
        return registry(false);
    }
    launchd::uninstall()
}

#[cfg(windows)]
fn registry(add: bool) -> Result<()> {
    use std::process::Command;
    let status = if add {
        let exe = std::env::current_exe()?.canonicalize()?;
        Command::new("reg.exe")
            .args(["add", KEY, "/v", VALUE, "/t", "REG_SZ", "/d"])
            .arg(run_command(&exe.to_string_lossy()))
            .arg("/f")
            .status()?
    } else {
        Command::new("reg.exe")
            .args(["delete", KEY, "/v", VALUE, "/f"])
            .status()?
    };
    if !status.success() && add {
        bail!("could not write the startup entry");
    }
    println!(
        "{}",
        if add {
            "Unspool will start when you sign in"
        } else {
            "Removed the startup entry"
        }
    );
    Ok(())
}

#[cfg(not(windows))]
fn registry(_: bool) -> Result<()> {
    bail!("not available on this platform")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_startup_command_quotes_the_program() {
        assert_eq!(
            run_command(r"C:\Program Files\Unspool\unspool-agent.exe"),
            r#""C:\Program Files\Unspool\unspool-agent.exe" run"#
        );
    }
}
