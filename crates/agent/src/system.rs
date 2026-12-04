use std::path::Path;

pub fn platform() -> &'static str {
    match std::env::consts::OS {
        "macos" => "Mac",
        "windows" => "Windows",
        "linux" => "Linux",
        _ => "computer",
    }
}

fn hostname() -> String {
    let named = std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .ok()
        .filter(|name| !name.trim().is_empty());
    named
        .or_else(|| {
            std::process::Command::new("hostname")
                .output()
                .ok()
                .and_then(|out| String::from_utf8(out.stdout).ok())
        })
        .unwrap_or_default()
}

pub fn device_name() -> String {
    let host: String = hostname()
        .trim()
        .trim_end_matches(".local")
        .chars()
        .filter(|c| !c.is_control())
        .take(48)
        .collect();
    if host.is_empty() {
        format!("This {}", platform())
    } else {
        format!("{host} ({})", platform())
    }
}

#[cfg(all(windows, not(test)))]
fn powershell() -> tokio::process::Command {
    let mut command = tokio::process::Command::new("powershell.exe");
    command.args(["-NoProfile", "-NonInteractive", "-Command"]);
    command.creation_flags(0x0800_0000);
    command
}

#[cfg(all(windows, not(test)))]
const TOAST: &str = r#"[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] | Out-Null
[Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime] | Out-Null
$xml = New-Object Windows.Data.Xml.Dom.XmlDocument
$xml.LoadXml('<toast><visual><binding template="ToastText02"><text id="1"></text><text id="2"></text></binding></visual></toast>')
$text = $xml.GetElementsByTagName('text')
$text.Item(0).InnerText = $env:UNSPOOL_TITLE
$text.Item(1).InnerText = $env:UNSPOOL_BODY
$toast = [Windows.UI.Notifications.ToastNotification]::new($xml)
[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier('{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\WindowsPowerShell\v1.0\powershell.exe').Show($toast)"#;

#[cfg(all(target_os = "macos", not(test)))]
pub async fn notify(title: &str, body: &str) {
    let clean = |text: &str| text.replace(['\\', '"'], "_");
    let script = format!(
        "display notification \"{}\" with title \"Unspool\" subtitle \"{}\"",
        clean(body),
        clean(title)
    );
    let _ = tokio::process::Command::new("/usr/bin/osascript")
        .args(["-e", &script])
        .status()
        .await;
}

#[cfg(all(windows, not(test)))]
pub async fn notify(title: &str, body: &str) {
    let _ = powershell()
        .arg(TOAST)
        .env("UNSPOOL_TITLE", format!("Unspool: {title}"))
        .env("UNSPOOL_BODY", body)
        .status()
        .await;
}

#[cfg(not(all(any(target_os = "macos", windows), not(test))))]
pub async fn notify(_: &str, _: &str) {}

#[cfg(target_os = "macos")]
pub async fn quarantine(path: &Path) {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let _ = tokio::process::Command::new("/usr/bin/xattr")
        .args([
            "-w",
            "com.apple.quarantine",
            &format!("0081;{stamp:x};Unspool;"),
        ])
        .arg(path)
        .status()
        .await;
}

#[cfg(windows)]
pub async fn quarantine(path: &Path) {
    let mut stream = path.as_os_str().to_owned();
    stream.push(":Zone.Identifier");
    let _ = tokio::fs::write(stream, "[ZoneTransfer]\r\nZoneId=3\r\n").await;
}

#[cfg(not(any(target_os = "macos", windows)))]
pub async fn quarantine(_: &Path) {}

#[cfg(all(target_os = "macos", not(test)))]
pub async fn copy(text: &str) -> bool {
    pipe_to("/usr/bin/pbcopy", &[], text).await
}

#[cfg(all(windows, not(test)))]
pub async fn copy(text: &str) -> bool {
    let script = "[Console]::InputEncoding = [Text.UTF8Encoding]::new($false); Set-Clipboard -Value ([Console]::In.ReadToEnd())";
    pipe_to(
        "powershell.exe",
        &["-NoProfile", "-NonInteractive", "-Command", script],
        text,
    )
    .await
}

#[cfg(not(all(any(target_os = "macos", windows), not(test))))]
pub async fn copy(_: &str) -> bool {
    false
}

#[cfg(all(any(target_os = "macos", windows), not(test)))]
async fn pipe_to(program: &str, args: &[&str], text: &str) -> bool {
    use tokio::io::AsyncWriteExt;
    let mut command = tokio::process::Command::new(program);
    command.args(args).stdin(std::process::Stdio::piped());
    #[cfg(windows)]
    command.creation_flags(0x0800_0000);
    let Ok(mut child) = command.spawn() else {
        return false;
    };
    if let Some(mut stdin) = child.stdin.take()
        && stdin.write_all(text.as_bytes()).await.is_err()
    {
        return false;
    }
    child.wait().await.is_ok_and(|status| status.success())
}

#[cfg(all(target_os = "macos", not(test)))]
pub async fn open_url(url: &str) -> bool {
    tokio::process::Command::new("/usr/bin/open")
        .arg(url)
        .status()
        .await
        .is_ok_and(|status| status.success())
}

#[cfg(all(windows, not(test)))]
pub async fn open_url(url: &str) -> bool {
    tokio::process::Command::new("rundll32.exe")
        .args(["url.dll,FileProtocolHandler", url])
        .creation_flags(0x0800_0000)
        .status()
        .await
        .is_ok_and(|status| status.success())
}

#[cfg(not(all(any(target_os = "macos", windows), not(test))))]
pub async fn open_url(_: &str) -> bool {
    false
}

#[cfg(any(target_os = "macos", windows))]
pub fn open_folder(path: &Path) {
    let program = if cfg!(windows) {
        "explorer.exe"
    } else {
        "/usr/bin/open"
    };
    if cfg!(any(target_os = "macos", windows)) {
        let _ = std::process::Command::new(program).arg(path).status();
    }
}

#[cfg(any(target_os = "macos", windows))]
pub fn reveal(path: &Path) {
    if cfg!(target_os = "macos") {
        let _ = std::process::Command::new("/usr/bin/open")
            .arg("-R")
            .arg(path)
            .status();
    } else if cfg!(windows) {
        let mut argument = std::ffi::OsString::from("/select,");
        argument.push(path);
        let _ = std::process::Command::new("explorer.exe")
            .arg(argument)
            .status();
    }
}

pub fn read_clipboard() -> std::io::Result<String> {
    use std::io::Read;
    let output = if cfg!(target_os = "macos") {
        Some(std::process::Command::new("/usr/bin/pbpaste").output()?)
    } else if cfg!(windows) {
        Some(
            std::process::Command::new("powershell.exe")
                .args([
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    "[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false); Get-Clipboard -Raw",
                ])
                .output()?,
        )
    } else {
        None
    };
    match output {
        Some(output) => String::from_utf8(output.stdout)
            .map(|text| text.trim_end_matches(['\r', '\n']).to_owned())
            .map_err(|_| std::io::Error::other("the clipboard does not hold text")),
        None => {
            let mut text = String::new();
            std::io::stdin().read_to_string(&mut text)?;
            Ok(text)
        }
    }
}

pub fn webloc(url: &str) -> String {
    let escaped = url
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;");
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\">\n<dict>\n\t<key>URL</key>\n\t<string>{escaped}</string>\n</dict>\n</plist>\n"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_device_name_fits_an_invite() {
        let name = device_name();
        assert!(!name.trim().is_empty() && name.chars().count() <= 64);
        assert!(name.ends_with(')') && !name.chars().any(char::is_control));
    }

    #[test]
    fn webloc_escapes_markup() {
        let text = webloc("https://e.com/?a=1&b=<x>");
        assert!(text.contains("<string>https://e.com/?a=1&amp;b=&lt;x&gt;</string>"));
        assert!(text.contains("<key>URL</key>"));
    }
}
