use std::path::Path;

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

#[cfg(not(all(target_os = "macos", not(test))))]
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

#[cfg(not(target_os = "macos"))]
pub async fn quarantine(_: &Path) {}

#[cfg(all(target_os = "macos", not(test)))]
pub async fn copy(text: &str) -> bool {
    use tokio::io::AsyncWriteExt;
    let Ok(mut child) = tokio::process::Command::new("/usr/bin/pbcopy")
        .stdin(std::process::Stdio::piped())
        .spawn()
    else {
        return false;
    };
    if let Some(mut stdin) = child.stdin.take()
        && stdin.write_all(text.as_bytes()).await.is_err()
    {
        return false;
    }
    child.wait().await.is_ok_and(|status| status.success())
}

#[cfg(not(all(target_os = "macos", not(test))))]
pub async fn copy(_: &str) -> bool {
    false
}

#[cfg(all(target_os = "macos", not(test)))]
pub async fn open_url(url: &str) -> bool {
    tokio::process::Command::new("/usr/bin/open")
        .arg(url)
        .status()
        .await
        .is_ok_and(|status| status.success())
}

#[cfg(not(all(target_os = "macos", not(test))))]
pub async fn open_url(_: &str) -> bool {
    false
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
    fn webloc_escapes_markup() {
        let text = webloc("https://e.com/?a=1&b=<x>");
        assert!(text.contains("<string>https://e.com/?a=1&amp;b=&lt;x&gt;</string>"));
        assert!(text.contains("<key>URL</key>"));
    }
}
