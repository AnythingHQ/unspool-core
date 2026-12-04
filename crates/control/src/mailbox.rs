use super::*;
use std::{collections::HashSet, path::PathBuf};
use unspool_proto::seal::{CHUNK, MAX_CHUNKS, TAG};

pub(super) const MAX_PENDING: i64 = 50;
const DEFAULT_MAX_BYTES: u64 = 1 << 30;
const DEFAULT_QUOTA_BYTES: u64 = 2 << 30;

pub(super) struct Mailbox {
    dir: PathBuf,
    pub max_bytes: u64,
    pub quota_bytes: u64,
}

fn parse_bytes(name: &str, default: u64) -> std::result::Result<u64, String> {
    match std::env::var(name) {
        Err(_) => Ok(default),
        Ok(value) => value
            .parse::<u64>()
            .ok()
            .filter(|bytes| *bytes > 0)
            .ok_or_else(|| format!("{name} must be a positive number of bytes")),
    }
}

impl Mailbox {
    pub fn new(
        dir: PathBuf,
        max_bytes: u64,
        quota_bytes: u64,
    ) -> std::result::Result<Self, &'static str> {
        let ceiling = MAX_CHUNKS as u64 * (CHUNK + TAG) as u64;
        if max_bytes > ceiling {
            return Err("UNSPOOL_MAILBOX_MAX_BYTES exceeds the largest supported transfer");
        }
        if quota_bytes < max_bytes {
            return Err("UNSPOOL_MAILBOX_QUOTA_BYTES must be at least UNSPOOL_MAILBOX_MAX_BYTES");
        }
        Ok(Self {
            dir,
            max_bytes,
            quota_bytes,
        })
    }

    pub fn from_env() -> std::result::Result<Option<Self>, Box<dyn std::error::Error>> {
        let Ok(dir) = std::env::var("UNSPOOL_MAILBOX_DIR") else {
            return Ok(None);
        };
        std::fs::create_dir_all(&dir)?;
        let max = parse_bytes("UNSPOOL_MAILBOX_MAX_BYTES", DEFAULT_MAX_BYTES)?;
        let quota = parse_bytes("UNSPOOL_MAILBOX_QUOTA_BYTES", DEFAULT_QUOTA_BYTES.max(max))?;
        Ok(Some(Self::new(dir.into(), max, quota)?))
    }

    fn transfer_dir(&self, pair: &str, id: &str) -> PathBuf {
        self.dir.join(pair).join(id)
    }

    pub async fn write(
        &self,
        pair: &str,
        id: &str,
        index: u32,
        data: &[u8],
    ) -> std::io::Result<()> {
        let dir = self.transfer_dir(pair, id);
        tokio::fs::create_dir_all(&dir).await?;
        let temporary = dir.join(format!("{index}.part"));
        tokio::fs::write(&temporary, data).await?;
        tokio::fs::rename(&temporary, dir.join(index.to_string())).await
    }

    pub async fn read(&self, pair: &str, id: &str, index: u32) -> std::io::Result<Vec<u8>> {
        tokio::fs::read(self.transfer_dir(pair, id).join(index.to_string())).await
    }

    pub async fn remove_transfer(&self, pair: &str, id: &str) {
        let _ = tokio::fs::remove_dir_all(self.transfer_dir(pair, id)).await;
        let _ = tokio::fs::remove_dir(self.dir.join(pair)).await;
    }

    pub async fn remove_pair(&self, pair: &str) {
        let _ = tokio::fs::remove_dir_all(self.dir.join(pair)).await;
    }
}

pub(super) async fn cancel_pair(app: &App, pair: &str) {
    let Some(mailbox) = &app.0.mailbox else {
        return;
    };
    if let Err(error) = sqlx::query(
        "UPDATE transfers SET state='cancelled', expires=$2 WHERE pair=$1 AND state IN ('uploading','ready')",
    )
    .bind(pair)
    .bind(now() + 3600)
    .execute(&app.0.db)
    .await
    {
        tracing::error!(%error, "cancelling transfers failed");
    }
    mailbox.remove_pair(pair).await;
}

pub(super) async fn expire(app: &App) {
    let Some(mailbox) = &app.0.mailbox else {
        return;
    };
    match sqlx::query_as::<_, (String, String)>(
        "DELETE FROM transfers WHERE expires < $1 RETURNING pair, id",
    )
    .bind(now())
    .fetch_all(&app.0.db)
    .await
    {
        Ok(rows) => {
            for (pair, id) in rows {
                mailbox.remove_transfer(&pair, &id).await;
            }
        }
        Err(error) => tracing::error!(%error, "transfer expiry failed"),
    }
}

pub(super) async fn sweep(app: &App) {
    let Some(mailbox) = &app.0.mailbox else {
        return;
    };
    let known: HashSet<String> = match sqlx::query_scalar::<_, String>(
        "SELECT id FROM transfers WHERE state IN ('uploading','ready')",
    )
    .fetch_all(&app.0.db)
    .await
    {
        Ok(ids) => ids.into_iter().collect(),
        Err(error) => {
            tracing::error!(%error, "mailbox sweep failed");
            return;
        }
    };
    let Ok(mut pairs) = tokio::fs::read_dir(&mailbox.dir).await else {
        return;
    };
    while let Ok(Some(pair)) = pairs.next_entry().await {
        let pair_name = pair.file_name().to_string_lossy().into_owned();
        if !is_hex(&pair_name, 16) {
            continue;
        }
        let Ok(mut transfers) = tokio::fs::read_dir(pair.path()).await else {
            continue;
        };
        while let Ok(Some(transfer)) = transfers.next_entry().await {
            let name = transfer.file_name().to_string_lossy().into_owned();
            if is_hex(&name, 16) && !known.contains(&name) {
                let _ = tokio::fs::remove_dir_all(transfer.path()).await;
            }
        }
        let _ = tokio::fs::remove_dir(pair.path()).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limits_are_validated() {
        let dir = PathBuf::from("/tmp/x");
        assert!(Mailbox::new(dir.clone(), 1 << 30, 2 << 30).is_ok());
        assert!(Mailbox::new(dir.clone(), 1 << 30, 1 << 30).is_ok());
        assert!(Mailbox::new(dir.clone(), 2 << 30, 1 << 30).is_err());
        assert!(Mailbox::new(dir, u64::MAX / 2, u64::MAX).is_err());
    }
}
