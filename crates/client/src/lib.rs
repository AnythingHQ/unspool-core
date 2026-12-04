mod client;
mod http;
mod identity;
mod lan;
mod pairing;
mod private;
mod receive;
mod send;
pub mod session;

pub use client::Client;
pub use identity::generate;

uniffi::setup_scaffolding!();

#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum ClientError {
    #[error("network: {message}")]
    Network { message: String },
    #[error("the service answered {code}")]
    Status { code: u16 },
    #[error("{message}")]
    Invalid { message: String },
    #[error("{message}")]
    Io { message: String },
    #[error("stopped by the caller")]
    Cancelled,
}

pub(crate) use ClientError as Error;

impl ClientError {
    pub(crate) fn invalid(message: &str) -> Self {
        Self::Invalid {
            message: message.to_owned(),
        }
    }
}

impl From<std::io::Error> for ClientError {
    fn from(error: std::io::Error) -> Self {
        Self::Io {
            message: error.to_string(),
        }
    }
}

#[derive(Clone, uniffi::Record)]
pub struct Secrets {
    pub device: Vec<u8>,
    pub agreement: Vec<u8>,
    pub root: Vec<u8>,
}

#[derive(Clone, uniffi::Record)]
pub struct Pairing {
    pub id: String,
    pub peer: String,
    pub name: Option<String>,
}

#[derive(Clone, uniffi::Record)]
pub struct TransferStatus {
    pub id: String,
    pub state: String,
    pub bytes: u64,
    pub chunks: u32,
    pub stored: Option<u32>,
}

#[uniffi::export(with_foreign)]
pub trait UploadProgress: Send + Sync {
    fn update(&self, sent: u64, total: u64) -> bool;
}

#[uniffi::export]
pub fn generate_secrets() -> Secrets {
    identity::generate()
}

#[cfg(test)]
mod tests;
