use rand::{RngCore, rngs::OsRng};
use unspool_proto::{device, nostr, seal};

use crate::{Error, Secrets};

pub struct Identity {
    pub device: [u8; 32],
    pub agree: [u8; 32],
    pub root: Option<[u8; 32]>,
    pub public_key: String,
    pub agreement_key: String,
    pub root_public: Option<String>,
    pub id: String,
}

fn key(bytes: &[u8], what: &str) -> Result<[u8; 32], Error> {
    bytes
        .try_into()
        .map_err(|_| Error::invalid(&format!("the {what} secret must be 32 bytes")))
}

impl Identity {
    pub fn new(secrets: &Secrets) -> Result<Self, Error> {
        let device_secret = key(&secrets.device, "device")?;
        let agree = key(&secrets.agreement, "agreement")?;
        let root = if secrets.root.is_empty() {
            None
        } else {
            Some(key(&secrets.root, "root")?)
        };
        let public_key = device::public_key(&device_secret)
            .ok_or_else(|| Error::invalid("the device secret is not a valid key"))?;
        Ok(Self {
            id: device::id(&public_key).ok_or_else(|| Error::invalid("bad device key"))?,
            agreement_key: seal::agreement_public(&agree)
                .ok_or_else(|| Error::invalid("bad agreement key"))?,
            root_public: root
                .map(|root| {
                    nostr::public_key(&root)
                        .ok_or_else(|| Error::invalid("the root secret is not a valid key"))
                })
                .transpose()?,
            device: device_secret,
            agree,
            root,
            public_key,
        })
    }
}

pub fn generate() -> Secrets {
    let draw = |valid: &dyn Fn(&[u8; 32]) -> bool| loop {
        let mut bytes = [0u8; 32];
        OsRng.fill_bytes(&mut bytes);
        if valid(&bytes) {
            return bytes.to_vec();
        }
    };
    Secrets {
        device: draw(&|b| device::public_key(b).is_some()),
        agreement: draw(&|_| true),
        root: draw(&|b| nostr::public_key(b).is_some()),
    }
}
