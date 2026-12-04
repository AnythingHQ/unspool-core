use std::time::Duration;

use anyhow::{Result, bail};
use unspool_proto::{
    device, digest, is_hex,
    pairing::{Invite, Transcript},
    seal,
};

use crate::{
    api::{Api, PairInfo, Slot},
    store::Identity,
};

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Peer {
    pub pair: String,
    pub phone: String,
    pub phone_key: String,
}

pub fn verify(info: &PairInfo, me: &Identity) -> Option<Peer> {
    let transcript = info.transcript.as_deref()?;
    let parsed = Transcript::decode(transcript)?;
    let message = device::pair_message(transcript);
    let phone = info.phone.as_deref()?;
    let trusted = info.active
        && !info.revoked
        && parsed.id == info.id
        && parsed.mac == me.id
        && info.mac == me.id
        && parsed.phone == phone
        && parsed.mac_key == me.public_key
        && parsed.mac_agree == me.agreement_key
        && device::id(&parsed.phone_key).as_deref() == Some(phone)
        && seal::valid_agreement_key(&parsed.phone_agree)
        && device::verify(&parsed.mac_key, &message, info.mac_signature.as_deref()?)
        && device::verify(
            &parsed.phone_key,
            &message,
            info.phone_signature.as_deref()?,
        );
    trusted.then(|| Peer {
        pair: info.id.clone(),
        phone: parsed.phone,
        phone_key: parsed.phone_key,
    })
}

fn acceptable(transcript: &Transcript, slot: &Slot, me: &Identity) -> bool {
    transcript.id == slot.id
        && transcript.mac == me.id
        && transcript.mac_key == me.public_key
        && transcript.mac_agree == me.agreement_key
        && transcript.capability_hash == digest(&slot.capability)
        && transcript.expires == slot.expires
        && transcript.phone != me.id
        && is_hex(&transcript.root, 32)
        && device::id(&transcript.phone_key).as_deref() == Some(transcript.phone.as_str())
        && seal::valid_agreement_key(&transcript.phone_agree)
}

pub fn invite(api: &Api, slot: &Slot) -> Invite {
    Invite {
        v: Invite::VERSION,
        origin: api.origin().to_owned(),
        id: slot.id.clone(),
        capability: slot.capability.clone(),
        mac: slot.mac.clone(),
        name: Some(crate::system::device_name()),
    }
}

pub async fn wait_for_phone(
    api: &Api,
    slot: &Slot,
    me: &Identity,
    now: fn() -> i64,
) -> Result<Peer> {
    let mut signed = false;
    loop {
        if now() > slot.expires + 5 {
            bail!("the pairing code expired before a phone used it");
        }
        let info = api.pair(&slot.id).await?;
        if info.revoked {
            bail!("the pairing was revoked");
        }
        if let Some(text) = info.transcript.as_deref().filter(|_| !signed) {
            let Some(transcript) = Transcript::decode(text).filter(|t| acceptable(t, slot, me))
            else {
                bail!(
                    "the service returned a pairing that does not match this device; refusing to sign it"
                );
            };
            let signature = device::sign(&me.device_secret, &device::pair_message(text))
                .ok_or_else(|| anyhow::anyhow!("cannot sign"))?;
            api.approve(&slot.id, &signature).await?;
            signed = true;
            tracing::info!(phone = %transcript.phone, "approved the pairing");
        }
        if let Some(peer) = verify(&info, me) {
            return Ok(peer);
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::store::Home;

    pub struct Phone {
        pub secret: [u8; 32],
        pub key: String,
        pub id: String,
    }

    pub fn phone() -> Phone {
        let secret = [9u8; 32];
        let key = device::public_key(&secret).unwrap();
        Phone {
            id: device::id(&key).unwrap(),
            key,
            secret,
        }
    }

    pub fn identity() -> (tempfile::TempDir, Identity) {
        let dir = tempfile::tempdir().unwrap();
        let me = Identity::load_or_create(&Home::at(dir.path())).unwrap();
        (dir, me)
    }

    pub fn transcript(me: &Identity, phone: &Phone, id: &str) -> Transcript {
        Transcript {
            version: Transcript::VERSION,
            id: id.into(),
            root: "ab".repeat(32),
            mac: me.id.clone(),
            phone: phone.id.clone(),
            mac_key: me.public_key.clone(),
            phone_key: phone.key.clone(),
            mac_agree: me.agreement_key.clone(),
            phone_agree: "11".repeat(32),
            capability_hash: digest("cap"),
            expires: 100,
        }
    }

    pub fn info(me: &Identity, phone: &Phone, transcript: &Transcript) -> PairInfo {
        let text = transcript.encode();
        let message = device::pair_message(&text);
        PairInfo {
            id: transcript.id.clone(),
            mac: me.id.clone(),
            phone: Some(phone.id.clone()),
            transcript: Some(text),
            mac_signature: device::sign(&me.device_secret, &message),
            phone_signature: device::sign(&phone.secret, &message),
            active: true,
            revoked: false,
        }
    }

    fn phone_of(transcript: &Transcript) -> Phone {
        let phone = phone();
        assert_eq!(phone.id, transcript.phone);
        phone
    }

    fn slot(me: &Identity) -> Slot {
        Slot {
            id: "cd".repeat(16),
            capability: "cap".into(),
            mac: me.id.clone(),
            expires: 100,
        }
    }

    #[test]
    fn a_fully_signed_pairing_yields_the_peer() {
        let (_dir, me) = identity();
        let phone = phone();
        let transcript = transcript(&me, &phone, &"cd".repeat(16));
        let peer = verify(&info(&me, &phone, &transcript), &me).unwrap();
        assert_eq!(peer.phone, phone.id);
        assert_eq!(peer.phone_key, phone.key);
    }

    #[test]
    fn pairings_that_do_not_bind_this_device_are_not_trusted() {
        let (_dir, me) = identity();
        let (_other_dir, other) = identity();
        let phone = phone();
        let good = transcript(&me, &phone, &"cd".repeat(16));
        let resigned = |change: &dyn Fn(&mut Transcript)| {
            let mut transcript = good.clone();
            change(&mut transcript);
            verify(&info(&me, &phone, &transcript), &me).is_none()
        };
        let altered = |change: &dyn Fn(&mut PairInfo)| {
            let mut info = info(&me, &phone, &good);
            change(&mut info);
            verify(&info, &me).is_none()
        };
        assert!(resigned(&|t| t.mac_agree = other.agreement_key.clone()));
        assert!(resigned(&|t| t.mac_key = other.public_key.clone()));
        assert!(resigned(&|t| t.mac = other.id.clone()));
        assert!(resigned(&|t| t.phone = other.id.clone()));
        assert!(resigned(&|t| t.phone_agree = "00".repeat(32)));
        assert!(resigned(&|t| t.version = 1));
        assert!(altered(&|i| i.id = "ee".repeat(16)));
        assert!(altered(&|i| i.active = false));
        assert!(altered(&|i| i.revoked = true));
        assert!(altered(&|i| i.phone_signature = None));
        assert!(altered(&|i| i.mac_signature = None));
        assert!(altered(&|i| i.phone = Some("zz".into())));
        assert!(altered(&|i| i.mac = other.id.clone()));
        assert!(altered(&|i| i.mac_signature = i.phone_signature.clone()));
        assert!(altered(&|i| i.phone_signature = i.mac_signature.clone()));
        assert!(altered(&|i| i.transcript = None));
        assert!(!altered(&|_| {}));
        assert!(!resigned(&|_| {}));

        let signed_by = |change: &dyn Fn(&mut Transcript), mac: &[u8; 32], phone: &[u8; 32]| {
            let mut transcript = good.clone();
            change(&mut transcript);
            let text = transcript.encode();
            let message = device::pair_message(&text);
            let forged = PairInfo {
                mac_signature: device::sign(mac, &message),
                phone_signature: device::sign(phone, &message),
                transcript: Some(text),
                ..info(&me, &phone_of(&good), &good)
            };
            verify(&forged, &me).is_none()
        };
        assert!(signed_by(
            &|t| t.mac_key = other.public_key.clone(),
            &other.device_secret,
            &phone.secret
        ));
        assert!(signed_by(
            &|t| t.phone_key = other.public_key.clone(),
            &me.device_secret,
            &other.device_secret
        ));
        assert!(!signed_by(&|_| {}, &me.device_secret, &phone.secret));
    }

    #[test]
    fn only_a_transcript_matching_the_slot_and_this_device_is_signed() {
        let (_dir, me) = identity();
        let (_other_dir, other) = identity();
        let phone = phone();
        let slot = slot(&me);
        let good = transcript(&me, &phone, &slot.id);
        assert!(acceptable(&good, &slot, &me));
        let rejects = |change: &dyn Fn(&mut Transcript)| {
            let mut value = good.clone();
            change(&mut value);
            !acceptable(&value, &slot, &me)
        };
        assert!(rejects(&|t| t.mac_agree = other.agreement_key.clone()));
        assert!(rejects(&|t| t.mac_key = other.public_key.clone()));
        assert!(rejects(&|t| t.capability_hash = digest("other")));
        assert!(rejects(&|t| t.expires = 99));
        assert!(rejects(&|t| t.id = "ee".repeat(16)));
        assert!(rejects(&|t| t.phone = me.id.clone()));
        assert!(rejects(&|t| t.phone = other.id.clone()));
        assert!(rejects(&|t| t.phone_agree = "0".repeat(64)));
    }
}
