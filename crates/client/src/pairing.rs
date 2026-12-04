use serde::Deserialize;
use unspool_proto::{
    device, digest,
    pairing::{Invite, Transcript},
    seal,
};

use crate::identity::Identity;

#[derive(Debug, Clone, Deserialize)]
pub struct PairInfo {
    pub id: String,
    pub transcript: Option<String>,
    pub mac_signature: Option<String>,
    pub phone_signature: Option<String>,
    pub active: bool,
    pub revoked: bool,
}

pub struct Verified {
    pub id: String,
    pub peer: String,
    pub peer_key: String,
    pub peer_agree: String,
}

fn as_phone(transcript: &Transcript, me: &Identity) -> bool {
    transcript.phone == me.id
        && transcript.phone_key == me.public_key
        && transcript.phone_agree == me.agreement_key
        && me.root_public.as_deref() == Some(transcript.root.as_str())
        && transcript.mac != me.id
        && device::id(&transcript.mac_key).as_deref() == Some(transcript.mac.as_str())
        && seal::valid_agreement_key(&transcript.mac_agree)
}

fn as_mac(transcript: &Transcript, me: &Identity) -> bool {
    transcript.mac == me.id
        && transcript.mac_key == me.public_key
        && transcript.mac_agree == me.agreement_key
        && transcript.phone != me.id
        && device::id(&transcript.phone_key).as_deref() == Some(transcript.phone.as_str())
        && seal::valid_agreement_key(&transcript.phone_agree)
}

pub fn acceptable(transcript: &Transcript, invite: &Invite, me: &Identity) -> bool {
    as_phone(transcript, me)
        && transcript.id == invite.id
        && transcript.mac == invite.mac
        && transcript.capability_hash == digest(&invite.capability)
}

pub fn verify(info: &PairInfo, me: &Identity) -> Option<Verified> {
    let text = info.transcript.as_deref()?;
    let transcript = Transcript::decode(text)?;
    let message = device::pair_message(text);
    let phone_side = as_phone(&transcript, me);
    let trusted = info.active
        && !info.revoked
        && transcript.id == info.id
        && (phone_side || as_mac(&transcript, me))
        && device::verify(
            &transcript.mac_key,
            &message,
            info.mac_signature.as_deref()?,
        )
        && device::verify(
            &transcript.phone_key,
            &message,
            info.phone_signature.as_deref()?,
        );
    trusted.then(|| {
        let (peer, peer_key, peer_agree) = if phone_side {
            (transcript.mac, transcript.mac_key, transcript.mac_agree)
        } else {
            (
                transcript.phone,
                transcript.phone_key,
                transcript.phone_agree,
            )
        };
        Verified {
            id: info.id.clone(),
            peer,
            peer_key,
            peer_agree,
        }
    })
}
