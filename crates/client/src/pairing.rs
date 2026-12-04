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
    pub mac: String,
    pub mac_agree: String,
}

fn binds_me(transcript: &Transcript, me: &Identity) -> bool {
    transcript.phone == me.id
        && transcript.phone_key == me.public_key
        && transcript.phone_agree == me.agreement_key
        && transcript.root == me.root_public
        && transcript.mac != me.id
        && device::id(&transcript.mac_key).as_deref() == Some(transcript.mac.as_str())
        && seal::valid_agreement_key(&transcript.mac_agree)
}

pub fn acceptable(transcript: &Transcript, invite: &Invite, me: &Identity) -> bool {
    binds_me(transcript, me)
        && transcript.id == invite.id
        && transcript.mac == invite.mac
        && transcript.capability_hash == digest(&invite.capability)
}

pub fn verify(info: &PairInfo, me: &Identity) -> Option<Verified> {
    let text = info.transcript.as_deref()?;
    let transcript = Transcript::decode(text)?;
    let message = device::pair_message(text);
    let trusted = info.active
        && !info.revoked
        && transcript.id == info.id
        && binds_me(&transcript, me)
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
    trusted.then(|| Verified {
        id: info.id.clone(),
        mac: transcript.mac,
        mac_agree: transcript.mac_agree,
    })
}
