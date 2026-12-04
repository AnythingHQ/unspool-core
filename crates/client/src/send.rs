use std::{
    collections::HashSet,
    fs::File,
    io::{BufReader, Read, Seek, SeekFrom},
    sync::Arc,
    time::Duration,
};

use hkdf::Hkdf;
use reqwest::Method;
use sha2::{Digest, Sha256};
use unspool_proto::seal::{self, Random};

use crate::{
    Error, UploadProgress,
    http::{Body, Http},
};

fn take<const N: usize>(okm: &[u8], from: usize) -> [u8; N] {
    okm[from..from + N].try_into().expect("slice length is N")
}

pub fn randoms(agree: &[u8; 32], id: &str) -> Random {
    let mut okm = [0u8; 112];
    Hkdf::<Sha256>::new(None, agree)
        .expand(format!("unspool sender v1\n{id}").as_bytes(), &mut okm)
        .expect("112 bytes is a valid output length");
    Random {
        file_key: take(&okm, 0),
        eph_secret: take(&okm, 32),
        wrap_nonce: take(&okm, 64),
        manifest_nonce: take(&okm, 88),
    }
}

pub fn hash_file(path: &str) -> Result<(u64, String), Error> {
    let mut file = BufReader::with_capacity(1 << 16, File::open(path)?);
    let mut hasher = Sha256::new();
    let mut size = 0u64;
    let mut buffer = [0u8; 1 << 16];
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
        size += read as u64;
    }
    Ok((size, hex::encode(hasher.finalize())))
}

fn plain_len(size: u64, chunks: u32, index: u32) -> usize {
    if index + 1 < chunks {
        seal::CHUNK
    } else {
        (size - u64::from(chunks - 1) * seal::CHUNK as u64) as usize
    }
}

pub fn retryable(error: &Error) -> bool {
    matches!(
        error,
        Error::Network { .. }
            | Error::Status {
                code: 429 | 500..=599
            }
    )
}

pub fn put(http: &Http, id: &str, index: u32, sealed: &[u8]) -> Result<(), Error> {
    let mut delay = Duration::from_millis(500);
    for attempt in 0..4 {
        match http.call(
            Method::PUT,
            &format!("/v1/transfers/{id}/chunks/{index}"),
            Body::Octets(sealed.to_vec()),
            None,
        ) {
            Ok(_) => return Ok(()),
            Err(error) if attempt < 3 && retryable(&error) => {
                std::thread::sleep(delay);
                delay *= 2;
            }
            Err(error) => return Err(error),
        }
    }
    Err(Error::invalid("unreachable"))
}

pub struct Upload<'a> {
    pub id: &'a str,
    pub key: &'a [u8; 32],
    pub path: &'a str,
    pub size: u64,
    pub chunks: u32,
    pub stored: &'a HashSet<u32>,
    pub progress: &'a Option<Arc<dyn UploadProgress>>,
}

impl Upload<'_> {
    pub fn run(&self, mut send: impl FnMut(u32, &[u8]) -> Result<(), Error>) -> Result<(), Error> {
        let mut file = File::open(self.path)?;
        if file.metadata()?.len() != self.size {
            return Err(Error::invalid("the file changed while it was being sent"));
        }
        let mut sent = 0u64;
        for index in 0..self.chunks {
            let length = plain_len(self.size, self.chunks, index);
            if !self.stored.contains(&index) {
                let mut plain = vec![0u8; length];
                file.seek(SeekFrom::Start(u64::from(index) * seal::CHUNK as u64))?;
                file.read_exact(&mut plain)?;
                let sealed = seal::seal_chunk(self.key, self.id, index, self.chunks, &plain)
                    .ok_or_else(|| Error::invalid("cannot seal a chunk"))?;
                send(index, &sealed)?;
            }
            sent += length as u64;
            if let Some(progress) = self.progress
                && !progress.update(sent, self.size)
            {
                return Err(Error::Cancelled);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn randomness_is_deterministic_per_transfer_and_independent_across_them() {
        let a = randoms(&[1; 32], "aa");
        let again = randoms(&[1; 32], "aa");
        assert_eq!(a.file_key, again.file_key);
        assert_eq!(a.eph_secret, again.eph_secret);
        let other_id = randoms(&[1; 32], "bb");
        let other_key = randoms(&[2; 32], "aa");
        for other in [other_id, other_key] {
            assert_ne!(a.file_key, other.file_key);
            assert_ne!(a.eph_secret, other.eph_secret);
            assert_ne!(a.wrap_nonce, other.wrap_nonce);
            assert_ne!(a.manifest_nonce, other.manifest_nonce);
        }
        assert_ne!(a.file_key, a.eph_secret);
    }

    #[test]
    fn plaintext_lengths_follow_the_layout() {
        let chunk = seal::CHUNK as u64;
        assert_eq!(plain_len(0, 1, 0), 0);
        assert_eq!(plain_len(5, 1, 0), 5);
        assert_eq!(plain_len(chunk, 1, 0), seal::CHUNK);
        assert_eq!(plain_len(chunk + 7, 2, 0), seal::CHUNK);
        assert_eq!(plain_len(chunk + 7, 2, 1), 7);
        assert_eq!(plain_len(2 * chunk, 2, 1), seal::CHUNK);
    }
}
