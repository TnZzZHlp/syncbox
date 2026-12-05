use std::io;

use chacha20poly1305::{
    ChaCha20Poly1305, KeyInit as _, Nonce, Tag,
    aead::{AeadInOut as _, inout::InOutBuf},
};
use zeroize::Zeroizing;

mod recv;
mod send;

pub(super) use recv::PqRecvStream;
pub(super) use send::PqSendStream;

const MAX_RECORD_PLAINTEXT: usize = 64 * 1024;
const HEADER_LEN: usize = 3;
const TAG_LEN: usize = 16;
const DATA: u8 = 0;
const FINAL: u8 = 1;
const SEQ_LIMIT: u64 = u64::MAX - 1;

type Header = [u8; HEADER_LEN];

#[derive(Clone, Copy)]
#[repr(u8)]
pub(super) enum Direction {
    ClientToServer = 0,
    ServerToClient = 1,
}

pub(super) struct RecordCipher {
    cipher: ChaCha20Poly1305,
    salt: Zeroizing<[u8; 4]>,
    direction: Direction,
    seq: u64,
}

impl RecordCipher {
    pub(super) fn new(material: &[u8; 36], direction: Direction) -> Self {
        let (key, salt) = material
            .split_first_chunk::<32>()
            .expect("32-byte session key");
        Self {
            cipher: ChaCha20Poly1305::new(key.into()),
            salt: Zeroizing::new(salt.try_into().expect("four-byte nonce salt")),
            direction,
            seq: 0,
        }
    }

    fn seal(&mut self, header: Header, body: InOutBuf<'_, '_, u8>) -> io::Result<Tag> {
        self.check_sequence(header[0])?;
        let (nonce, aad) = self.parameters(header);
        let tag = self
            .cipher
            .encrypt_inout_detached(&nonce, &aad, body)
            .map_err(|_| invalid("unable to encrypt sync record"))?;
        self.seq += 1;
        Ok(tag)
    }

    fn open(&mut self, header: Header, body: &mut [u8]) -> io::Result<()> {
        self.check_sequence(header[0])?;
        let (nonce, aad) = self.parameters(header);
        let (ciphertext, tag) = body.split_at_mut(body.len() - TAG_LEN);
        let tag: &Tag = (&*tag).try_into().expect("16-byte record tag");
        self.cipher
            .decrypt_inout_detached(&nonce, &aad, ciphertext.into(), tag)
            .map_err(|_| invalid("sync record authentication failed"))?;
        self.seq += 1;
        Ok(())
    }

    fn check_sequence(&self, flag: u8) -> io::Result<()> {
        if self.seq >= SEQ_LIMIT || (self.seq == SEQ_LIMIT - 1 && flag == DATA) {
            return Err(invalid("sync record sequence exhausted"));
        }
        Ok(())
    }

    fn parameters(&self, header: Header) -> (Nonce, [u8; 12]) {
        let seq = self.seq.to_be_bytes();
        let mut nonce = Nonce::default();
        nonce[..4].copy_from_slice(self.salt.as_ref());
        nonce[4..].copy_from_slice(&seq);
        let mut aad = [0; 12];
        aad[0] = self.direction as u8;
        aad[1..4].copy_from_slice(&header);
        aad[4..].copy_from_slice(&seq);
        (nonce, aad)
    }
}

fn plaintext_len([flag, hi, lo]: Header) -> io::Result<usize> {
    match (flag, u16::from_be_bytes([hi, lo])) {
        (DATA, 0) => Ok(MAX_RECORD_PLAINTEXT),
        (DATA, len) => Ok(usize::from(len)),
        (FINAL, 0) => Ok(0),
        _ => Err(invalid("invalid sync record header")),
    }
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(test)]
mod tests;
