// Copyright (c) 2016 Tony Kuzub, contributor and maintainer (i@like.audio). Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0). Ward-Beck Systems is a trademark (Ward-Beck.com - Ward-Beck.ca).
//! SNMPv3 user-based security (RFC 3414, 3826): a password to a localized key, the HMAC-96 digest (MD5 or SHA-1)
//! and AES-128 CFB privacy. The user gives a name and one password. The same password is used for the digest and
//! for the privacy.
//!
//! Why a separate file: the cryptography is one job, apart from the message layout (pdu.rs). client.rs uses it.

use aes::cipher::{BlockEncrypt, KeyInit};
use hmac::{Hmac, Mac};
use md5::Md5;
use sha1::{Digest, Sha1};

/// The authentication protocol. Why: an agent accepts SHA or MD5; the session tries both.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Auth {
    Md5,
    Sha1,
}

impl Auth {
    /// Gives "MD5" or "SHA". Why: the face shows the security of a session.
    pub fn name(self) -> &'static str {
        match self {
            Auth::Md5 => "MD5",
            Auth::Sha1 => "SHA",
        }
    }
    /// Gives the hash of the parts, one after the other. Why: the key steps use the plain hash.
    fn hash(self, parts: &[&[u8]]) -> Vec<u8> {
        match self {
            Auth::Md5 => {
                let mut h = Md5::new();
                parts.iter().for_each(|p| h.update(p));
                h.finalize().to_vec()
            }
            Auth::Sha1 => {
                let mut h = Sha1::new();
                parts.iter().for_each(|p| h.update(p));
                h.finalize().to_vec()
            }
        }
    }
}

/// Gives the localized key (RFC 3414 A.2): the password repeated to 1 MB and hashed (Ku), then H(Ku | engineID | Ku).
///
/// Why: each v3 agent needs its own key from the user's password.
pub fn localized_key(auth: Auth, password: &[u8], engine_id: &[u8]) -> Vec<u8> {
    if password.is_empty() {
        return Vec::new();
    }
    let mut buf = Vec::with_capacity(1_048_576);
    while buf.len() < 1_048_576 {
        let room = 1_048_576 - buf.len();
        buf.extend_from_slice(&password[..password.len().min(room)]);
    }
    let ku = auth.hash(&[&buf]);
    auth.hash(&[&ku, engine_id, &ku])
}

/// Gives HMAC-96: the first 12 octets of the HMAC over the whole message (its auth octets are zero for the HMAC).
///
/// Why: `sign` and `verify` use it.
pub fn digest(auth: Auth, key: &[u8], msg: &[u8]) -> [u8; 12] {
    let full = match auth {
        Auth::Md5 => {
            let mut m = <Hmac<Md5> as Mac>::new_from_slice(key).expect("any key length");
            m.update(msg);
            m.finalize().into_bytes().to_vec()
        }
        Auth::Sha1 => {
            let mut m = <Hmac<Sha1> as Mac>::new_from_slice(key).expect("any key length");
            m.update(msg);
            m.finalize().into_bytes().to_vec()
        }
    };
    let mut out = [0u8; 12];
    out.copy_from_slice(&full[..12]);
    out
}

/// Signs a message: its 12 auth octets at `at` become the digest. Why: each authenticated v3 request needs it.
pub fn sign(auth: Auth, key: &[u8], msg: &mut [u8], at: usize) {
    msg[at..at + 12].fill(0);
    let d = digest(auth, key, msg);
    msg[at..at + 12].copy_from_slice(&d);
}

/// True when the digest of a message (its auth octets at `at`) is correct. Why: a reply with a wrong digest is refused.
pub fn verify(auth: Auth, key: &[u8], msg: &[u8], at: usize) -> bool {
    let mut m = msg.to_vec();
    let got: [u8; 12] = m[at..at + 12].try_into().unwrap_or([0; 12]);
    m[at..at + 12].fill(0);
    digest(auth, key, &m) == got
}

/// Does AES-128 CFB-128 (RFC 3826): IV = boots | time | salt (the privacy parameters), with the first 16 octets of the key.
///
/// Why: `encrypt` and `decrypt` are the same steps, except for which octets go into the register.
fn cfb(key: &[u8], boots: u32, time: u32, salt: &[u8; 8], data: &[u8], encrypt: bool) -> Vec<u8> {
    let cipher = aes::Aes128::new_from_slice(&key[..16]).expect("16 octets");
    let mut iv = [0u8; 16];
    iv[..4].copy_from_slice(&boots.to_be_bytes());
    iv[4..8].copy_from_slice(&time.to_be_bytes());
    iv[8..].copy_from_slice(salt);
    let mut out = Vec::with_capacity(data.len());
    let mut reg = iv;
    for chunk in data.chunks(16) {
        let mut ks = aes::Block::from(reg);
        cipher.encrypt_block(&mut ks);
        let mut next = [0u8; 16];
        for (i, &b) in chunk.iter().enumerate() {
            let c = b ^ ks[i];
            out.push(c);
            next[i] = if encrypt { c } else { b };
        }
        reg = next;
    }
    out
}

/// Encrypts a scoped PDU. Why: a v3 request with privacy sends it encrypted.
pub fn encrypt(key: &[u8], boots: u32, time: u32, salt: &[u8; 8], plain: &[u8]) -> Vec<u8> {
    cfb(key, boots, time, salt, plain, true)
}

/// Decrypts a scoped PDU. Why: a v3 reply with privacy comes encrypted.
pub fn decrypt(key: &[u8], boots: u32, time: u32, salt: &[u8; 8], enc: &[u8]) -> Vec<u8> {
    cfb(key, boots, time, salt, enc, false)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Gives the octets as lower-case hex. Why: the RFC vectors are in hex.
    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    /// Checks the RFC 3414 A.3.1 / A.3.2 vectors: "maplesyrup", engine 00…02.
    #[test]
    fn rfc3414_keys() {
        let engine = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
        assert_eq!(hex(&localized_key(Auth::Md5, b"maplesyrup", &engine)), "526f5eed9fcce26f8964c2930787d82b");
        assert_eq!(hex(&localized_key(Auth::Sha1, b"maplesyrup", &engine)), "6695febc9288e36282235fc7151f128497b38f3f");
    }

    /// Checks an AES round trip, and a signature that fails after a change.
    #[test]
    fn aes_round_trip_and_sign() {
        let key = localized_key(Auth::Sha1, b"password1", b"\x80\0\x1f\x88\x80engine");
        let salt = [1, 2, 3, 4, 5, 6, 7, 8];
        let text = b"a scoped PDU of 37 bytes, not a block".to_vec();
        let enc = encrypt(&key, 5, 600, &salt, &text);
        assert_ne!(enc, text);
        assert_eq!(decrypt(&key, 5, 600, &salt, &enc), text);
        let mut msg = vec![7u8; 60];
        sign(Auth::Sha1, &key, &mut msg, 20);
        assert!(verify(Auth::Sha1, &key, &msg, 20));
        msg[0] = 8;
        assert!(!verify(Auth::Sha1, &key, &msg, 20));
    }
}
