// Copyright (c) 2016 Tony Kuzub, contributor and maintainer (i@like.audio). Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0). Ward-Beck Systems is a trademark (Ward-Beck.com - Ward-Beck.ca).
//! SNMPv3 (Simple Network Management Protocol version 3) user-based security (RFC 3414, 3826): a password to a
//! localized key, the HMAC (Hash-based Message Authentication Code) digest cut to 96 bits (MD5 (Message Digest 5) or
//! SHA-1 (Secure Hash Algorithm 1)) and AES (Advanced Encryption Standard) 128-bit CFB (Cipher Feedback)
//! privacy. The user gives a name and one password. The same password is used for the digest and for the privacy.
//!
//! Why a separate file: the cryptography is one job, apart from the message layout (pdu.rs). client.rs uses it.

use aes::cipher::{BlockEncrypt, KeyInit};
use hmac::{Hmac, Mac};
use md5::Md5;
use sha1::{Digest, Sha1};

/// The authentication protocol. Why: an agent accepts SHA (Secure Hash Algorithm) or MD5; the session tries both.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthenticationProtocol {
    Md5,
    Sha1,
}

impl AuthenticationProtocol {
    /// Gives "MD5" or "SHA". Why: the face shows the security of a session.
    pub fn name(self) -> &'static str {
        match self {
            AuthenticationProtocol::Md5 => "MD5",
            AuthenticationProtocol::Sha1 => "SHA",
        }
    }
    /// Gives the hash of the parts, one after the other. Why: the key steps use the plain hash.
    fn hash(self, parts: &[&[u8]]) -> Vec<u8> {
        match self {
            AuthenticationProtocol::Md5 => {
                let mut hasher = Md5::new();
                parts.iter().for_each(|part| hasher.update(part));
                hasher.finalize().to_vec()
            }
            AuthenticationProtocol::Sha1 => {
                let mut hasher = Sha1::new();
                parts.iter().for_each(|part| hasher.update(part));
                hasher.finalize().to_vec()
            }
        }
    }
}

/// Gives the localized key (RFC 3414 A.2): the password repeated to 1 megabyte and hashed (`Ku`), then `H(Ku | engineID | Ku)`.
///
/// Why: each v3 agent needs its own key from the user's password.
pub fn localized_key(protocol: AuthenticationProtocol, password: &[u8], engine_id: &[u8]) -> Vec<u8> {
    if password.is_empty() {
        return Vec::new();
    }
    let mut repeated_password = Vec::with_capacity(1_048_576);
    while repeated_password.len() < 1_048_576 {
        let room = 1_048_576 - repeated_password.len();
        repeated_password.extend_from_slice(&password[..password.len().min(room)]);
    }
    let user_key = protocol.hash(&[&repeated_password]);
    protocol.hash(&[&user_key, engine_id, &user_key])
}

/// Gives HMAC-96: the first 12 octets of the HMAC over the whole message (its authentication octets are zero for the
/// HMAC).
///
/// Why: `sign` and `verify` use it.
pub fn digest(protocol: AuthenticationProtocol, key: &[u8], message: &[u8]) -> [u8; 12] {
    let full = match protocol {
        AuthenticationProtocol::Md5 => {
            let mut code = <Hmac<Md5> as Mac>::new_from_slice(key).expect("any key length");
            code.update(message);
            code.finalize().into_bytes().to_vec()
        }
        AuthenticationProtocol::Sha1 => {
            let mut code = <Hmac<Sha1> as Mac>::new_from_slice(key).expect("any key length");
            code.update(message);
            code.finalize().into_bytes().to_vec()
        }
    };
    let mut out = [0u8; 12];
    out.copy_from_slice(&full[..12]);
    out
}

/// Signs a message: its 12 authentication octets at `at` become the digest. Why: each authenticated v3 request needs it.
pub fn sign(protocol: AuthenticationProtocol, key: &[u8], message: &mut [u8], at: usize) {
    message[at..at + 12].fill(0);
    let message_digest = digest(protocol, key, message);
    message[at..at + 12].copy_from_slice(&message_digest);
}

/// True when the digest of a message (its authentication octets at `at`) is correct. Why: a reply with a wrong digest
/// is refused.
pub fn verify(protocol: AuthenticationProtocol, key: &[u8], message: &[u8], at: usize) -> bool {
    let mut zeroed = message.to_vec();
    let got: [u8; 12] = zeroed[at..at + 12].try_into().unwrap_or([0; 12]);
    zeroed[at..at + 12].fill(0);
    digest(protocol, key, &zeroed) == got
}

/// Does AES-128 CFB-128 (RFC 3826): the initialization vector is `boots | time | salt` (the privacy parameters), with the
/// first 16 octets of the key.
///
/// Why: `encrypt` and `decrypt` are the same steps, except for which octets go into the register.
fn cipher_feedback(key: &[u8], boots: u32, time: u32, salt: &[u8; 8], data: &[u8], encrypt: bool) -> Vec<u8> {
    let cipher = aes::Aes128::new_from_slice(&key[..16]).expect("16 octets");
    let mut initialization_vector = [0u8; 16];
    initialization_vector[..4].copy_from_slice(&boots.to_be_bytes());
    initialization_vector[4..8].copy_from_slice(&time.to_be_bytes());
    initialization_vector[8..].copy_from_slice(salt);
    let mut out = Vec::with_capacity(data.len());
    let mut register = initialization_vector;
    for chunk in data.chunks(16) {
        let mut key_stream = aes::Block::from(register);
        cipher.encrypt_block(&mut key_stream);
        let mut next = [0u8; 16];
        for (octet_index, &input_octet) in chunk.iter().enumerate() {
            let output_octet = input_octet ^ key_stream[octet_index];
            out.push(output_octet);
            next[octet_index] = if encrypt { output_octet } else { input_octet };
        }
        register = next;
    }
    out
}

/// Encrypts a scoped PDU (Protocol Data Unit). Why: a v3 request with privacy sends it encrypted.
pub fn encrypt(key: &[u8], boots: u32, time: u32, salt: &[u8; 8], plain: &[u8]) -> Vec<u8> {
    cipher_feedback(key, boots, time, salt, plain, true)
}

/// Decrypts a scoped PDU. Why: a v3 reply with privacy comes encrypted.
pub fn decrypt(key: &[u8], boots: u32, time: u32, salt: &[u8; 8], encrypted: &[u8]) -> Vec<u8> {
    cipher_feedback(key, boots, time, salt, encrypted, false)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Gives the octets as lower-case hexadecimal. Why: the RFC vectors are in hexadecimal.
    fn hexadecimal(octets: &[u8]) -> String {
        octets.iter().map(|octet| format!("{octet:02x}")).collect()
    }

    /// Checks the RFC 3414 A.3.1 / A.3.2 vectors: "maplesyrup", engine 00…02.
    #[test]
    fn rfc3414_keys() {
        let engine = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
        assert_eq!(hexadecimal(&localized_key(AuthenticationProtocol::Md5, b"maplesyrup", &engine)), "526f5eed9fcce26f8964c2930787d82b");
        assert_eq!(hexadecimal(&localized_key(AuthenticationProtocol::Sha1, b"maplesyrup", &engine)), "6695febc9288e36282235fc7151f128497b38f3f");
    }

    /// Checks an AES (Advanced Encryption Standard) round trip, and a signature that fails after a change.
    #[test]
    fn aes_round_trip_and_sign() {
        let key = localized_key(AuthenticationProtocol::Sha1, b"password1", b"\x80\0\x1f\x88\x80engine");
        let salt = [1, 2, 3, 4, 5, 6, 7, 8];
        let text = b"a scoped PDU of 37 bytes, not a block".to_vec();
        let encrypted = encrypt(&key, 5, 600, &salt, &text);
        assert_ne!(encrypted, text);
        assert_eq!(decrypt(&key, 5, 600, &salt, &encrypted), text);
        let mut message = vec![7u8; 60];
        sign(AuthenticationProtocol::Sha1, &key, &mut message, 20);
        assert!(verify(AuthenticationProtocol::Sha1, &key, &message, 20));
        message[0] = 8;
        assert!(!verify(AuthenticationProtocol::Sha1, &key, &message, 20));
    }
}
