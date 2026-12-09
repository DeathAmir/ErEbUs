use chacha20poly1305::{aead::{Aead, KeyInit, Payload}, ChaCha20Poly1305, Nonce};
use std::collections::BTreeSet;

pub const MAGIC: [u8; 4] = *b"ERBS";
pub const VERSION: u8 = 1;
pub const HEADER_LEN: usize = 26;
pub const TAG_LEN: usize = 16;
pub const MAX_PACKET: usize = 65465;
const REPLAY_WINDOW: u64 = 1024;

#[derive(Debug, PartialEq, Eq)]
pub enum WireError { TooShort, BadMagic, BadVersion, BadLength, Replay, Authentication }

pub struct ReplayWindow { highest: Option<u64>, seen: BTreeSet<u64> }

impl ReplayWindow {
    pub fn new() -> Self { Self { highest: None, seen: BTreeSet::new() } }
    pub fn accept(&mut self, counter: u64) -> Result<(), WireError> {
        if let Some(highest) = self.highest {
            if counter.saturating_add(REPLAY_WINDOW) <= highest || self.seen.contains(&counter) { return Err(WireError::Replay); }
        }
        self.highest = Some(self.highest.map_or(counter, |v| v.max(counter)));
        self.seen.insert(counter);
        if let Some(highest) = self.highest { self.seen.retain(|v| v.saturating_add(REPLAY_WINDOW) > highest); }
        Ok(())
    }
}

pub struct SessionCipher { cipher: ChaCha20Poly1305, session_id: u64, nonce_prefix: [u8; 4] }

impl SessionCipher {
    pub fn new(key: [u8; 32], session_id: u64, nonce_prefix: [u8; 4]) -> Self {
        Self { cipher: ChaCha20Poly1305::new_from_slice(&key).expect("ChaCha20-Poly1305 requires a 32-byte key"), session_id, nonce_prefix }
    }

    fn header(&self, kind: u8, flags: u16, counter: u64, length: u16) -> [u8; HEADER_LEN] {
        let mut h = [0u8; HEADER_LEN];
        h[0..4].copy_from_slice(&MAGIC);
        h[4] = VERSION;
        h[5] = kind;
        h[6..8].copy_from_slice(&flags.to_be_bytes());
        h[8..16].copy_from_slice(&self.session_id.to_be_bytes());
        h[16..24].copy_from_slice(&counter.to_be_bytes());
        h[24..26].copy_from_slice(&length.to_be_bytes());
        h
    }

    pub fn seal(&self, kind: u8, flags: u16, counter: u64, packet: &[u8]) -> Result<Vec<u8>, WireError> {
        if packet.len() > MAX_PACKET || packet.len() > u16::MAX as usize { return Err(WireError::BadLength); }
        let header = self.header(kind, flags, counter, packet.len() as u16);
        let mut nonce_bytes = [0u8; 12];
        nonce_bytes[..4].copy_from_slice(&self.nonce_prefix);
        nonce_bytes[4..].copy_from_slice(&counter.to_be_bytes());
        let encrypted = self.cipher.encrypt(Nonce::from_slice(&nonce_bytes), Payload { msg: packet, aad: &header }).map_err(|_| WireError::Authentication)?;
        let mut out = Vec::with_capacity(HEADER_LEN + encrypted.len());
        out.extend_from_slice(&header);
        out.extend_from_slice(&encrypted);
        Ok(out)
    }

    pub fn open(&self, frame: &[u8], replay: &mut ReplayWindow) -> Result<(u8, u16, u64, Vec<u8>), WireError> {
        if frame.len() < HEADER_LEN + TAG_LEN { return Err(WireError::TooShort); }
        if frame[..4] != MAGIC[..] { return Err(WireError::BadMagic); }
        if frame[4] != VERSION { return Err(WireError::BadVersion); }
        let length = u16::from_be_bytes([frame[24], frame[25]]) as usize;
        if frame.len() != HEADER_LEN + length + TAG_LEN { return Err(WireError::BadLength); }
        let session = u64::from_be_bytes(frame[8..16].try_into().map_err(|_| WireError::TooShort)?);
        if session != self.session_id { return Err(WireError::Authentication); }
        let counter = u64::from_be_bytes(frame[16..24].try_into().map_err(|_| WireError::TooShort)?);
        let mut nonce_bytes = [0u8; 12];
        nonce_bytes[..4].copy_from_slice(&self.nonce_prefix);
        nonce_bytes[4..].copy_from_slice(&counter.to_be_bytes());
        let plain = self.cipher.decrypt(Nonce::from_slice(&nonce_bytes), Payload { msg: &frame[HEADER_LEN..], aad: &frame[..HEADER_LEN] }).map_err(|_| WireError::Authentication)?;
        replay.accept(counter)?;
        let kind = frame[5];
        let flags = u16::from_be_bytes([frame[6], frame[7]]);
        Ok((kind, flags, counter, plain))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn encrypted_frame_round_trip_and_replay_rejection() {
        let key = [7u8; 32];
        let tx = SessionCipher::new(key, 99, [1,2,3,4]);
        let rx = SessionCipher::new(key, 99, [1,2,3,4]);
        let frame = tx.seal(1, 0, 5, b"ip packet").unwrap();
        let mut replay = ReplayWindow::new();
        let opened = rx.open(&frame, &mut replay).unwrap();
        assert_eq!(opened, (1, 0, 5, b"ip packet".to_vec()));
        assert_eq!(rx.open(&frame, &mut replay), Err(WireError::Replay));\n        let mut altered = frame.clone();\n        altered[HEADER_LEN] ^= 0x40;\n        let mut fresh_replay = ReplayWindow::new();\n        assert_eq!(rx.open(&altered, &mut fresh_replay), Err(WireError::Authentication));
    }
}
