use crate::handshake::NoiseHandshake;
use snow::StatelessTransportState;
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

pub struct SessionCipher { transport: StatelessTransportState, session_id: u64 }

impl SessionCipher {
    pub fn new(transport: StatelessTransportState, session_id: u64) -> Self {
        Self { transport, session_id }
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
        let mut plaintext = Vec::with_capacity(HEADER_LEN + packet.len());
        plaintext.extend_from_slice(&header);
        plaintext.extend_from_slice(packet);
        let mut encrypted = vec![0u8; plaintext.len() + TAG_LEN];
        let written = self.transport.write_message(counter, &plaintext, &mut encrypted).map_err(|_| WireError::Authentication)?;
        encrypted.truncate(written);
        let mut frame = Vec::with_capacity(HEADER_LEN + encrypted.len());
        frame.extend_from_slice(&header);
        frame.extend_from_slice(&encrypted);
        Ok(frame)
    }

    pub fn open(&self, frame: &[u8], replay: &mut ReplayWindow) -> Result<(u8, u16, u64, Vec<u8>), WireError> {
        if frame.len() < HEADER_LEN * 2 + TAG_LEN { return Err(WireError::TooShort); }
        if frame[..4] != MAGIC[..] { return Err(WireError::BadMagic); }
        if frame[4] != VERSION { return Err(WireError::BadVersion); }
        let length = u16::from_be_bytes([frame[24], frame[25]]) as usize;
        if frame.len() != HEADER_LEN * 2 + length + TAG_LEN { return Err(WireError::BadLength); }
        let session = u64::from_be_bytes(frame[8..16].try_into().map_err(|_| WireError::TooShort)?);
        if session != self.session_id { return Err(WireError::Authentication); }
        let counter = u64::from_be_bytes(frame[16..24].try_into().map_err(|_| WireError::TooShort)?);
        let mut plaintext = vec![0u8; HEADER_LEN + length];
        let written = self.transport.read_message(counter, &frame[HEADER_LEN..], &mut plaintext).map_err(|_| WireError::Authentication)?;
        if written != HEADER_LEN + length || plaintext[..HEADER_LEN] != frame[..HEADER_LEN] { return Err(WireError::Authentication); }
        replay.accept(counter)?;
        let kind = frame[5];
        let flags = u16::from_be_bytes([frame[6], frame[7]]);
        Ok((kind, flags, counter, plaintext[HEADER_LEN..].to_vec()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use snow::Builder;

    fn transport_pair() -> (StatelessTransportState, StatelessTransportState) {
        let initiator_keys = Builder::new(crate::handshake::PATTERN.parse().unwrap()).generate_keypair().unwrap();
        let responder_keys = Builder::new(crate::handshake::PATTERN.parse().unwrap()).generate_keypair().unwrap();
        let mut initiator = NoiseHandshake::initiator(&initiator_keys.private).unwrap();
        let mut responder = NoiseHandshake::responder(&responder_keys.private).unwrap();
        let mut first = [0u8; 256];
        let mut second = [0u8; 256];
        let mut third = [0u8; 256];
        let mut scratch = [0u8; 256];
        let n1 = initiator.write_message(b"", &mut first).unwrap();
        responder.read_message(&first[..n1], &mut scratch).unwrap();
        let n2 = responder.write_message(b"", &mut second).unwrap();
        initiator.read_message(&second[..n2], &mut scratch).unwrap();
        let n3 = initiator.write_message(b"", &mut third).unwrap();
        responder.read_message(&third[..n3], &mut scratch).unwrap();
        (initiator.into_stateless_transport().unwrap(), responder.into_stateless_transport().unwrap())
    }

    #[test]
    fn udp_frames_can_arrive_out_of_order() {
        let (tx_state, rx_state) = transport_pair();
        let tx = SessionCipher::new(tx_state, 101);
        let rx = SessionCipher::new(rx_state, 101);
        let first = tx.seal(2, 0, 10, b"first").unwrap();
        let second = tx.seal(2, 0, 11, b"second").unwrap();
        let mut replay = ReplayWindow::new();
        assert_eq!(rx.open(&second, &mut replay).unwrap().3, b"second".to_vec());
        assert_eq!(rx.open(&first, &mut replay).unwrap().3, b"first".to_vec());
    }

    #[test]
    fn encrypted_frame_round_trip_and_replay_rejection() {
        let (tx_state, rx_state) = transport_pair();
        let tx = SessionCipher::new(tx_state, 99);
        let rx = SessionCipher::new(rx_state, 99);
        let frame = tx.seal(1, 0, 5, b"ip packet").unwrap();
        let mut replay = ReplayWindow::new();
        let opened = rx.open(&frame, &mut replay).unwrap();
        assert_eq!(opened, (1, 0, 5, b"ip packet".to_vec()));
        assert_eq!(rx.open(&frame, &mut replay), Err(WireError::Replay));
        let mut altered = frame.clone();
        altered[HEADER_LEN] ^= 0x40;
        let mut fresh_replay = ReplayWindow::new();
        assert_eq!(rx.open(&altered, &mut fresh_replay), Err(WireError::Authentication));
    }
}
