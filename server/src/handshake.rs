use snow::{Builder, HandshakeState, StatelessTransportState};

pub const PATTERN: &str = "Noise_XX_25519_ChaChaPoly_BLAKE2s";

pub struct NoiseHandshake {
    state: HandshakeState,
}

impl NoiseHandshake {
    pub fn initiator(static_private_key: &[u8]) -> Result<Self, snow::Error> {
        let params = PATTERN.parse().expect("valid Noise protocol name");
        let builder = Builder::new(params).local_private_key(static_private_key)?;
        let state = builder.build_initiator()?;
        Ok(Self { state })
    }

    pub fn responder(static_private_key: &[u8]) -> Result<Self, snow::Error> {
        let params = PATTERN.parse().expect("valid Noise protocol name");
        let builder = Builder::new(params).local_private_key(static_private_key)?;
        let state = builder.build_responder()?;
        Ok(Self { state })
    }

    pub fn write_message(&mut self, payload: &[u8], output: &mut [u8]) -> Result<usize, snow::Error> {
        self.state.write_message(payload, output)
    }

    pub fn read_message(&mut self, message: &[u8], output: &mut [u8]) -> Result<usize, snow::Error> {
        self.state.read_message(message, output)
    }

    pub fn is_finished(&self) -> bool { self.state.is_handshake_finished() }

    pub fn remote_static(&self) -> Option<&[u8]> { self.state.get_remote_static() }

    pub fn into_stateless_transport(self) -> Result<StatelessTransportState, snow::Error> {
        StatelessTransportState::try_from(self.state)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn noise_xx_handshake_establishes_transport() {
        let initiator_keys = Builder::new(PATTERN.parse().unwrap()).generate_keypair().unwrap();
        let responder_keys = Builder::new(PATTERN.parse().unwrap()).generate_keypair().unwrap();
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
        assert!(initiator.is_finished());
        assert!(responder.is_finished());
        let tx = initiator.into_stateless_transport().unwrap();
        let rx = responder.into_stateless_transport().unwrap();
        let mut encrypted = [0u8; 128];
        let mut decrypted = [0u8; 128];
        let size = tx.write_message(0, b"erebus test", &mut encrypted).unwrap();
        let plain = rx.read_message(0, &encrypted[..size], &mut decrypted).unwrap();
        assert_eq!(&decrypted[..plain], b"erebus test");
    }
}
