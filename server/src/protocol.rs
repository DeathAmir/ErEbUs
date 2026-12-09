pub const NOISE_PATTERN: &str = "Noise_XX_25519_ChaChaPoly_BLAKE2s";
pub const PROTOCOL_NAME: &str = "EREBUS/1";
pub const PROTOCOL_VERSION: u8 = 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum MessageType { Handshake = 1, Data = 2, Keepalive = 3, Close = 4, PathProbe = 5 }

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Backend { Erebus, WireGuard, OpenVpn, IkeV2 }

impl Backend {
    pub fn id(self) -> &'static str {
        match self { Self::Erebus => "erebus", Self::WireGuard => "wireguard", Self::OpenVpn => "openvpn", Self::IkeV2 => "ikev2" }
    }
}
