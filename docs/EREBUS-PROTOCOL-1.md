# EREBUS/1 Wire Protocol

Status: experimental protocol draft. It is not a production VPN implementation.

## Design goals

- Versioned, length-delimited datagrams.
- Authenticated session establishment using Noise XX.
- Per-session traffic keys and authenticated packet payloads.
- Replay rejection with a 1024-packet receive window.
- UDP transport with a conservative 1200-byte default datagram budget.
- Explicit protocol and backend identifiers.

## Cryptographic suite

Handshake pattern: `Noise_XX_25519_ChaChaPoly_BLAKE2s`.

- Static and ephemeral key agreement: X25519 as defined by Noise.
- Handshake encryption: ChaChaPoly from Noise.
- Handshake hash: BLAKE2s.
- Datagram payload authentication: Noise stateless transport using the negotiated ChaChaPoly cipher.
- Each direction MUST use a different 256-bit traffic key and a different 32-bit nonce prefix.
- A traffic key MUST only be installed after the Noise handshake and peer identity policy have succeeded.
- Peer static keys must be pinned or checked against a trusted enrollment record. A successful unauthenticated XX handshake alone does not establish an authorized identity.
- Traffic keys must be rotated by establishing a new session; never reuse a nonce under the same key.

The current source contains a Noise XX handshake state machine and a datagram codec built on Noise's stateless transport state. The stateless transport mode accepts an explicit packet nonce, so authenticated UDP datagrams can be received out of order while the application replay window rejects duplicates and stale counters. The runtime session manager, peer identity policy, and tunnel adapter are not yet integrated. Do not deploy the current draft as a VPN.

## Datagram layout

All integer fields are unsigned and network byte order.

| Offset | Size | Field |
|---:|---:|---|
| 0 | 4 | Magic: ASCII `ERBS` |
| 4 | 1 | Protocol version: `1` |
| 5 | 1 | Message type |
| 6 | 2 | Flags |
| 8 | 8 | Session ID |
| 16 | 8 | Packet counter |
| 24 | 2 | Plaintext payload length |
| 26 | variable | Ciphertext |
| end - 16 | 16 | Poly1305 authentication tag |

The 26-byte header is duplicated at the beginning of the encrypted plaintext and compared byte-for-byte with the visible routing header after decryption. This authenticates the visible fields without relying on unauthenticated metadata. The encrypted plaintext length must equal 26 plus the declared packet length; the encrypted datagram adds a 16-byte authentication tag. Unknown versions, invalid lengths, wrong session IDs, failed tags, and replayed counters are rejected.

## Message types

| Value | Name | Purpose |
|---:|---|---|
| 1 | HANDSHAKE | Handshake/control messages |
| 2 | DATA | Encapsulated IPv4 or IPv6 packet |
| 3 | KEEPALIVE | Maintain NAT mappings |
| 4 | CLOSE | Close a session |
| 5 | PATH_PROBE | Validate a candidate network path |

## Replay policy

Receivers maintain a 1024-counter sliding window per direction and session. Duplicate and too-old counters are rejected. The receiver must authenticate a datagram before committing its counter to the replay window.

## Packet forwarding requirements

A complete implementation still needs platform TUN/TAP adapters, a client and node service, authenticated peer enrollment, route installation, DNS policy, MTU/fragmentation handling, IPv4/IPv6 forwarding, endpoint roaming, keepalive scheduling, key rotation, firewall/kill-switch behavior, and end-to-end integration tests. The current repository does not yet forward operating-system IP packets.

## Interoperability backends

- `erebus`: native experimental EREBUS/1 implementation.
- `wireguard`: requires an actual WireGuard adapter and valid key/interface configuration.
- `openvpn`: requires OpenVPN process or library integration.
- `ikev2`: requires operating-system IPsec integration.

The configuration catalog lists these backends but does not claim that their adapters are implemented.
