# EREBUS

EREBUS is a local-first VPN project with a C++17 terminal launcher and a Rust control service.

## Current implementation

- C++17 terminal launcher with `webui`, `status`, `help`, and `exit`.
- Rust/Axum local control service bound to `127.0.0.1:8787`.
- First-run administrator setup and Argon2id password hashing.
- Local HTML/CSS/JavaScript dashboard; no CDN or remote UI dependencies.
- Twenty interface languages with RTL/LTR switching.
- Bundled local Vazirmatn regular and bold font assets under the SIL Open Font License.
- Protocol catalog for EREBUS/1, WireGuard, OpenVPN, and IKEv2/IPsec.
- Experimental EREBUS/1 packet header, ChaCha20-Poly1305 datagram codec, and replay-window tests.
- Noise XX handshake state machine using X25519, ChaChaPoly, and BLAKE2s.

## Important status

**EREBUS is not yet a working VPN.** The current repository does not create a TUN/Wintun interface and does not forward operating-system IP packets. The Noise handshake, packet codec, and UI are foundations only. The handshake-to-traffic-key provisioning, peer identity enrollment, client/node services, platform tunnel adapters, routing, DNS, MTU handling, and end-to-end packet forwarding remain to be implemented and tested.

The WireGuard, OpenVPN, and IKEv2 entries are adapter slots in the protocol catalog, not working integrations yet. Selecting or displaying them does not create a tunnel.

See [EREBUS/1 protocol draft](docs/EREBUS-PROTOCOL-1.md).

## Verification

GitHub Actions runs Rust unit tests for the packet codec and Noise handshake before building the C++ launcher and Rust service on Linux and Windows.

## Build

Requirements: CMake 3.20+, a C++17 compiler, and stable Rust/Cargo.

    cmake -S . -B build
    cmake --build build --config Release

CMake builds the Rust service and copies the daemon beside the C++ launcher when Cargo is available.

Run `erebus` (or `erebus.exe`) and enter:

    webui

The browser opens `http://127.0.0.1:8787`. On first launch, create an administrator username and password (minimum 12 characters).

## Local files

- `config/protocols.json`: local protocol catalog and EREBUS defaults.
- `server/web/index.html`: local dashboard shell.
- `server/web/assets/`: local CSS, JavaScript, translations, and fonts.
- `data/admin.json`: local administrator username and Argon2id hash.

The dashboard works without an internet connection after the executable is built. Keep the data directory private.

## Languages

English, Persian, German, Arabic, Spanish, French, Portuguese, Russian, Turkish, Chinese (Simplified), Japanese, Korean, Hindi, Urdu, Bengali, Indonesian, Italian, Dutch, Polish, and Ukrainian.

## Security boundary

The web panel listens on loopback only and is not intended to be exposed to the public internet. Do not port-forward it. Session state is currently in memory and expires after 12 hours or when the service restarts. Production deployment still needs origin/host validation, rate limiting, audit logging, persistent key management, secure peer enrollment, and an external security review.
