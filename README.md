# EREBUS

EREBUS is a local-first VPN project with a mixed C++ and Rust architecture.

## Current foundation

- C++17 terminal launcher (erebus) with a webui command.
- Rust/Axum control service (erebusd) bound only to 127.0.0.1:8787.
- First-run administrator setup in the browser.
- Passwords are stored as Argon2 password hashes, never plaintext.
- Random in-memory admin sessions with HttpOnly and SameSite=Strict cookies.
- Minimal HTML/CSS/JavaScript administration interface.

The VPN packet data plane is NOT implemented yet. This repository currently provides the management foundation, not a working VPN tunnel. The next milestone is a documented packet format and handshake built on established cryptographic primitives; do not invent cryptographic algorithms.

## Build

Requirements: CMake 3.20+, a C++17 compiler, and stable Rust/Cargo.

Build the Rust control service:

    cd server
    cargo build --release

Build the C++ console:

    cmake -S . -B build
    cmake --build build --config Release

Place the Rust executable beside the C++ launcher:

- Windows: server/target/release/erebusd.exe beside erebus.exe
- Linux: server/target/release/erebusd beside erebus

Then run the launcher and enter:

    webui

Your browser opens http://127.0.0.1:8787. On first launch, create an administrator username and password (minimum 12 characters).

## Local data

The Rust service creates data/admin.json in its working directory. It contains the administrator username and Argon2 password hash. Keep this directory private.

## Security boundary

The web panel listens on loopback only and is not intended to be exposed to the public internet. Do not port-forward it. Session state is currently in memory and expires after 12 hours or when the service restarts. Production deployment still needs origin/host validation, rate limiting, audit logging, secret rotation, and an external security review.

## Planned components

- erebus: C++ terminal and process controller
- erebusd: Rust control plane and future tunnel supervisor
- protocol: versioned EREBUS wire protocol specification
- client / node: tunnel endpoints
- web: local administration UI
