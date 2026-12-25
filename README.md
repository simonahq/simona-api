<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/banner-dark.png">
    <source media="(prefers-color-scheme: light)" srcset="assets/banner-light.png">
    <img alt="Simona API" src="assets/banner-dark.png" height="72">
  </picture>

  <p>Shared protocol, role hierarchy, HTTP client, and runtime hardening crates for Simona services and desktop clients.</p>
</div>

## Overview

- **Closed role hierarchy**: `Role` (`Cue < Act < Encore < Curtain`) exported as a single source of truth for servers, panels, and clients.
- **Typed protocol & validation**: shared request/response DTOs, strict identifier/path/semver validators, and unit manifest schemas.
- **Persistent HTTP client** (`client` feature): keep-alive `ureq` + `rustls` transport, streaming chunked downloads, and strict origin/TLS validation.
- **Runtime hardening** (`loader-protection`): compile-time per-callsite string obfuscation (`obf!`, `obf_guard!`) with volatile zeroization, zero-dependency SHA-256 self-integrity checks, and Linux/Windows anti-debug process hardening.

## Usage

Add as a Cargo git dependency:

```toml
[dependencies]
loader-api = { git = "https://github.com/simonahq/simona-api.git", branch = "main", features = ["client"] }
```

Override the default compiled server origin at build time without modifying source files:

```sh
SIMONA_SERVER_URL=https://api.example.com cargo build --release
```

## Test

```sh
cargo test --all-features
```
