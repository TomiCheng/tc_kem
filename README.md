# tc_kem

A Rust workspace for key encapsulation mechanisms after Bouncy Castle: the
contracts an encapsulator and a decapsulator implement, and ML-KEM (FIPS 203).
Each crate is published separately and keeps its own README and changelog.

[![CI](https://github.com/TomiCheng/tc_kem/actions/workflows/ci.yml/badge.svg)](https://github.com/TomiCheng/tc_kem/actions/workflows/ci.yml)
[![license](https://img.shields.io/badge/license-MIT%2FApache--2.0-blue.svg)](#license)
![rustc](https://img.shields.io/badge/rustc-1.85+-blue.svg)

## Crates

| Crate | Version | Description |
| --- | --- | --- |
| [`tc_kem`](tc_kem) | [![crates.io](https://img.shields.io/crates/v/tc_kem.svg)](https://crates.io/crates/tc_kem) [![docs.rs](https://docs.rs/tc_kem/badge.svg)](https://docs.rs/tc_kem) | The `KemEncapsulator`, `KemDecapsulator` and `KemInit` contracts, the Rust form of Bouncy Castle's `IKemEncapsulator` and `IKemDecapsulator`. `no_std`, no allocator, no dependencies, no `unsafe`. The traits make no timing promise; each implementation states its own. |
| [`tc_ml_kem`](tc_ml_kem) | [![crates.io](https://img.shields.io/crates/v/tc_ml_kem.svg)](https://crates.io/crates/tc_ml_kem) [![docs.rs](https://docs.rs/tc_ml_kem/badge.svg)](https://docs.rs/tc_ml_kem) | ML-KEM (FIPS 203) after Bouncy Castle: the three parameter sets, the keys, key pair generation, and the encapsulator and decapsulator. Software only, `no_std` with `alloc`, no `unsafe`. Constant time in the secrets; the checks of public keys and the sampling of the public matrix are variable time. |

## Requirements

Rust 1.85 or later, edition 2024. Every crate builds without `std`. `tc_kem`
needs no allocator; `tc_ml_kem` always uses `alloc`.

Besides `tc_*` crates, the libraries depend only on `rand_core`, which builds
on 1.85. Dev-dependencies used only by tests are exempt. The workspace lock
tracks the latest dependency releases, so CI on stable tests what a user on a
current toolchain resolves.

## Workspace checks

```text
cargo test --locked
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo doc --locked --no-deps
```

CI additionally runs these on Linux x64, i686 and ARM64, macOS ARM64, and
Windows x64, checks the `wasm32-unknown-unknown` and `aarch64-unknown-none`
targets and each crate's dependency set on each target, checks the build on
Rust 1.85.0, and verifies the package archives. See
[.github/workflows/ci.yml](.github/workflows/ci.yml).

Before a release, check each archive and run publication validation from a
committed checkout:

```text
cargo package -p <crate> --list --locked
cargo publish -p <crate> --dry-run --locked
```

Publish `tc_kem` first, then `tc_ml_kem`. The archive must include both
license texts, the crate README, the changelog, the source, the integration
tests with their data, and no `target/` or other build artifacts.

## License

Licensed under either the [MIT license](LICENSE-MIT) or the
[Apache License, Version 2.0](LICENSE-APACHE), at your option.
