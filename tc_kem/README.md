# tc_kem

[![crates.io](https://img.shields.io/crates/v/tc_kem.svg)](https://crates.io/crates/tc_kem)
[![docs.rs](https://docs.rs/tc_kem/badge.svg)](https://docs.rs/tc_kem)
[![CI](https://github.com/TomiCheng/tc_kem/actions/workflows/ci.yml/badge.svg)](https://github.com/TomiCheng/tc_kem/actions/workflows/ci.yml)
[![license](https://img.shields.io/badge/license-MIT%2FApache--2.0-blue.svg)](#license)
![rustc](https://img.shields.io/badge/rustc-1.85+-blue.svg)

The key encapsulation mechanism (KEM) traits, after Bouncy Castle's
`IKemEncapsulator` and `IKemDecapsulator`. `no_std`, no allocator, no
dependencies, no `unsafe`.

## Traits

- `KemEncapsulator` — writes an encapsulation and a shared secret against a public key.
- `KemDecapsulator` — recovers the shared secret from an encapsulation with a private key.
- `KemInit` — initializes either side with its key.

## Features

None.

## Usage

```rust
let mut sender = MlKemEncapsulator::new(params, rng);
sender.init(&public_key)?;
let mut encapsulation = vec![0; sender.encapsulation_length()];
let mut secret = vec![0; sender.secret_length()];
sender.encapsulate(&mut encapsulation, &mut secret)?;
```

## Security

The traits make no timing promise; each implementation states its own.

## License

Licensed under either the [MIT license](LICENSE-MIT) or the
[Apache License, Version 2.0](LICENSE-APACHE), at your option.
