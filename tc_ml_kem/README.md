# tc_ml_kem

[![crates.io](https://img.shields.io/crates/v/tc_ml_kem.svg)](https://crates.io/crates/tc_ml_kem)
[![docs.rs](https://docs.rs/tc_ml_kem/badge.svg)](https://docs.rs/tc_ml_kem)
[![CI](https://github.com/TomiCheng/tc_kem/actions/workflows/ci.yml/badge.svg)](https://github.com/TomiCheng/tc_kem/actions/workflows/ci.yml)
[![license](https://img.shields.io/badge/license-MIT%2FApache--2.0-blue.svg)](#license)
![rustc](https://img.shields.io/badge/rustc-1.85+-blue.svg)

ML-KEM (FIPS 203) key encapsulation after Bouncy Castle: the three parameter
sets, the keys, key pair generation, and the encapsulator and decapsulator of
[`tc_kem`](https://crates.io/crates/tc_kem). Software only, `no_std` with
`alloc`, no `unsafe`, Rust 1.85 or later. Tested against the NIST ACVP vectors.

## Types

- `MlKemParameters` — ML-KEM-512, ML-KEM-768 and ML-KEM-1024.
- `MlKemPublicKey` — the encapsulation key ek.
- `MlKemPrivateKey` — the decapsulation key dk and the seed it came from, wiped on drop.
- `MlKemKeyGenerationParams` — the parameter set to generate a key pair for.
- `MlKemKeyPairGenerator` — generates a key pair from a 64-byte seed.
- `MlKemEncapsulator` — produces a ciphertext and a shared secret against a public key.
- `MlKemDecapsulator` — recovers the shared secret with the private key.
- `MlKemError` — what the keys, the generator and the KEM turn down.

## Traits

`MlKemEncapsulator` and `MlKemDecapsulator` implement `KemEncapsulator`,
`KemDecapsulator` and `KemInit` of `tc_kem`, and `MlKemKeyPairGenerator`
implements `KeyPairGenerator` and `KeyPairGeneratorInit` of
[`tc_asym_cipher`](https://crates.io/crates/tc_asym_cipher).

## Features

None; the crate always uses `alloc` for its keys.

## Usage

```rust
let mut sender = MlKemEncapsulator::new(MlKemParameters::ML_KEM_768, rng);
sender.init(&public_key)?;
let mut encapsulation = vec![0; sender.encapsulation_length()];
let mut secret = [0; 32];
sender.encapsulate(&mut encapsulation, &mut secret)?;

let mut receiver = MlKemDecapsulator::new(MlKemParameters::ML_KEM_768);
receiver.init(&private_key)?;
receiver.decapsulate(&encapsulation, &mut secret)?;
```

## Security

Decapsulation, encapsulation and key generation are constant time in the
secrets; a changed ciphertext gives the implicit rejection value of FIPS 203
rather than an error. The checks of public keys and the sampling of the public
matrix are variable time. The shared secret is a key for a KDF or an AEAD
cipher, not a message.

## License

Licensed under either the [MIT license](LICENSE-MIT) or the
[Apache License, Version 2.0](LICENSE-APACHE), at your option.
