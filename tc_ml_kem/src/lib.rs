//! ML-KEM (FIPS 203) key encapsulation, after Bouncy Castle: the three parameter sets, the keys
//! and their generator, and the encapsulator and decapsulator of `tc_kem`. Software only; the
//! hashes are the SHA3 and SHAKE of `tc_keccak`.
//!
//! ```
//! use tc_asym_cipher::{KeyPairGenerator, KeyPairGeneratorInit};
//! use tc_kem::{KemDecapsulator, KemEncapsulator, KemInit};
//! use tc_ml_kem::{
//!     MlKemDecapsulator, MlKemEncapsulator, MlKemKeyGenerationParams, MlKemKeyPairGenerator,
//!     MlKemParameters,
//! };
//!
//! // The receiver generates a key pair and publishes the encapsulation key.
//! let params = MlKemParameters::ML_KEM_768;
//! let mut rng = rand::rng();
//! let mut generator = MlKemKeyPairGenerator::new(&mut rng);
//! generator.init(&MlKemKeyGenerationParams::new(params))?;
//! let (public_key, private_key) = generator.generate_key_pair()?;
//!
//! // The sender encapsulates against it: the ciphertext to send, and its own shared secret.
//! let mut sender = MlKemEncapsulator::new(params, rand::rng());
//! sender.init(&public_key)?;
//! let mut ciphertext = vec![0; sender.encapsulation_length()];
//! let mut sender_secret = [0; 32];
//! sender.encapsulate(&mut ciphertext, &mut sender_secret)?;
//!
//! // The receiver decapsulates with the private key and recovers the same secret.
//! let mut receiver = MlKemDecapsulator::new(params);
//! receiver.init(&private_key)?;
//! let mut receiver_secret = [0; 32];
//! receiver.decapsulate(&ciphertext, &mut receiver_secret)?;
//! assert_eq!(sender_secret, receiver_secret);
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

#![no_std]
#![deny(missing_docs)]
#![forbid(unsafe_code)]

extern crate alloc;

mod cbd;
mod engine;
mod error;
mod indcpa;
mod kem;
mod key_pair_generator;
mod ntt;
mod params;
mod poly;
mod poly_vec;
mod reduce;

pub use error::MlKemError;
pub use kem::{MlKemDecapsulator, MlKemEncapsulator};
pub use key_pair_generator::MlKemKeyPairGenerator;
pub use params::{MlKemKeyGenerationParams, MlKemParameters, MlKemPrivateKey, MlKemPublicKey};
