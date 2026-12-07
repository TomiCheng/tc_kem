//! The key encapsulation mechanism (KEM) contracts, after Bouncy Castle's
//! `IKemEncapsulator` and `IKemDecapsulator`: the encapsulator takes the other
//! side's public key and produces an encapsulation and a shared secret; the
//! decapsulator takes its own private key and recovers the same secret from
//! the encapsulation.
//!
//! Initialization is the separate [`KemInit`], generic over the key type. The
//! traits make no timing promise; each implementation states its own.

#![no_std]
#![deny(missing_docs)]
#![forbid(unsafe_code)]

mod traits;

pub use traits::{KemDecapsulator, KemEncapsulator, KemInit};
