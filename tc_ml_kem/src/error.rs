use core::fmt;

/// A key, parameter set or buffer that ML-KEM turns down.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MlKemError {
    /// Encapsulation or decapsulation before `init`.
    NotInitialized,
    /// The key's parameter set differs from the encapsulator's or decapsulator's.
    ParameterMismatch,
    /// The key encoding has the wrong length.
    InvalidKeyLength,
    /// The encapsulation key has a coefficient not below q.
    InvalidPublicKey,
    /// The H(ek) in the decapsulation key does not match.
    InvalidPrivateKey,
    /// The encapsulation has the wrong length.
    InvalidEncapsulationLength,
    /// The shared secret buffer has the wrong length.
    InvalidSecretLength,
}

impl fmt::Display for MlKemError {
    /// Writes the message, in Bouncy Castle's words where it has them. Constant time; the output
    /// takes as long as the formatter does.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NotInitialized => "the KEM is not initialized",
            Self::ParameterMismatch => "Mismatching key parameter set",
            Self::InvalidKeyLength => "Invalid length",
            Self::InvalidPublicKey => "Modulus check failed",
            Self::InvalidPrivateKey => "Hash check failed",
            Self::InvalidEncapsulationLength => "the encapsulation has the wrong length",
            Self::InvalidSecretLength => "the secret buffer has the wrong length",
        })
    }
}

impl core::error::Error for MlKemError {}
