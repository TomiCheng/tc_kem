use crate::{MlKemError, MlKemParameters, engine};
use alloc::vec::Vec;
use tc_asym_cipher::AsymmetricKeyParams;

/// Bouncy Castle's `MLKemPublicKeyParameters`: the encoding of the encapsulation key ek and its
/// parameter set. A plain container; [`validate`](Self::validate) makes the checks of Bouncy
/// Castle's `FromEncoding`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MlKemPublicKey {
    params: MlKemParameters,
    encoding: Vec<u8>,
}

impl MlKemPublicKey {
    /// Wraps the encoding of ek, unchecked. Constant time.
    pub fn from_encoding(params: MlKemParameters, encoding: Vec<u8>) -> Self {
        Self { params, encoding }
    }

    /// The parameter set. Constant time.
    pub fn params(&self) -> MlKemParameters {
        self.params
    }

    /// The encoding of ek. Constant time.
    pub fn encoding(&self) -> &[u8] {
        &self.encoding
    }

    /// Bouncy Castle's `FromEncoding`: the length must be right and every coefficient below q (FIPS
    /// 203 7.2). Variable time: only for public values.
    pub fn validate(&self) -> Result<(), MlKemError> {
        if self.encoding.len() != self.params.public_key_length() {
            return Err(MlKemError::InvalidKeyLength);
        }
        if !engine::check_encapsulation_key(&self.params, &self.encoding) {
            return Err(MlKemError::InvalidPublicKey);
        }
        Ok(())
    }
}

impl AsymmetricKeyParams for MlKemPublicKey {
    /// A public key. Constant time.
    fn is_private_key(&self) -> bool {
        false
    }
}
