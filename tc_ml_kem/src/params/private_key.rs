use crate::{MlKemError, MlKemParameters, MlKemPublicKey, engine};
use alloc::vec;
use alloc::vec::Vec;
use tc_asym_cipher::AsymmetricKeyParams;
use tc_zeroize::Zeroize;

/// Bouncy Castle's `MLKemPrivateKeyParameters`: the encoding of the decapsulation key dk, its
/// parameter set, and the 64-byte seed it came from, if any. The seed and dk are wiped on drop.
/// Bouncy Castle's preferred output format belongs to the encoding layer and is not here.
#[derive(Clone)]
pub struct MlKemPrivateKey {
    params: MlKemParameters,
    seed: Option<[u8; 64]>,
    encoding: Vec<u8>,
}

impl MlKemPrivateKey {
    /// Bouncy Castle's `FromSeed`: derives dk from seed = d ‖ z (ML-KEM.KeyGen_internal of FIPS
    /// 203). Constant time in the seed; Â depends only on the public ρ.
    pub fn from_seed(params: MlKemParameters, seed: [u8; 64]) -> Self {
        let mut encoding = vec![0u8; params.private_key_length()];
        engine::generate_key_pair(&params, &seed, &mut encoding);
        Self {
            params,
            seed: Some(seed),
            encoding,
        }
    }

    /// Wraps the encoding of dk, unchecked and without a seed. Constant time.
    pub fn from_encoding(params: MlKemParameters, encoding: Vec<u8>) -> Self {
        Self {
            params,
            seed: None,
            encoding,
        }
    }

    /// The parameter set. Constant time.
    pub fn params(&self) -> MlKemParameters {
        self.params
    }

    /// The seed dk came from; none when made by `from_encoding`. Constant time.
    pub fn seed(&self) -> Option<&[u8; 64]> {
        self.seed.as_ref()
    }

    /// The encoding of dk. Constant time.
    pub fn encoding(&self) -> &[u8] {
        &self.encoding
    }

    /// Bouncy Castle's `GetPublicKey`: the ek inside dk. `InvalidKeyLength` when dk has the wrong
    /// length; the hash check of [`validate`](Self::validate) is not made. Constant time: depends
    /// only on the public length.
    pub fn public_key(&self) -> Result<MlKemPublicKey, MlKemError> {
        if self.encoding.len() != self.params.private_key_length() {
            return Err(MlKemError::InvalidKeyLength);
        }
        let start = 384 * self.params.k();
        let ek = self.encoding[start..start + self.params.public_key_length()].to_vec();
        Ok(MlKemPublicKey::from_encoding(self.params, ek))
    }

    /// Bouncy Castle's `FromEncoding`: the length must be right and the H(ek) in dk must match
    /// (FIPS 203 7.3). Constant time: the hashes are compared in constant time and show only
    /// whether they match; the length is public.
    pub fn validate(&self) -> Result<(), MlKemError> {
        if self.encoding.len() != self.params.private_key_length() {
            return Err(MlKemError::InvalidKeyLength);
        }
        if !engine::check_decapsulation_key(&self.params, &self.encoding) {
            return Err(MlKemError::InvalidPrivateKey);
        }
        Ok(())
    }
}

impl AsymmetricKeyParams for MlKemPrivateKey {
    /// A private key. Constant time.
    fn is_private_key(&self) -> bool {
        true
    }
}

impl Drop for MlKemPrivateKey {
    /// Wipes the seed and dk. Constant time.
    fn drop(&mut self) {
        if let Some(seed) = self.seed.as_mut() {
            seed.zeroize();
        }
        self.encoding.zeroize();
    }
}
