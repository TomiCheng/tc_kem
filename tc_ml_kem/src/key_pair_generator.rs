use crate::{MlKemError, MlKemKeyGenerationParams, MlKemPrivateKey, MlKemPublicKey};
use rand_core::CryptoRng;
use tc_asym_cipher::{KeyPairGenerator, KeyPairGeneratorInit};
use tc_zeroize::Zeroize;

/// Bouncy Castle's `MLKemKeyPairGenerator`: draws a 64-byte seed and derives the key pair with
/// [`MlKemPrivateKey::from_seed`].
pub struct MlKemKeyPairGenerator<R> {
    rng: R,
    params: Option<MlKemKeyGenerationParams>,
}

impl<R> MlKemKeyPairGenerator<R> {
    /// A generator drawing from `rng`, not yet initialized. Constant time.
    pub fn new(rng: R) -> Self {
        Self { rng, params: None }
    }
}

impl<R> KeyPairGeneratorInit<MlKemKeyGenerationParams> for MlKemKeyPairGenerator<R> {
    type Error = MlKemError;

    /// Takes the parameter set; all three are constants, so there is nothing to check. Constant
    /// time.
    fn init(&mut self, params: &MlKemKeyGenerationParams) -> Result<(), MlKemError> {
        self.params = Some(*params);
        Ok(())
    }
}

impl<R: CryptoRng> KeyPairGenerator for MlKemKeyPairGenerator<R> {
    type PublicKey = MlKemPublicKey;
    type PrivateKey = MlKemPrivateKey;
    type Error = MlKemError;

    /// Bouncy Castle's `GenerateKeyPair`: seed = d ‖ z comes from the random source, and the drawn
    /// bytes are wiped after use. Constant time in the seed.
    fn generate_key_pair(&mut self) -> Result<(MlKemPublicKey, MlKemPrivateKey), MlKemError> {
        let params = self.params.as_ref().ok_or(MlKemError::NotInitialized)?;
        let mut seed = [0u8; 64];
        self.rng.fill_bytes(&mut seed);
        let private_key = MlKemPrivateKey::from_seed(params.params(), seed);
        seed.zeroize();
        Ok((private_key.public_key()?, private_key))
    }
}
