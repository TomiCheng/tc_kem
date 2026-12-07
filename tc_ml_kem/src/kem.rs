use crate::{MlKemError, MlKemParameters, MlKemPrivateKey, MlKemPublicKey, engine};
use rand_core::CryptoRng;
use tc_kem::{KemDecapsulator, KemEncapsulator, KemInit};
use tc_zeroize::Zeroizing;

/// Bouncy Castle's `MLKemEncapsulator`: produces a ciphertext and a 32-byte shared secret against
/// an encapsulation key, drawing m from `R`.
pub struct MlKemEncapsulator<R> {
    params: MlKemParameters,
    rng: R,
    key: Option<MlKemPublicKey>,
}

impl<R> MlKemEncapsulator<R> {
    /// An encapsulator for keys of `params`, not yet initialized. Constant time.
    pub fn new(params: MlKemParameters, rng: R) -> Self {
        Self {
            params,
            rng,
            key: None,
        }
    }
}

impl<R> KemInit<MlKemPublicKey> for MlKemEncapsulator<R> {
    type Error = MlKemError;

    /// The key must be of the same parameter set and pass [`MlKemPublicKey::validate`]; on failure
    /// the encapsulator stays uninitialized. Variable time: only for public values.
    fn init(&mut self, key: &MlKemPublicKey) -> Result<(), MlKemError> {
        self.key = None;
        if key.params() != self.params {
            return Err(MlKemError::ParameterMismatch);
        }
        key.validate()?;
        self.key = Some(key.clone());
        Ok(())
    }
}

impl<R: CryptoRng> KemEncapsulator for MlKemEncapsulator<R> {
    type Error = MlKemError;

    /// The length of the ciphertext in bytes. Constant time.
    fn encapsulation_length(&self) -> usize {
        self.params.encapsulation_length()
    }

    /// 32. Constant time.
    fn secret_length(&self) -> usize {
        self.params.secret_length()
    }

    /// Bouncy Castle's `Encapsulate` (ML-KEM.Encaps of FIPS 203): draws a 32-byte m and writes the
    /// ciphertext and the shared secret; the buffers must have exactly the right lengths. Constant
    /// time in m and the shared secret.
    fn encapsulate(
        &mut self,
        encapsulation: &mut [u8],
        secret: &mut [u8],
    ) -> Result<(), MlKemError> {
        let key = self.key.as_ref().ok_or(MlKemError::NotInitialized)?;
        if encapsulation.len() != self.params.encapsulation_length() {
            return Err(MlKemError::InvalidEncapsulationLength);
        }
        if secret.len() != self.params.secret_length() {
            return Err(MlKemError::InvalidSecretLength);
        }
        let mut message = Zeroizing::new([0u8; 32]);
        self.rng.fill_bytes(&mut message[..]);
        engine::encapsulate(
            &self.params,
            key.encoding(),
            &message,
            encapsulation,
            secret,
        );
        Ok(())
    }
}

/// Bouncy Castle's `MLKemDecapsulator`: recovers the shared secret from a ciphertext with a
/// decapsulation key, giving the implicit rejection value when it fails.
pub struct MlKemDecapsulator {
    params: MlKemParameters,
    key: Option<MlKemPrivateKey>,
}

impl MlKemDecapsulator {
    /// A decapsulator for keys of `params`, not yet initialized. Constant time.
    pub fn new(params: MlKemParameters) -> Self {
        Self { params, key: None }
    }
}

impl KemInit<MlKemPrivateKey> for MlKemDecapsulator {
    type Error = MlKemError;

    /// The key must be of the same parameter set and pass [`MlKemPrivateKey::validate`]; a copy is
    /// kept and wiped on drop. On failure the decapsulator stays uninitialized. Constant time: the
    /// hash check shows only whether it passed.
    fn init(&mut self, key: &MlKemPrivateKey) -> Result<(), MlKemError> {
        self.key = None;
        if key.params() != self.params {
            return Err(MlKemError::ParameterMismatch);
        }
        key.validate()?;
        self.key = Some(key.clone());
        Ok(())
    }
}

impl KemDecapsulator for MlKemDecapsulator {
    type Error = MlKemError;

    /// The length of the ciphertext in bytes. Constant time.
    fn encapsulation_length(&self) -> usize {
        self.params.encapsulation_length()
    }

    /// 32. Constant time.
    fn secret_length(&self) -> usize {
        self.params.secret_length()
    }

    /// Bouncy Castle's `Decapsulate` (ML-KEM.Decaps of FIPS 203): the buffers must have exactly the
    /// right lengths; a changed ciphertext gives the implicit rejection value, not an error.
    /// Constant time: timing does not show whether the ciphertext was changed.
    fn decapsulate(&mut self, encapsulation: &[u8], secret: &mut [u8]) -> Result<(), MlKemError> {
        let key = self.key.as_ref().ok_or(MlKemError::NotInitialized)?;
        if encapsulation.len() != self.params.encapsulation_length() {
            return Err(MlKemError::InvalidEncapsulationLength);
        }
        if secret.len() != self.params.secret_length() {
            return Err(MlKemError::InvalidSecretLength);
        }
        engine::decapsulate(&self.params, key.encoding(), encapsulation, secret);
        Ok(())
    }
}
