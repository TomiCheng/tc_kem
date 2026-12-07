/// An initialized encapsulator, Bouncy Castle's `IKemEncapsulator`: produces an
/// encapsulation and a shared secret against the other side's public key.
///
/// The randomness an encapsulation needs comes from a source the
/// implementation holds; initialization is the separate [`KemInit`]. Timing is
/// stated by each implementation.
pub trait KemEncapsulator {
    /// The error, such as a buffer of the wrong length.
    type Error: core::error::Error;

    /// The length of the encapsulation in bytes.
    fn encapsulation_length(&self) -> usize;

    /// The length of the shared secret in bytes.
    fn secret_length(&self) -> usize;

    /// Writes the encapsulation and the shared secret. The buffers must be
    /// exactly [`encapsulation_length`](Self::encapsulation_length) and
    /// [`secret_length`](Self::secret_length) bytes long, as in Bouncy Castle.
    fn encapsulate(
        &mut self,
        encapsulation: &mut [u8],
        secret: &mut [u8],
    ) -> Result<(), Self::Error>;
}

/// An initialized decapsulator, Bouncy Castle's `IKemDecapsulator`: recovers
/// the shared secret from an encapsulation with the private key.
///
/// Initialization is the separate [`KemInit`]. Timing is stated by each
/// implementation.
pub trait KemDecapsulator {
    /// The error, such as a buffer of the wrong length.
    type Error: core::error::Error;

    /// The length of the encapsulation in bytes.
    fn encapsulation_length(&self) -> usize;

    /// The length of the shared secret in bytes.
    fn secret_length(&self) -> usize;

    /// Recovers the shared secret from `encapsulation` into `secret`. The
    /// buffers must be exactly
    /// [`encapsulation_length`](Self::encapsulation_length) and
    /// [`secret_length`](Self::secret_length) bytes long, as in Bouncy Castle.
    fn decapsulate(&mut self, encapsulation: &[u8], secret: &mut [u8]) -> Result<(), Self::Error>;
}

/// Initializes an encapsulator or a decapsulator with parameters of type `P`:
/// an encapsulator takes a public key, a decapsulator a private key.
pub trait KemInit<P: ?Sized> {
    /// The error, such as a key that is turned down.
    type Error: core::error::Error;

    /// Takes the key.
    fn init(&mut self, params: &P) -> Result<(), Self::Error>;
}
