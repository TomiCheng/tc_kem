use core::fmt;

/// Bouncy Castle's `MLKemParameters` and `MLKemParameterSet`: the three parameter sets of FIPS 203.
/// Constants only, with nothing mutable.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MlKemParameters {
    name: &'static str,
    k: usize,
    eta1: u8,
    poly_compressed_bytes: usize,
    poly_vec_compressed_bytes: usize,
}

impl MlKemParameters {
    /// ML-KEM-512: k = 2.
    pub const ML_KEM_512: Self = Self {
        name: "ML-KEM-512",
        k: 2,
        eta1: 3,
        poly_compressed_bytes: 128,
        poly_vec_compressed_bytes: 2 * 320,
    };

    /// ML-KEM-768: k = 3.
    pub const ML_KEM_768: Self = Self {
        name: "ML-KEM-768",
        k: 3,
        eta1: 2,
        poly_compressed_bytes: 128,
        poly_vec_compressed_bytes: 3 * 320,
    };

    /// ML-KEM-1024: k = 4.
    pub const ML_KEM_1024: Self = Self {
        name: "ML-KEM-1024",
        k: 4,
        eta1: 2,
        poly_compressed_bytes: 160,
        poly_vec_compressed_bytes: 4 * 352,
    };

    /// The name, such as "ML-KEM-768". Constant time.
    pub const fn name(&self) -> &'static str {
        self.name
    }

    /// The length of the encapsulation (the ciphertext) in bytes. Constant time.
    pub const fn encapsulation_length(&self) -> usize {
        self.poly_vec_compressed_bytes + self.poly_compressed_bytes
    }

    /// The length of the shared secret in bytes, always 32. Constant time.
    pub const fn secret_length(&self) -> usize {
        32
    }

    /// The length of the encapsulation key ek in bytes: 384·k + 32. Constant time.
    pub const fn public_key_length(&self) -> usize {
        384 * self.k + 32
    }

    /// The length of the decapsulation key dk in bytes: dk_PKE ‖ ek ‖ H(ek) ‖ z. Constant time.
    pub const fn private_key_length(&self) -> usize {
        384 * self.k + self.public_key_length() + 64
    }

    /// k. Constant time.
    pub(crate) const fn k(&self) -> usize {
        self.k
    }

    /// η₁. Constant time.
    pub(crate) const fn eta1(&self) -> u8 {
        self.eta1
    }

    /// The length of the compressed u in bytes. Constant time.
    pub(crate) const fn poly_vec_compressed_bytes(&self) -> usize {
        self.poly_vec_compressed_bytes
    }
}

impl fmt::Display for MlKemParameters {
    /// Writes the name. Constant time; the output takes as long as the formatter does.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name)
    }
}
