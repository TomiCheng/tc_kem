use crate::cbd::{eta2, eta3};
use crate::ntt::{ZETAS, base_mult, inv_ntt, ntt};
use crate::reduce::{Q, barrett_reduce, cond_sub_q, montgomery_reduce};
use alloc::vec;
use tc_digest::{Digest, Xof};
use tc_keccak::ShakeDigest;
use tc_zeroize::{Zeroize, Zeroizing};

/// Bouncy Castle's `Poly`: an element of Z_q[X]/(X^256 + 1), 256 coefficients, wiped on drop.
#[derive(Clone)]
pub(crate) struct Poly {
    pub(crate) coeffs: [i16; 256],
}

impl Drop for Poly {
    /// Wipes the coefficients. Constant time.
    fn drop(&mut self) {
        self.coeffs.zeroize();
    }
}

impl Poly {
    /// The zero polynomial. Constant time.
    pub(crate) fn zero() -> Self {
        Self { coeffs: [0; 256] }
    }

    /// Bouncy Castle's `GetNoiseEta2` and `GetNoiseEta3`: the centered binomial distribution over
    /// 64·η bytes of PRF(seed, nonce) = SHAKE256(seed ‖ nonce). Constant time: depends only on η
    /// and the length.
    pub(crate) fn noise(eta: u8, seed: &[u8], nonce: u8) -> Self {
        let mut xof = ShakeDigest::new(256);
        xof.update(&seed[..32]);
        xof.update(&[nonce]);
        let mut bytes = Zeroizing::new(vec![0u8; 64 * usize::from(eta)]);
        xof.output_final(&mut bytes);
        let mut poly = Self::zero();
        if eta == 2 {
            eta2(&mut poly.coeffs, &bytes);
        } else {
            eta3(&mut poly.coeffs, &bytes);
        }
        poly
    }

    /// Bouncy Castle's `PolyNtt`: the forward NTT, then a reduction. Constant time.
    pub(crate) fn ntt(&mut self) {
        ntt(&mut self.coeffs);
        self.reduce();
    }

    /// Bouncy Castle's `PolyInverseNttToMont`. Constant time.
    pub(crate) fn inverse_ntt_to_mont(&mut self) {
        inv_ntt(&mut self.coeffs);
    }

    /// Bouncy Castle's `BaseMultMontgomery`: the product in the NTT domain. Constant time.
    pub(crate) fn base_mul(a: &Self, b: &Self) -> Self {
        let mut r = Self::zero();
        for i in 0..64 {
            let zeta = ZETAS[64 + i];
            for (offset, zeta) in [(4 * i, zeta), (4 * i + 2, zeta.wrapping_neg())] {
                let (first, second) = base_mult(
                    (a.coeffs[offset], a.coeffs[offset + 1]),
                    (b.coeffs[offset], b.coeffs[offset + 1]),
                    zeta,
                );
                r.coeffs[offset] = first;
                r.coeffs[offset + 1] = second;
            }
        }
        r
    }

    /// Bouncy Castle's `ToMont`: multiplies by 2^16 mod q into Montgomery form. Constant time.
    pub(crate) fn convert_to_mont(&mut self) {
        const F: i32 = ((1u64 << 32) % Q as u64) as i32;
        for coefficient in &mut self.coeffs {
            *coefficient = montgomery_reduce(i32::from(*coefficient) * F);
        }
    }

    /// Bouncy Castle's `Add`: coefficient-wise, without reduction. Constant time.
    pub(crate) fn add(&mut self, other: &Self) {
        for (coefficient, other) in self.coeffs.iter_mut().zip(&other.coeffs) {
            *coefficient = coefficient.wrapping_add(*other);
        }
    }

    /// Bouncy Castle's `Subtract`: self = other − self, without reduction. Constant time.
    pub(crate) fn subtract_from(&mut self, other: &Self) {
        for (coefficient, other) in self.coeffs.iter_mut().zip(&other.coeffs) {
            *coefficient = other.wrapping_sub(*coefficient);
        }
    }

    /// Bouncy Castle's `PolyReduce`: a Barrett reduction of each coefficient. Constant time.
    pub(crate) fn reduce(&mut self) {
        for coefficient in &mut self.coeffs {
            *coefficient = barrett_reduce(*coefficient);
        }
    }

    /// Bouncy Castle's `CondSubQ`. Constant time.
    pub(crate) fn cond_sub_q(&mut self) {
        for coefficient in &mut self.coeffs {
            *coefficient = cond_sub_q(*coefficient);
        }
    }

    /// Bouncy Castle's `CompressPoly128` (d = 4) and `CompressPoly160` (d = 5): each coefficient
    /// compressed to d bits. Constant time: the division by q is a multiplication and a shift.
    pub(crate) fn compress(&mut self, output: &mut [u8]) {
        self.cond_sub_q();
        if output.len() == 128 {
            for (pair, byte) in self.coeffs.chunks_exact(2).zip(output.iter_mut()) {
                let t = |c: i16| (((i32::from(c) + (i32::from(Q) >> 5)) * 315) >> 16) & 0xF;
                *byte = (t(pair[0]) | (t(pair[1]) << 4)) as u8;
            }
        } else {
            for (eight, out) in self.coeffs.chunks_exact(8).zip(output.chunks_exact_mut(5)) {
                let t: [u8; 8] = core::array::from_fn(|j| {
                    ((((i32::from(eight[j]) + (i32::from(Q) >> 6)) * 630) >> 16) & 0x1F) as u8
                });
                out[0] = t[0] | (t[1] << 5);
                out[1] = (t[1] >> 3) | (t[2] << 2) | (t[3] << 7);
                out[2] = (t[3] >> 1) | (t[4] << 4);
                out[3] = (t[4] >> 4) | (t[5] << 1) | (t[6] << 6);
                out[4] = (t[6] >> 2) | (t[7] << 3);
            }
        }
    }

    /// Bouncy Castle's `DecompressPoly128` and `DecompressPoly160`. Constant time: multiplications
    /// and shifts only.
    pub(crate) fn decompress(input: &[u8]) -> Self {
        let mut poly = Self::zero();
        let q = i32::from(Q);
        if input.len() == 128 {
            for (pair, byte) in poly.coeffs.chunks_exact_mut(2).zip(input) {
                pair[0] = (((i32::from(byte & 15) * q) + 8) >> 4) as i16;
                pair[1] = (((i32::from(byte >> 4) * q) + 8) >> 4) as i16;
            }
        } else {
            for (eight, c) in poly.coeffs.chunks_exact_mut(8).zip(input.chunks_exact(5)) {
                let t = [
                    c[0],
                    (c[0] >> 5) | (c[1] << 3),
                    c[1] >> 2,
                    (c[1] >> 7) | (c[2] << 1),
                    (c[2] >> 4) | (c[3] << 4),
                    c[3] >> 1,
                    (c[3] >> 6) | (c[4] << 2),
                    c[4] >> 3,
                ];
                for (coefficient, t) in eight.iter_mut().zip(t) {
                    *coefficient = ((i32::from(t & 31) * q + 16) >> 5) as i16;
                }
            }
        }
        poly
    }

    /// Bouncy Castle's `FromBytes`: two 12-bit coefficients from each 3 bytes. Constant time.
    pub(crate) fn from_bytes(bytes: &[u8]) -> Self {
        let mut poly = Self::zero();
        for (pair, b) in poly.coeffs.chunks_exact_mut(2).zip(bytes.chunks_exact(3)) {
            let (a0, a1, a2) = (u16::from(b[0]), u16::from(b[1]), u16::from(b[2]));
            pair[0] = ((a0 | (a1 << 8)) & 0xFFF) as i16;
            pair[1] = (((a1 >> 4) | (a2 << 4)) & 0xFFF) as i16;
        }
        poly
    }

    /// Bouncy Castle's `ToBytes`: each two 12-bit coefficients written as 3 bytes. Constant time.
    pub(crate) fn write_bytes(&mut self, output: &mut [u8]) {
        self.cond_sub_q();
        for (pair, out) in self.coeffs.chunks_exact(2).zip(output.chunks_exact_mut(3)) {
            let (t0, t1) = (pair[0] as u16, pair[1] as u16);
            out[0] = t0 as u8;
            out[1] = ((t0 >> 8) | (t1 << 4)) as u8;
            out[2] = (t1 >> 4) as u8;
        }
    }

    /// Bouncy Castle's `ToMsg`: a coefficient near q/2 gives 1 and one near 0 gives 0, making 32
    /// bytes. Constant time: decided by a sign bit, without branching.
    pub(crate) fn write_message(&mut self, message: &mut [u8; 32]) {
        const LOWER: i32 = (Q as i32) >> 2;
        const UPPER: i32 = Q as i32 - LOWER;
        self.cond_sub_q();
        for (eight, byte) in self.coeffs.chunks_exact(8).zip(message.iter_mut()) {
            let mut value = 0u32;
            for (j, coefficient) in eight.iter().enumerate() {
                let c = i32::from(*coefficient);
                let bit = (((LOWER - c) & (c - UPPER)) as u32) >> 31;
                value |= bit << j;
            }
            *byte = value as u8;
        }
    }

    /// Bouncy Castle's `FromMsg`: a coefficient is (q + 1)/2 where the bit is 1 and 0 otherwise.
    /// Constant time: a mask in place of a branch.
    pub(crate) fn from_msg(message: &[u8]) -> Self {
        let mut poly = Self::zero();
        for (eight, byte) in poly.coeffs.chunks_exact_mut(8).zip(message) {
            for (j, coefficient) in eight.iter_mut().enumerate() {
                let mask = -(((byte >> j) & 1) as i16);
                *coefficient = mask & ((Q + 1) / 2);
            }
        }
        poly
    }

    /// Bouncy Castle's `CheckModulus`: true when every 12-bit coefficient of the encoding is below
    /// q. Variable time: only for public values, here the public encapsulation key.
    pub(crate) fn check_modulus(bytes: &[u8]) -> bool {
        bytes.chunks_exact(3).all(|b| {
            let (a0, a1, a2) = (u16::from(b[0]), u16::from(b[1]), u16::from(b[2]));
            let c0 = (a0 | (a1 << 8)) & 0xFFF;
            let c1 = ((a1 >> 4) | (a2 << 4)) & 0xFFF;
            c0 < Q as u16 && c1 < Q as u16
        })
    }
}
