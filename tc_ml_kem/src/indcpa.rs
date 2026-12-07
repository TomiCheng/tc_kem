use crate::MlKemParameters;
use crate::poly::Poly;
use crate::poly_vec::PolyVec;
use crate::reduce::Q;
use alloc::vec::Vec;
use tc_digest::{Digest, Xof};
use tc_keccak::{Sha3Digest, ShakeDigest};
use tc_zeroize::Zeroizing;

/// The block length of SHAKE128.
const SHAKE128_RATE: usize = 168;

/// Bouncy Castle's `NumMatrixBlocks`: the blocks squeezed at first, usually enough for 256
/// coefficients.
const MATRIX_BLOCKS: usize = 3;

/// Bouncy Castle's `GenerateMatrixA` (SampleNTT of FIPS 203): A[i][j] by rejection sampling from
/// SHAKE128(ρ ‖ j ‖ i), or Aᵀ with `transpose`. Variable time: only for public values; ρ is part of
/// the public key.
fn matrix(params: &MlKemParameters, rho: &[u8], transpose: bool) -> Vec<PolyVec> {
    let k = params.k();
    (0..k)
        .map(|i| {
            PolyVec::from_fn(k, |j| {
                let (x, y) = if transpose { (i, j) } else { (j, i) };
                sample_ntt(rho, x as u8, y as u8)
            })
        })
        .collect()
}

/// Rejection sampling of one polynomial: each 3 bytes give two 12-bit candidates, kept when below
/// q. Squeezes [`MATRIX_BLOCKS`] blocks first, then one block at a time as needed. Variable time:
/// only for public values.
fn sample_ntt(rho: &[u8], x: u8, y: u8) -> Poly {
    let mut xof = ShakeDigest::new(128);
    xof.update(&rho[..32]);
    xof.update(&[x, y]);
    let mut poly = Poly::zero();
    let mut count = 0;
    let mut block = [0u8; MATRIX_BLOCKS * SHAKE128_RATE];
    let mut length = block.len();
    xof.output(&mut block);
    loop {
        for chunk in block[..length].chunks_exact(3) {
            let t = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], 0]);
            for candidate in [(t & 0xFFF) as i16, (t >> 12) as i16] {
                if count < 256 && candidate < Q {
                    poly.coeffs[count] = candidate;
                    count += 1;
                }
            }
        }
        if count == 256 {
            return poly;
        }
        length = SHAKE128_RATE;
        xof.output(&mut block[..length]);
    }
}

/// A SHA3 such as G or H: writes the hash of `inputs`, in order, into `output`. Constant time as
/// far as SHA3 is.
pub(crate) fn sha3(bits: usize, inputs: &[&[u8]], output: &mut [u8]) {
    let mut digest = Sha3Digest::new(bits);
    for input in inputs {
        digest.update(input);
    }
    digest.do_final(output);
}

/// k noise polynomials sampled from `seed` with an increasing nonce. Constant time: depends only on
/// η and k.
fn noise_vector(k: usize, eta: u8, seed: &[u8], nonce: &mut u8) -> PolyVec {
    PolyVec::from_fn(k, |_| {
        let poly = Poly::noise(eta, seed, *nonce);
        *nonce += 1;
        poly
    })
}

/// Bouncy Castle's `IndCpa.GenerateKeyPair` (K-PKE.KeyGen of FIPS 203): (ρ, σ) = G(d ‖ k) and t̂ =
/// Â ∘ ŝ + ê; writes dk_PKE, the encoding of ŝ, and ek, the encoding of t̂ ‖ ρ. Constant time in d
/// and s; Â depends only on the public ρ.
pub(crate) fn generate_key_pair(params: &MlKemParameters, d: &[u8], dk: &mut [u8], ek: &mut [u8]) {
    let k = params.k();
    let mut seeds = Zeroizing::new([0u8; 64]);
    sha3(512, &[&d[..32], &[k as u8]], &mut seeds[..]);
    let (rho, sigma) = seeds.split_at(32);
    let a = matrix(params, rho, false);
    let mut nonce = 0;
    let mut s = noise_vector(k, params.eta1(), sigma, &mut nonce);
    let mut e = noise_vector(k, params.eta1(), sigma, &mut nonce);
    s.ntt();
    e.ntt();
    let mut t = PolyVec::from_fn(k, |i| {
        let mut poly = PolyVec::inner_product(&a[i], &s);
        poly.convert_to_mont();
        poly
    });
    t.add(&e);
    t.reduce();
    s.write_bytes(dk);
    t.write_bytes(ek);
    ek[384 * k..].copy_from_slice(rho);
}

/// Bouncy Castle's `IndCpa.Encrypt` (K-PKE.Encrypt of FIPS 203): samples r, e₁ and e₂ from `coins`,
/// computes u = Aᵀr + e₁ and v = tᵀr + e₂ + Decompress(m), and writes them compressed into
/// `ciphertext`. Constant time in m and the coins; Aᵀ depends only on the public ρ.
pub(crate) fn encrypt(
    params: &MlKemParameters,
    ek: &[u8],
    message: &[u8],
    coins: &[u8],
    ciphertext: &mut [u8],
) {
    let k = params.k();
    let t = PolyVec::from_bytes(k, ek);
    let rho = &ek[384 * k..384 * k + 32];
    let a_transposed = matrix(params, rho, true);
    let mut nonce = 0;
    let mut r = noise_vector(k, params.eta1(), coins, &mut nonce);
    let e1 = noise_vector(k, 2, coins, &mut nonce);
    let e2 = Poly::noise(2, coins, nonce);
    r.ntt();
    let mut u = PolyVec::from_fn(k, |i| PolyVec::inner_product(&a_transposed[i], &r));
    let mut v = PolyVec::inner_product(&t, &r);
    u.inverse_ntt_to_mont();
    v.inverse_ntt_to_mont();
    u.add(&e1);
    v.add(&e2);
    v.add(&Poly::from_msg(message));
    u.reduce();
    v.reduce();
    let (cu, cv) = ciphertext.split_at_mut(params.poly_vec_compressed_bytes());
    u.compress(cu);
    v.compress(cv);
}

/// Bouncy Castle's `IndCpa.Decrypt` (K-PKE.Decrypt of FIPS 203): w = v − sᵀu, from which m is read.
/// Constant time in s and m.
pub(crate) fn decrypt(
    params: &MlKemParameters,
    ciphertext: &[u8],
    dk: &[u8],
    message: &mut [u8; 32],
) {
    let k = params.k();
    let (cu, cv) = ciphertext.split_at(params.poly_vec_compressed_bytes());
    let mut u = PolyVec::decompress(k, cu);
    let v = Poly::decompress(cv);
    let s = PolyVec::from_bytes(k, dk);
    u.ntt();
    let mut w = PolyVec::inner_product(&s, &u);
    w.inverse_ntt_to_mont();
    w.subtract_from(&v);
    w.reduce();
    w.write_message(message);
}
