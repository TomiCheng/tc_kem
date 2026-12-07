/// Bouncy Castle's `Cbd.Eta2`: the centered binomial distribution for η = 2, 8 coefficients from
/// each 4 bytes, little-endian. Constant time: bit operations and subtraction only.
pub(crate) fn eta2(r: &mut [i16; 256], bytes: &[u8]) {
    for (chunk, coefficients) in bytes.chunks_exact(4).zip(r.chunks_exact_mut(8)) {
        let t = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        let d = (t & 0x5555_5555) + ((t >> 1) & 0x5555_5555);
        for (j, coefficient) in coefficients.iter_mut().enumerate() {
            let a = ((d >> (4 * j)) & 0x3) as i16;
            let b = ((d >> (4 * j + 2)) & 0x3) as i16;
            *coefficient = a - b;
        }
    }
}

/// Bouncy Castle's `Cbd.Eta3`: the centered binomial distribution for η = 3, 4 coefficients from
/// each 3 bytes, little-endian. Constant time: bit operations and subtraction only.
pub(crate) fn eta3(r: &mut [i16; 256], bytes: &[u8]) {
    for (chunk, coefficients) in bytes.chunks_exact(3).zip(r.chunks_exact_mut(4)) {
        let t = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], 0]);
        let d = (t & 0x0024_9249) + ((t >> 1) & 0x0024_9249) + ((t >> 2) & 0x0024_9249);
        for (j, coefficient) in coefficients.iter_mut().enumerate() {
            let a = ((d >> (6 * j)) & 0x7) as i16;
            let b = ((d >> (6 * j + 3)) & 0x7) as i16;
            *coefficient = a - b;
        }
    }
}
