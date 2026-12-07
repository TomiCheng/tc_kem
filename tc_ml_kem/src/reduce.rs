/// The modulus q.
pub(crate) const Q: i16 = 3329;

/// q⁻¹ mod 2^16.
const Q_INV: i32 = 62209;

/// Bouncy Castle's `MontgomeryReduce`: a · 2^−16 mod q, in (−q, q), for a in [−q · 2^15, q · 2^15).
/// Constant time: multiplication, subtraction and shifts only.
pub(crate) fn montgomery_reduce(a: i32) -> i16 {
    let u = a.wrapping_mul(Q_INV) as i16;
    let t = i32::from(u) * i32::from(Q);
    (a.wrapping_sub(t) >> 16) as i16
}

/// Bouncy Castle's `BarrettReduce`: the value in [0, q] congruent to a. Constant time:
/// multiplication, subtraction and shifts only.
pub(crate) fn barrett_reduce(a: i16) -> i16 {
    const V: i32 = ((1 << 26) + Q as i32 / 2) / Q as i32;
    let t = ((V * i32::from(a)) >> 26) as i16;
    a.wrapping_sub(t.wrapping_mul(Q))
}

/// Bouncy Castle's `CondSubQ`: subtracts q when a is not below q. Constant time: the sign bit is
/// the mask, without branching.
pub(crate) fn cond_sub_q(a: i16) -> i16 {
    let a = a.wrapping_sub(Q);
    a.wrapping_add((a >> 15) & Q)
}
