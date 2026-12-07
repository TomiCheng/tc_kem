# Changelog

All notable changes to `tc_ml_kem` are documented in this file.

## 0.1.0 - 2026-12-07

Initial release.

### Added

- `MlKemParameters`, after Bouncy Castle's `MLKemParameters`, with the three
  parameter sets of FIPS 203.
- `MlKemPublicKey` and `MlKemPrivateKey`, after Bouncy Castle's
  `MLKemPublicKeyParameters` and `MLKemPrivateKeyParameters`. They are
  containers: `validate`, and the `init` of the encapsulator and decapsulator,
  make the checks of FIPS 203 7.2 and 7.3. The private key keeps its seed when
  made from one and wipes the seed and dk on drop.
- `MlKemKeyPairGenerator` with `MlKemKeyGenerationParams`, after Bouncy
  Castle's `MLKemKeyPairGenerator` and `MLKemKeyGenerationParameters`,
  implementing `KeyPairGenerator` and `KeyPairGeneratorInit` of
  `tc_asym_cipher`.
- `MlKemEncapsulator` and `MlKemDecapsulator`, after Bouncy Castle's classes of
  the same names, implementing the traits of `tc_kem`.
- `MlKemError`, `#[non_exhaustive]`.

### Compatibility

- Keys made by `from_encoding` are not checked until `validate` or `init`,
  where Bouncy Castle's `FromEncoding` checks at once. `public_key` checks the
  length of dk and returns `InvalidKeyLength`.
- Sampling the matrix squeezes further SHAKE128 blocks one at a time, as
  FIPS 203 does. Bouncy Castle squeezes two and uses one, which gives the same
  result unless a second extra block is needed.
- Bouncy Castle's preferred private key format belongs to the encoding layer
  and is not here.
