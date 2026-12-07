# Changelog

All notable changes to `tc_kem` are documented in this file.

## 0.1.0 - Unreleased

Initial release.

### Added

- `KemEncapsulator` and `KemDecapsulator`, after Bouncy Castle's
  `IKemEncapsulator` and `IKemDecapsulator`.
- `KemInit<P>`, the `Init` of both, generic over the key type.

### Compatibility

- Initialization is its own trait, generic over the key, where Bouncy Castle
  takes any `ICipherParameters` in the same interface.
- An encapsulator takes its random source when it is constructed, not through
  `ParametersWithRandom`.
- Only the slice forms of `Encapsulate` and `Decapsulate` are kept; the
  buffers must be exactly the stated lengths.
