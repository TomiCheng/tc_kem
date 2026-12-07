# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Rules

- Comments and documentation are written in English only — doc comments,
  README, changelog, and inline comments alike.
- Never wire a README into rustdoc (`#![doc = include_str!("../README.md")]`).
  The README's badges and relative links do not survive rustdoc rendering.
  Crate documentation lives in `//!` and `///` comments; the README repeats what
  a reader on crates.io needs.
- No breaking changes. Public API work is additive: adding items, trait
  implementations, or default methods. If a change cannot be made additively,
  stop and raise it rather than altering an existing signature or behavior.
- Every crate README opens with the badge block: crates.io, docs.rs, CI,
  license, and rustc.
- Crate READMEs are short and written for crates.io: the badge block, a
  sentence or two on what the crate is, the "Types", "Traits" and "Features"
  lists, a usage example of ten lines or fewer, a short security note and the
  license. Behaviour belongs in the rustdoc, and validation and release
  commands in the root README.
- Crate READMEs use no Markdown tables; crates.io renders them badly. Traits,
  types and features are flat one-line bullets (`` `Item` — what it does. ``).

The crate list and workspace-wide checks live in the root
[README.md](README.md); read it rather than restating it here. Every crate is
`no_std`. `tc_kem` needs no allocator; `tc_ml_kem` always uses `alloc` for its
keys.

The crates follow Bouncy Castle's KEM classes and keep their names where they
fit. `tc_kem` holds the contracts alone: `KemEncapsulator` and
`KemDecapsulator`, after `IKemEncapsulator` and `IKemDecapsulator`, and
`KemInit<P>`, the `Init` of both, generic over the key type and taking it by
reference. Buffers must be exactly the stated lengths. An encapsulator that
needs randomness takes its random source when it is constructed. The traits
make no timing promise. The crate has no dependencies.

`tc_ml_kem` holds ML-KEM (FIPS 203), after Bouncy Castle's `MLKemEngine` and
the classes around it: `MlKemParameters`, the keys `MlKemPublicKey` and
`MlKemPrivateKey`, `MlKemKeyPairGenerator`, which implements the
`tc_asym_cipher` generator traits, and `MlKemEncapsulator` and
`MlKemDecapsulator`. The keys are containers, checked by `validate` and by
`init` with the checks of FIPS 203 7.2 and 7.3; `MlKemPrivateKey::public_key`
checks only the length. Decapsulation compares the re-encrypted ciphertext
and selects the implicit rejection value without branching. Key generation,
encapsulation and decapsulation are constant time in the secrets; the modulus
check of public keys and the sampling of the public matrix are variable time.
`tests/acvp.rs` runs the NIST ACVP-Server vectors and `tests/bc_vectors.rs`
vectors Bouncy Castle computed, including seeds that need an extra SHAKE128
block when sampling the matrix.

`tc_ml_kem` has a `tests/documentation.rs` that requires its declarations to
say "constant time" or "variable time", exactly one, matched without case and
across wrapped lines, in the files and declarations it lists. A mixed contract
names one classification and describes the other part without the phrase, as
"constant time in the seed; Â depends only on the public ρ". Keep the timing
contract of each item stated in its doc comment.

`unsafe` code is forbidden at every crate root.

Rust 1.85 is guaranteed. Besides `tc_*` crates, the libraries depend on
`rand_core`, which builds on 1.85; dev-dependencies such as `rand` are exempt.
`.cargo/config.toml` sets `incompatible-rust-versions = "allow"` so
`Cargo.lock` tracks the latest releases and stable CI tests what current
toolchains resolve. Adding another third-party dependency hands the 1.85
guarantee to that crate; raise it before doing so.

A crate depends on a workspace sibling through `path` plus `version`, so the
workspace builds and tests against the local crate while the published package
requires the release. When a change needs a sibling API that is not released
yet, raise the `version` requirement to the release that adds it; that release
has to be published first.

## Conventions

Each crate ships its own `README.md`, `CHANGELOG.md`, `LICENSE-MIT`,
`LICENSE-APACHE`, and an explicit `include` list in `Cargo.toml`. Changelog
entries are written as `## <version> - Unreleased` and dated in a separate
commit at release, with `### Added` and `### Compatibility` sections.

Adding a crate to the workspace means five edits beyond the crate itself: the
`members` list, a `-p <crate>` on the single `cargo package --locked` step in
the CI `quality` job (the only place package archives are verified; packaging
the crates in one invocation checks each against its siblings' local sources
rather than their releases), a `cargo tree` check of its dependency set in the
CI `portable` job, a row in the root `README.md`, and workspace inheritance for
`edition`, `rust-version`, `license`, and `repository`. A missing
`rust-version` also leaves clippy suggesting APIs newer than 1.85.

Documentation is part of the contract: crates use `#![deny(missing_docs)]`,
doctests carry the executable examples, and CI runs `cargo doc` with
`RUSTDOCFLAGS: -D warnings`. An additive public API change belongs in the
crate README's contract lists — "Types", "Traits" and "Features" in each
crate's `README.md` — and in the changelog, not only in the code.

Work happens on `feat/*` branches off `develop`; pull requests target `develop`,
which merges to `main`. Commit messages use an imperative subject and a wrapped
body that explains the reasoning, not a bullet list of the diff.
