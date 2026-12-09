# Public API snapshots

This directory contains generated public API baselines for the 13 in-scope
workspace library crates. Each crate has two snapshots: `default` and
`all-features`, for 26 files total.

## Pinned generation environment

- `cargo-public-api`: `0.53.0`
- Rust toolchain used to generate rustdoc JSON: `nightly-2026-11-30`
- Target: `x86_64-unknown-linux-gnu`
- Snapshot header `rustc=` is obtained with
  `rustup run nightly-2026-11-30 rustc --version`

The workflow installs `cargo-public-api` using stable Rust, installs the pinned
nightly toolchain, and invokes the generator as
`cargo +nightly-2026-11-30 public-api`. The stable toolchain is not used to
generate rustdoc JSON.

## Commands

Check committed snapshots:

    python3 scripts/ci/public_api_snapshot.py --mode check

`check` never writes under this directory. It exits 1 when a committed
snapshot differs from a freshly generated one, and 2 when generation itself
cannot be trusted (wrong generator or toolchain, unreadable config).

Regenerate every snapshot after an intentional public API change:

    python3 scripts/ci/public_api_snapshot.py --mode update

`update` and `bootstrap` both rewrite all 26 snapshots, so a stale golden is
repaired instead of being skipped; `bootstrap` additionally reports that no
comparison was performed. `--self-test` runs the offline checks without
invoking Cargo.

