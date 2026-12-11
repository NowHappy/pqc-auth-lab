#!/bin/sh
set -eu
cd "$(dirname "$0")"
if ! command -v cargo >/dev/null 2>&1; then
  # An optional portable toolchain location; the adjacent path preserves the
  # original development workspace without making it a requirement for clones.
  LAB_TOOLCHAIN="${PQC_RUST_TOOLCHAIN:-../../toolchain/rust}"
  if [ -x "$LAB_TOOLCHAIN/cargo/bin/cargo" ]; then
    LAB_TOOLCHAIN="$(cd "$LAB_TOOLCHAIN" && pwd)"
    export CARGO_HOME="$LAB_TOOLCHAIN/cargo"
    export RUSTUP_HOME="$LAB_TOOLCHAIN/rustup"
    export PATH="$CARGO_HOME/bin:$PATH"
  else
    printf '%s\n' 'Rust/Cargo is required. Install a stable toolchain from https://rustup.rs and add cargo to PATH.' >&2
    printf '%s\n' 'For a portable installation, set PQC_RUST_TOOLCHAIN to the directory containing cargo/ and rustup/.' >&2
    exit 1
  fi
fi
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-2}"
exec cargo run --locked -- "$@"
