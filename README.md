# kasen

The handshake engine for Open Gensokyo Network, administratively supported by Starspun Works. It currently provides TLS 1.3 handshake messages, extensions, key schedule and handshake engines. The current APIs are experimental and are not stable production APIs, and the packages are not published.

Source: [opengensokyonet/kasen](https://github.com/opengensokyonet/kasen).

## Layout

Each package documents itself in its crate documentation; `cargo doc --workspace --no-deps --open` builds it.

| Package | What it is | `no_std` |
| --- | --- | --- |
| [`crates/kasen_handshake`](crates/kasen_handshake/README.md) | The TLS 1.3 handshake for QUIC. | yes |

## Development

Install [rustup](https://rustup.rs/). The repository pins `nightly-2026-11-25` with rustfmt, Clippy and the `x86_64-unknown-none` target in `rust-toolchain.toml`. Run commands from the repository root so rustup selects this toolchain. Nightly language features are required. Packages remain unpublished (`publish = false`). `nitori_crypto_aws_lc`, a development dependency, also needs a C compiler and CMake. The `no_std` package is checked on `x86_64-unknown-none`.

SNAFU is pinned to commit `03cb8d2e52a3b0b33a39cc3d4ce8a7075fa4ab58` in the public [Open Gensokyo Network fork](https://github.com/opengensokyonet/snafu), pending [upstream PR #565](https://github.com/shepmaster/snafu/pull/565). Cargo fetches this source automatically; no sibling checkout is needed. The nitori packages are Git dependencies pinned to a commit.

From the repository root:

```sh
scripts/check.sh
```

It checks that the Git dependencies are locked at the sources `Cargo.toml` declares, formatting, Clippy on the workspace with default and all features, Clippy on `x86_64-unknown-none` without default features for every package whose `lib.rs` declares `no_std`, and the tests and doctests of the workspace with default and all features. It runs every item even after a failure and exits 1 at the end if any failed. Cargo reads the usual environment variables, for example `CARGO_NET_OFFLINE=true`, `CARGO_BUILD_JOBS`, `RUST_TEST_THREADS` and `CARGO_TARGET_DIR`.

For local development, an ignored `.cargo/config.toml` may patch `snafu`, `snafu-derive` and the nitori packages to local checkouts under `[patch."https://github.com/opengensokyonet/snafu"]` and `[patch."https://github.com/opengensokyonet/nitori"]`. Keep that configuration and the resulting path-source lockfile changes out of commits; the committed lockfile records the public Git sources.

## License

Software and code examples are licensed under either [Apache-2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at your option. Explanatory documentation is licensed under [CC BY 4.0](LICENSE-CC-BY). Contributors retain copyright in their contributions. Project names and logos are not licensed as trademarks by these licenses.
