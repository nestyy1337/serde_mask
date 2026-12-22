# Contributing

```sh
cargo test --workspace --all-features
cargo clippy --workspace --all-targets --all-features -- -D warnings
```

| Tests | Purpose |
| --- | --- |
| [derive.rs](serde_mask/tests/derive.rs) | The derive writes what serde's own derive writes, apart from the tokens |
| [session.rs](serde_mask/tests/session.rs) | Tokens, matching, restoring and storing, by example |
| [properties.rs](serde_mask/tests/properties.rs) | Restoring is exact and no known value is left, for generated input |
| [windows_events.rs](serde_mask/tests/windows_events.rs) | Recorded Windows events and an agent loop, checked with a plain search for every identity in them |
| [compile_fail.rs](serde_mask/src/compile_fail.rs) | Mistakes that would leak a value do not compile |

`QUICKCHECK_TESTS=20000 cargo test --release --test properties` runs the properties for longer, as the nightly CI job does.

`cargo mutants` changes the code and reports changes that no test notices. Run it after changing `token.rs`, `matcher.rs` or `session.rs`.

## Releasing

The two crates have the same version, and `serde_mask` requires exactly that version of `serde_mask_derive`. Change `version` in the workspace `Cargo.toml` and in the dependency, and publish `serde_mask_derive` first.
