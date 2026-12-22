# Changelog

This project follows [Semantic Versioning](https://semver.org/). Until 1.0, minor versions may contain breaking changes.

## 0.2.0 - 2026-12-22

The crate is rewritten, and nothing of the 0.1 API is left.

### Added

- `Session` maps values to tokens for a whole conversation. The same value always gets the same token, and a session can be stored.
- Known values are masked in every string, not only in marked fields.
- `Session::restore_json` for JSON, `Session::restorer` for streams and `Session::unknown_tokens` for tokens the model made up.
- `#[mask(with = path)]` for values that have parts, and `Session::keep` for values that are never masked.
- The derive supports enums, generics, tuple structs and serde's attributes.
- `PROMPT`, instructions for the model.

### Changed

- `#[derive(Anonymize)]` and `#[anon]` are now `#[derive(Mask)]` and `#[mask(some_class)]`. `value.mask()` is now `session.mask(&value)`, and `deanonymize` is `Session::restore`.
- Tokens look like `<USER_1>` instead of `ANON_aBcDeFgHiJ`.
- Numbers and bools are replaced by tokens instead of random numbers and bools, which could equal the original.
- A field whose type does not implement `Mask` needs an attribute.

### Fixed

- A nested struct with sensitive fields was serialized unmasked.
- Restoring a value with a quote or backslash in JSON produced invalid JSON.
