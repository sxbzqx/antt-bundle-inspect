# antt-bundle-inspect

Standalone Rust CLI inspector for `antt stored items 2` binary bundles. Parses the header, walks all items and `beside` metadata, verifies per-message SHA-256 digests without external crates, filters items by name, and reports non-checked (`admission != 1`) entries with resolved `mentions`.

## Run
```bash
cargo run -- /path/to/bundle --filter has_a_hole
