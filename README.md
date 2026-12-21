# antt-bundle-inspect

A Rust CLI tool for inspecting `antt stored items 2` binary bundles.

It parses container headers, traverses item records and `beside` metadata, validates per-message SHA-256 digests, filters items by name, and reports entries with `admission != 1` together with their resolved `mentions`.

## Usage

```bash
cargo run -- <bundle-path> [options]
```

### Options

- `--filter <substring>` or `--filter=<substring>` — filter printed items by name substring. Entries with `admission != 1` are still reported.
- `--part` — placeholder flag for partial bundles (currently has no effect).

## Checks Performed

- Sequential item numbering (`place == number`).
- Supported item kinds (`1`, `2`, `3`).
- SHA-256 verification for every message payload using built-in Rust functionality, without external cryptographic crates.
- Bounds checking for `beside` mention indices.
- Exact end-of-file consumption.
- Summary counts grouped by kind and admission.

## Scope & Limitations

- `kind=2` signature tables are not decoded.
- Trailing records in partial bundles (`--part`) are not decoded.
- Transitive mentions traversal is not implemented.
- JSON and DOT exports are not implemented.
