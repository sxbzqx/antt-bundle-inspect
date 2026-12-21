# antt-bundle-inspect

Standalone Rust CLI inspector for `antt stored items 2` binary bundles. Parses the container header, walks all items and `beside` metadata without pulling the full `antt-elab` build graph, verifies per-message SHA-256 digests, filters items by name, and lists non-checked (`admission != 1`) entries with resolved `mentions`.

## Features

- Full byte-accurate walk of `antt stored items 2` bundles (`header`, item records, payloads, `beside` blocks, trailing-byte check).
- Built-in SHA-256 verification for every message payload (no external hash crate required).
- Item counts by `kind` and `admission`.
- Name substring filtering via `--filter <substring>` / `--filter=<substring>`.
- Automatic report of all `admission != 1` items with human-readable `mentions` names.

## Build & Run

`/tmp` is often mounted as `tmpfs` (e.g. 3.9 GB RAM disk), so keeping Cargo's `target-dir` on persistent storage avoids `No space left on device (os error 28)`.

```ini
# .cargo/config.toml
[build]
target-dir = "/home/aza/.cache/cargo-targets/antt-bundle-inspect"
Bash
cargo run -- /path/to/bundle --filter has_a_hole
Example Output (/tmp/antt-export-controls)
Total items: 204 (kind=1: 194, kind=2: 8, kind=3: 2)

Verified messages: 398 SHA-256 digests OK

Trust status: clean=0 (admission=1: 202, admission=2: 2)

Non-checked items:

[100] Prim.Axiom.lem (kind=1, adm=2, mentions=[99:Prim.Axiom.Lem])

[102] Prim.Axiom.ac (kind=1, adm=2, mentions=[101:Prim.Axiom.Ac])

Limitations
Does not yet decode kind=2 signature tables or part-bundle tail records (--part flag is a stub).

Does not yet print transitive mentions graphs or export JSON/DOT.
