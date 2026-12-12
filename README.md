# Rust Jaccard Similarity Analyzer

A Binary Ninja plugin for performing Jaccard similarity analysis on binary files with high-performance Rust backend and Parquet export capabilities.

## Overview

This plugin computes **byte-level** Jaccard similarity between binary files and exports the results to Parquet. It combines Python for Binary Ninja integration with Rust for efficient computation and data export.

> **Note on what "similarity" means here.** The analyzer does **not** disassemble the input or compare instructions/basic blocks/functions semantically. It collects raw-byte windows of three sizes (see *Feature Extraction* below) and computes Jaccard over those sets. This makes it a fast structural/byte-overlap signal, not a code-aware diff. For true instruction/basic-block/function similarity the `.bndb` would need to be routed through Binary Ninja on the Python side (future work). Both sides of every comparison use the identical byte-window featurization, so scores are content-driven and comparable.

## Features

- **Binary Similarity Analysis**: Compare binaries using Jaccard similarity coefficients
- **Multiple Analysis Modes**:
  - Reference-based: Compare one binary against a folder of binaries
  - Pairwise: Compare all binaries in a folder against each other
- **Feature Extraction**: Exact byte-window sets at three window sizes (not disassembly-based)
- **High Performance**: Rust backend; files are loaded and pairs compared in parallel with Rayon
- **Data Export**: Results exported to Parquet format for data analysis workflows
- **Binary Ninja Integration**: Native file dialogs and a cancellable background task

## Installation

1. **Prerequisites**:
   - Binary Ninja (minimum version 3.0.0)
   - Rust toolchain (for building the analyzer)

2. **Build the Rust Components**:
   ```bash
   cd /path/to/plugin/directory
   cargo build --locked --release
   ```

   `jaccard_analyzer` is a standalone Rust CLI invoked by `__init__.py` and does
   not link against `binaryninjacore`, so it does not require rebuilding on
   Binary Ninja core ABI updates.

3. **Install Plugin**:
   - Copy the plugin directory to your Binary Ninja plugins folder
   - Optionally copy `target/release/jaccard_analyzer` into the parent Binary Ninja plugins folder (as `rebuild_plugins.sh` does) and run `cargo clean` to reclaim disk space; `__init__.py` prefers the installed `plugins/jaccard_analyzer` binary and falls back to `rust_jaccard/target/release/jaccard_analyzer`
   - The plugin will automatically register when Binary Ninja starts

## Usage

### From Binary Ninja UI

The plugin registers two commands (Plugins menu), both of which run through the
bundled Rust `jaccard_analyzer` engine and prompt for a Parquet output location:

- **Jaccard Similarity** — pairwise: select a folder of executable or library files; every pair is compared. `.bndb` database files are deliberately excluded.
- **Jaccard Similarity (Reference)** — compare the current view's original binary file against a folder of binaries.

The folder dialog starts beside the original binary when that file is
available. Save dialogs default to `jaccard_pairwise.parquet` or
`jaccard_reference.parquet` in the selected folder.

### Command Line Interface

The plugin includes a standalone CLI tool:

```bash
# Pairwise analysis of all binaries in a folder
./target/release/jaccard_analyzer -f /path/to/binaries -o results.parquet -p

# Pairwise mode defaults to 256 files and 512 MiB total input. Raise either
# limit explicitly only when the machine has enough memory for all features.
./target/release/jaccard_analyzer -f /path/to/binaries -o results.parquet -p \
  --max-pairwise-files 512 --max-pairwise-input-mib 1024

# Compare reference binary against folder (`-r` and `-p` are mutually exclusive)
./target/release/jaccard_analyzer -r reference.bin -f /path/to/binaries -o results.parquet
```

## Algorithm Details

### Feature Extraction

The analyzer reads each file's raw bytes and collects aligned byte chunks of three sizes into sets. They are **byte chunks, not disassembled code**:

1. **4-byte chunks**: exact byte values packed into a `u32`
2. **16-byte chunks**: exact byte values packed into a `u128`
3. **8-byte chunks**: exact byte values packed into a `u64`

Each set is a sorted, deduplicated vector of packed chunks (`ChunkSet`).
Intersection skips disjoint value ranges and uses narrowing binary searches
when one set has at least 32 times as many full chunks as the other. Comparable
sets use a linear merge. Direct comparison of packed values gives exact matches
at each width. A short final chunk is compared separately, which keeps
`"AB"` distinct from `"AB\0\0"`. Reference mode releases the original
reference bytes after extracting its chunk sets. Pairwise mode flattens pair
indices before parallel evaluation for even multi-core load balancing and writes
Parquet in fixed-size 65,536-row batches directly from the loaded feature
records without cloning pair metadata strings.

On a 60-file, 86 MB corpus (1,770 pairs, Apple silicon), the pairwise run
went from 3.7–4.0 s and 425 MB peak memory to 0.4–0.6 s and 215 MB.

### Similarity Calculation

Jaccard similarity is calculated for each byte-window set:

```
J(A,B) = |A ∩ B| / |A ∪ B|
```

Overall similarity uses a weighted combination of the three sets:
- 4-byte chunks: 40%
- 16-byte chunks: 40%
- 8-byte chunks: 20%

### Output Format

Results are exported in Parquet format with the following schema:

| Column | Type | Description |
|--------|------|-------------|
| binary1 | string | First binary name |
| binary2 | string | Second binary name |
| binary_pair | string | JSON array containing both canonical file paths |
| jaccard_index | float64 | Overall similarity score |
| chunk_4_similarity | float64 | Similarity of aligned 4-byte chunk sets |
| chunk_16_similarity | float64 | Similarity of aligned 16-byte chunk sets |
| chunk_8_similarity | float64 | Similarity of aligned 8-byte chunk sets |
| binary1_path | string | Canonical path to the first binary |
| binary2_path | string | Canonical path to the second binary |

Use the path columns to identify files with duplicate basenames. Treat
`binary_pair` as an opaque identifier or decode it as JSON. Missing directories
and discovery/read errors fail the analysis before a result file is written.

Discovery recurses through the input directory and skips `.bndb` files. It
accepts the extensions `exe`, `dll`, `sys`, `bin`, `so`, `dylib`, `o`, and
`elf`, and otherwise reads the file header: PE (`MZ`), ELF, 32- and 64-bit
Mach-O in either byte order, and universal (fat) Mach-O with 32- or 64-bit
slice offsets.

## Development

### Building

```bash
# Build release version
cargo build --locked --release

# Build debug version
cargo build --locked
```

### Testing

```bash
# Run Rust tests
cargo test --locked

# Run with verbose output
cargo test --locked -- --nocapture

# Run Python plugin wrapper tests
python3 -m unittest discover -s tests -v
```

### Linting

```bash
# Check code style
cargo clippy

# Format code
cargo fmt
```

### Dependencies

**Rust Dependencies**:
- `arrow` & `parquet`: Data export functionality
- `rayon`: Parallel processing
- `walkdir`: Directory traversal
- `clap`: CLI argument parsing
- `serde`: Serialization

**Python Dependencies**:
- Binary Ninja API

## Architecture

```
┌─────────────────┐    ┌──────────────────┐    ┌──────────────────────────────┐
│   Binary Ninja  │    │   Python Plugin  │    │   Rust CLI (jaccard_analyzer)│
│      UI         │◄──►│   (__init__.py)  │───►│   1. Feature Extraction      │
└─────────────────┘    │  (dialogs, task, │    │   2. Parallel Jaccard        │
                       │   cancellation)  │    │   3. Chunked Parquet Export  │
                       └──────────────────┘    └──────────────────────────────┘
```

## Performance

A local release benchmark on two copied Binary Ninja dylibs totaling
308.1 MiB averaged 18.460 seconds before exact 4-/8-byte packing and
5.968 seconds after it, across two alternating runs of each engine on
16 October 2026 (3.09× faster). Every output field and score matched.
Performance depends on the input and machine. Full 4-, 8-, and 16-byte chunks
are packed directly into `u32`, `u64`, and `u128` vectors, with any short final
tail stored separately.

All 22 Rust tests pass, including a raw-byte-set oracle over 16,900 input
pairs, empty inputs, repeated chunks, partial tails, CLI flag conflicts, and
atomic report output. All targets pass
`cargo clippy --locked --all-targets -- -D warnings`.

Both registered menu commands also passed a fresh Binary Ninja Personal
6.1.10951-dev smoke test. Their actual dialog callbacks received the original
binary's directory, the Parquet filter, and complete default filenames.
Both commands exported readable Parquet and gave identical binaries a score
of 1.0. The dialog callbacks were automated; native file-picker appearance
was not evaluated.

- **Parallel Processing**: Utilizes all CPU cores for analysis
- **Bounded pairwise mode**: Rejects more than 256 files or 512 MiB of input by default because pairwise features are held in memory; CLI flags can raise either limit explicitly
- **Compressed output**: Results use Parquet compression; the reduction depends
  on the input corpus and comparison count.

## License

MIT License - see LICENSE file for details.

## Contributing

1. Fork the repository
2. Create a feature branch
3. Make changes and add tests
4. Run `cargo test --locked` and `cargo clippy --locked`
5. Submit a pull request

## Troubleshooting

### Common Issues

**"Rust binary not found" error**:
- Ensure you've run `cargo build --locked --release`
- Check that the binary exists at `target/release/jaccard_analyzer`

**Plugin not appearing in Binary Ninja**:
- Verify plugin is in the correct plugins directory
- Check Binary Ninja console for error messages
- Ensure Binary Ninja version is 3.0.0 or higher

**Analysis fails on large datasets**:
- Consider reducing dataset size or increasing system memory
- Check disk space for output files
- Monitor system resources during analysis

### Logging

Enable debug logging:
```bash
RUST_LOG=debug ./target/release/jaccard_analyzer [args...]
```

### Safety & Reliability

- Reports use a unique temporary file beside the destination, followed by close,
  sync, and atomic rename. Failed exports preserve an existing report.
- Both commands run as a cancellable background task. Cancelling kills the
  analyzer, removes its temporary file, and leaves any existing report in place.
- The native macOS folder and save panels were visually checked in Personal
  6.1.10951-dev. They open in the intended binary directory and show the complete
  Parquet filename. Both panels cancel cleanly.
- The analyzer refuses an output path that resolves to a discovered input binary
  or the reference binary (including symbolic-link aliases). The destination is
  resolved once per run before analysis starts, so an analysis cannot replace its
  source binary with Parquet.
- Magic-byte detection distinguishes 32-bit universal Mach-O binaries from Java
  `.class` files (which share `0xCAFEBABE`).
