# ThreatMetrix / TMXProfiling — Protection Layer Research

Static analysis of ARM64 **TMXProfiling / ThreatMetrix 7.3.29**: control-flow obfuscation, table-driven integrity checks, failure accumulation, and reporting through the SDK profile.

**[Obfuscation and Arxan attribution](docs/ARXAN_OBFUSCATION.md)** · **[Technical report](docs/TECHNICAL_REPORT.md)** · **[Protection layer model](models/guard_layer_model.c)** · **[Verification evidence](evidence/)**

## Findings

- **24 tables / 28,947 ranges:** 23 integrity-check tables and one XOR initialization table.
- An algorithm with three 32-bit accumulators, matching the constants for all 23 checks after initialization.
- **10 atomic failure slots** and an aggregate integrity-failure signal.
- A traced signal path through `boeCe1` to the **`prst`** string field.
- A separate **`dbgc`** field for the combined debugger, exception-port, and code SHA-256 check.
- 2,682 constant-target indirect branches and 737 balanced pairs of SP adjustments simplified in the analysis IDA database.

Pseudocode was obtained for all 843 functions listed in `LC_FUNCTION_STARTS`. This measures export coverage, not formal verification of the entire SDK. This repository contains original analysis, models, and metadata; it does not include the SDK binary, IDA database, or full Hex-Rays export.

## Sample

| Property | Value |
|---|---|
| Executable | `TMXProfiling.framework/TMXProfiling` |
| Build string | `ThreatMetrix-7.3.29` |
| Architecture | ARM64 / Mach-O |
| SHA-256 | `ba4ca36d31c84eed793845167062c6280ca5e4a1325259c66a1e27c1fe7b88a6` |
| Addresses in this analysis | Image base 0 |

The tools verify the input file's hash. Other SDK versions require their addresses and constants to be identified again.

## Reproducing the analysis

Use Python 3.9+ and a local copy of the documented sample. The scripts do not attach to the application or contact a server. OS calls in emulation are replaced with test models. Do not run verification with `python -O`: the tests use `assert`.

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt

python tools/inspect_obfuscation.py /path/to/TMXProfiling
python tools/decode_guard_tables.py /path/to/TMXProfiling
python tools/verify_guard_tables.py /path/to/TMXProfiling
python tools/verify_runtime_signals.py /path/to/TMXProfiling
python tools/verify_tmx.py /path/to/TMXProfiling
python tools/verify_stack_pairs.py /path/to/TMXProfiling
```

The tools create `results/` when needed. This generated directory is ignored by Git. Results from the original analysis are preserved separately in `evidence/`.

Run the mathematical tests without the SDK or an emulator:

```sh
python -m unittest discover -s tests -v
```

`tools/normalize_ida.py` runs inside IDA and changes only the analysis database. It reproduces the instruction rewrites recorded in `data/`, but not the manual type and function-boundary adjustments. Modified code is not a working SDK replacement: the SDK's own integrity checks will detect changes.

## Verification

| Check | Original analysis result |
|---|---:|
| Local equivalence of branch patterns | 8,046 comparisons |
| Equivalence of paired SP adjustments | 2,211 comparisons |
| Matching all three checksum accumulators | 23/23 tables |
| Failure handlers / aggregate states | 10 / 11 |
| Debugger checks / controlled mutations | 3 / 3 |
| Packing signals into a 64-bit value | 192 combinations |
| Exception-port predicate | 6 modelled API responses |

## Scope and limitations

The documented table-driven layer and reporting paths have been reconstructed. Full SDK execution on iOS, behavior with a nonzero ASLR slide, and server-side decisions have not been tested. The confirmed `__ETC,__PII` section provides a concrete marker for the analyst-supplied Arxan attribution. The marker's exclusivity and exact protector version are not independently established; see the [attribution evidence](docs/ARXAN_OBFUSCATION.md#1-the-__pii-clue-and-arxan-attribution). Some initial decompilations contained incorrect types and `noreturn` annotations. Key conclusions were checked against instructions and emulation.

## Repository layout

- `docs/` — detailed analysis with addresses and formulas.
- `models/` — readable analytical pseudocode, not a replacement binary.
- `tools/` — decoding, verification, and IDA normalization.
- `data/` — table catalogs, expected constants, and rewrite manifests.
- `evidence/` — results from the original verification runs.
- `tests/` — independent mathematical and decoder error-handling tests.
