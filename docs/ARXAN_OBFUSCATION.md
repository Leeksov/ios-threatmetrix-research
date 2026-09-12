# Arxan-Attributed Obfuscation in TMXProfiling

This document explains how the observed protection layer changes the binary's control flow and data, why it confuses decompilers, and how it connects to integrity reporting. The accompanying [technical report](TECHNICAL_REPORT.md) covers the recovered checksum and reporting algorithms in greater detail.

The sample is ARM64 `TMXProfiling`, build `ThreatMetrix-7.3.29`, with SHA-256:

```text
ba4ca36d31c84eed793845167062c6280ca5e4a1325259c66a1e27c1fe7b88a6
```

All addresses below use image base 0. Assembly examples were read from the original file, not from the normalized IDA database. Machine-readable evidence is available in [obfuscation_examples.json](../evidence/obfuscation_examples.json).

## 1. The __PII clue and Arxan attribution

The additional identification clue supplied for this analysis was the **`__PII` section**, associated with Arxan by another analyst. Inspection of the actual Mach-O headers confirms the full pair **`__ETC,__PII`**:

| Property | Observed value |
|---|---|
| Segment | `__ETC` |
| Section | `__PII` |
| Virtual address | `0x140000` |
| File offset | `0x140000` |
| Size | `0x11db0` / 73,136 bytes |
| Exclusive end | `0x151db0` |
| Section flags | `0x0` |
| Segment initial / maximum protection | `3` / `3` |
| Contents in this file | All 73,136 bytes are zero |
| Section SHA-256 | `ff35e83f9f1260bc889e5f97b83e4cf521f5495dd69810b8637a228cf51f6832` |

The section is declared with regular section flags. Its zero contents are bytes present in the supplied file, rather than a conclusion inferred from a `S_ZEROFILL` section type. Mach-O section names, file offsets, sizes, and flags are separate fields in Apple's format definition. [Apple Mach-O loader definitions](https://github.com/apple-oss-distributions/xnu/blob/main/EXTERNAL_HEADERS/mach-o/loader.h)

The attribution has several distinct levels of evidence:

| Statement | Evidence level |
|---|---|
| This sample contains `__ETC,__PII` | Directly verified from the file headers |
| The section is associated with Arxan | Analyst-supplied identification clue |
| The binary contains generated obfuscation and interdependent integrity guards | Reconstructed from instructions and verified in selected emulation paths |
| `__PII` uniquely identifies Arxan across all binaries | Not independently established here |
| A particular Arxan version or configuration produced this file | Not established |

**Arxan-attributed protection** is therefore the working attribution used in this document. The section is a concrete marker that was absent from the initial attribution discussion; the exact vendor/version should not be presented as a decoded fact from its zero-filled contents.

Digital.ai describes its iOS application security product, formerly Arxan, as providing obfuscation, tamper detection, and configurable runtime reactions. That supports the product-family context, but does not document this section's signature or identify this particular sample. [Digital.ai Application Security for iOS](https://digital.ai/products/application-security/application-security-for-ios/)

An independent primary software source, CLE's Mach-O loader, explicitly mentions `__PII` inside `__ETC` as a layout edge case found in some binaries. That source confirms that the section pair is known to loader authors; it does **not** identify its vendor. [CLE Mach-O loader source](https://api.angr.io/projects/cle/en/latest/_modules/cle/backends/macho/macho.html)

## 2. Where the relevant components are located

| Component | Location in this sample | Role established by analysis |
|---|---|---|
| Native code | `__TEXT,__text`, `0x52b8–0x9202c` | SDK logic, generated branch patterns, and guard implementations |
| Initialization pointer | `__DATA,__mod_init_func`, `0xa0768` | One pointer to `InitFunc_0` at `0x27640` |
| Guard tables and associated data | `__DATA,__data`, `0xb0040–0x13e498` | Chained range descriptions, expected constants, and encoded data |
| Failure slots | Addresses around `0x13e4a8–0x13e640` | Atomic accumulation of guard failures |
| Attribution marker | `__ETC,__PII`, `0x140000–0x151db0` | Confirmed section presence; internal format and runtime role not recovered |

The recovered guard tables are in `__DATA,__data`. The evidence does not place them inside `__PII`. Likewise, the all-zero section does not expose a readable version record, bytecode program, or encryption key in this file. It could have a role outside the investigated paths, but this analysis does not establish one.

The protection is visible in native ARM64 instructions. Table-driven range enumeration does not, by itself, establish a custom virtual machine: the recovered triples describe addresses and lengths, not an identified instruction set.

## 3. Constant destinations disguised as indirect branches

### 3.1 Address arithmetic through a stored zero

At `0x5e15c`, the original code stores zero on the stack, reloads it, and uses it to disguise a constant destination:

```asm
0x5e15c  str   xzr, [sp, #0x40]
0x5e160  ldr   x11, [sp, #0x40]
0x5e164  adr   x8, #0x5e188
0x5e168  ldrsw x9, [x8]
0x5e16c  add   x8, x9, x8
0x5e170  and   x9, x8, x11
0x5e174  mov   x10, #2
0x5e178  mul   x9, x9, x10
0x5e17c  eor   x8, x8, x11
0x5e180  add   x8, x8, x9
0x5e184  br    x8
0x5e188  .word 4
```

The word at `0x5e188` is a signed relative displacement. A linear disassembler can display it as `udf #4`, but the preceding `LDRSW` reads it as **data**. The instruction stream branches over it.

Let `P = 0x5e188` and `D = 4`. Before the final arithmetic:

```text
x8 = P + D = 0x5e18c
x11 = 0
```

The remaining transformation uses the identity:

```text
(a XOR b) + 2*(a AND b) = a + b    modulo 2^64
```

With `b = 0`, the result is unchanged. The recovered control-flow edge is:

```text
0x5e184 -> 0x5e18c
```

This pattern combines memory-mediated constant propagation, mixed Boolean/arithmetic operations, an inline data word, and a register-indirect branch. A decompiler that fails to propagate the stored zero or resolve the relative word may stop at `BR X8` and split the following code into a separate fragment.

The analysis normalized **1,237** instances of this strict pattern. Some obtain the destination directly with `ADR`; others use the extra signed displacement load shown above.

Only the terminating branch was initially rewritten. The arithmetic was retained because it also changes temporary registers; resolving the destination alone does not prove that every preceding instruction can be deleted.

### 3.2 Multiplication by one

Another original sequence is much shorter:

```asm
0x7c6a8  mov x8, #1
0x7c6ac  adr x9, #0x7c6b8
0x7c6b0  mul x8, x9, x8
0x7c6b4  br  x8
```

Its destination is always `0x7c6b8`. It turns an ordinary edge into an apparently computed one, even though the multiplication adds no uncertainty once the local values are tracked.

**708** instances of this pattern were normalized.

### 3.3 Cancelling an unknown offset

The sequence following the first example hides another fixed edge:

```asm
0x5e18c  adr x9, #0x5e1a8
0x5e190  sub x9, x9, x11
0x5e194  sub sp, sp, #8
0x5e198  b   #0x5e1a0
0x5e19c  sub x9, x9, x11   // Skipped on this path
0x5e1a0  add x9, x9, x11
0x5e1a4  br  x9
0x5e1a8  add sp, sp, #8
```

On the path starting at `0x5e18c`, subtraction and addition cancel:

```text
(destination - x11) + x11 = destination    modulo 2^64
```

This holds even without assuming `x11 == 0`. The extra subtraction at `0x5e19c` is skipped by the direct branch, so it must not be included in the expression for that path.

**737** instances were found and normalized. Their temporary stack adjustments form the separate stack-obfuscation mechanism described next.

## 4. Artificial stack movement

The previous sequence temporarily subtracts 8 from SP and restores it after the indirect branch. The intervening executed instructions do not access the stack or call another function.

At the end of the complete sequence, SP is unchanged. During incomplete analysis, however, IDA can follow the wrong fragment boundaries or retain stale stack deltas. This was associated with:

- local variables appearing as additional stack arguments;
- incorrect function signatures;
- stack-analysis warnings;
- failed call analysis in otherwise ordinary functions.

The paired SP instructions were replaced with NOPs **only after** the corresponding local path was checked. That added **1,474** instruction edits, covering 737 balanced pairs.

This is not a rule that every `SUB SP, #8` is disposable. A pair with an intervening access, call, alternative entry, or observable stack use requires a different analysis. The reported equivalence tests start at the beginning of the recognized sequence; they do not prove that arbitrary entry into its middle is safe.

## 5. Opaque predicates preserve meaningful conditions

The binary repeatedly uses the parity property:

```text
x * (x - 1) is even
(x * (x - 1)) & 1 = 0
```

This remains true for the low bit under fixed-width integer arithmetic. A representative sequence occurs after the `sysctl` call in the debugger check:

```asm
0x34cfc  adrp x8, #0xc9000
0x34d00  add  x8, x8, #0x3d2
0x34d04  ldr  w8, [x8]
0x34d08  sub  w9, w8, #1
0x34d0c  mul  w8, w8, w9
0x34d10  and  w8, w8, #1
0x34d14  b    #0x34d98
```

The computed value in `w8` is zero. The following block combines that fact with the actual API return value in `w0`:

```asm
0x34d98  subs w9, w0, #0
0x34d9c  cset w9, ne
0x34da0  subs w8, w8, #0
0x34da4  cset w8, eq
0x34da8  subs w8, w8, w9
0x34dac  b.eq #0x34d70
0x34db0  b    #0x34d7c
```

Here, `w9` becomes `sysctl_failed`, while `w8` becomes true. The resulting decision still depends on the API result. Simplifying the parity expression exposes the error check; it does not make the entire branch irrelevant.

This distinction matters throughout the sample. Some opaque expressions select constant edges, while others wrap real conditions such as pointer validity, lengths, and checksum mismatches.

## 6. State-based dispatch and misleading loops

Straightforward logic is also expressed through local state variables. For example:

```asm
0x28790  mov  w8, #2
0x28794  stur w8, [x29, #-0x14]
0x28798  ldur w8, [x29, #-0x14]
0x2879c  stur w8, [x29, #-0xc]
0x287a0  subs w8, w8, #1
0x287a4  mov  w8, #1
0x287a8  cinc w8, w8, eq
0x287ac  subs w8, w8, #1
0x287b0  b.eq #0x287e0
0x287b4  b    #0x2880c
```

Ignoring bookkeeping stores, the decision is equivalent to:

```text
if state == 1:
    next = 0x2880c
else:
    next = 0x287e0
```

At this entry, state is initialized to 2, so the first edge is known. Other blocks can update the state and return to the dispatch sequence.

Hex-Rays often represents these fragments as nested loops over values such as 1/2 or 3/4. Their source-like appearance can suggest repeated computation even when a path traverses a dispatcher only once. Recovering state transitions and path conditions is more reliable than taking the initial decompiler loop structure literally.

The sample contains local dispatch structures of this kind; this analysis does not assert that every function uses one global flattening dispatcher.

## 7. Name obfuscation and indirect-call ambiguity

Names such as `mnoIe`, `TesTn`, and `ASetH` do not describe the behavior established from their implementations. For example:

| Original name or address | Recovered role |
|---|---|
| `+[mnoIe ASetH]`, `0x286e4` | Locate the own-image path through `dladdr` |
| `+[mnoIe ASetH1]`, `0x35960` | Map the file and obtain a digest of its selected code region |
| `+[mnoIe TesTn]`, `0x8b9bc` | Obtain data from a loaded image, with generated guard logic around it |
| `+[mnoIe Ttych]`, `0x41094` | Select and expose a Mach-O section as data |
| `0x90f50` | SHA-256-to-hex wrapper |

These are analyst-assigned meanings, not recovered original source names.

Not every indirect call is protector-generated. Objective-C message dispatch, function pointers, and imported stubs are normal parts of an iOS binary. A `BR` or `BLR` instruction alone is insufficient evidence of call hiding; its data flow must be examined. This study confirmed the specific constant-target patterns above rather than classifying every indirect transfer as obfuscation.

## 8. Encoded tables hide the guard layout

The 24 recovered tables use chained triples of little-endian 32-bit integers. A table's first triple seeds `(pa,pb,pc)`; subsequent records decode as:

```text
relative = int32(a - pa - pb - pc)
address = table_address + relative
length = uint32(pb + a - b)
aux = uint32(c - b - pc)
```

After a valid record, the decoder advances its state to `(a,b,c)`. Zero length terminates enumeration.

A raw table entry therefore does not directly expose a range's address or length. Both depend on the previous encoded state. This complicates static interpretation and hides which code or data fragments a guard covers.

One concrete table, `0xb7ec4`, describes ranges belonging to the guarded debugger function, its aggregator, the exception-port predicate, and the disk-versus-memory predicate. The last function is split into two pieces listed in reverse address order:

```text
0x32444, length 10664
0x1234c, length   204
0x5e13c, length   516
0x7c7f7, length   117
0x7c5fc, length   507
```

Order and range boundaries are part of the checksum input. Sorting the records or merging adjacent fragments would change the result.

The auxiliary field controls address-word normalization where present. For checksum processing, relocation-bearing words have the image slide subtracted before accumulation. The recovered offline model is validated at image base and slide zero; it is not a live-ASLR test.

## 9. Initialization obscures data before verification

The Mach-O initializer pointer at `0xa0768` points to `InitFunc_0` at `0x27640`. Its table at `0xb3088` describes 28 bytes at `0xefd50`.

The transformation is:

```python
decoded[i] = stored[i] ^ key[i & 127]
```

The 128-byte key is at `0xb00f4`. The resulting string is:

```text
8VDTV2QZMS.com.threatmetrix\0
```

This is an observed data-initialization transformation, not evidence that the entire executable is encrypted. One of the integrity tables checks data affected by this initialization: its expected checksum matches only after reproducing the XOR step. An analysis that hashes the raw file indiscriminately can therefore report a false mismatch.

## 10. Integrity guards make normalization observable

The common guard checksum uses three 32-bit accumulators over decoded ranges. It combines overlapping little-endian word reads, byte tails, and position-dependent accumulation. The full formula is documented in the [technical report](TECHNICAL_REPORT.md#4-common-checksum-algorithm) and implemented in [verify_guard_tables.py](../tools/verify_guard_tables.py).

All three computed values match the stored expected constants for the 23 integrity tables after initialization. The remaining table performs initialization rather than checksum verification.

This creates a dependency between the layers:

```mermaid
flowchart TD
    A[Obfuscated native code] --> B[Encoded range tables]
    B --> C[Checksum checks over code and data]
    D[Initialization transforms selected data] --> C
    C --> E[Atomic failure slots]
    E --> F[Aggregate integrity-failure signal]
    F --> G[Flag packing]
    G --> H[Profile field prst]
```

Changing a branch to an equivalent instruction can preserve local program behavior while changing its checksum. The normalized IDA database is consequently an analysis representation, not an integrity-preserving runtime image.

This interaction was tested on original ARM64: single-byte mutations in three guarded functions set failure slot `0x13e598` to 7, while the mocked API still caused the debugger predicate itself to return false. Guard failure and debugger detection are separate signals.

## 11. Failure recording is also wrapped in obfuscated code

Ten failure emitters ultimately call an atomic fetch-or implementation through:

```text
emitter -> 0x43804 -> 0x7245c -> 0x559d8
```

The meaningful operation is an atomic OR into a global slot. The functions return. Before their control flow and types were corrected, IDA incorrectly propagated `noreturn` annotations through some of these wrappers, hiding subsequent code and making them resemble terminal handlers.

The aggregate reader at `0x17efc` reports whether any slot is nonzero. That signal reaches a packing function at `0x11c84`, then `boeCe1`, and finally the signed-decimal profile field `prst`. The aggregate is embedded at a seed-dependent bit position in an otherwise randomly filled 64-bit value.

The observed response is failure recording and reporting along these paths. It does not establish an unconditional process shutdown. Public vendor documentation describes configurable reactions; it does not determine which reaction this SDK build uses. [Digital.ai Application Security for iOS](https://digital.ai/products/application-security/application-security-for-ios/)

## 12. What normalization established

| Transformation or validation | Count |
|---|---:|
| Stored-zero/address-arithmetic branch pattern | 1,237 |
| Multiply-by-one branch pattern | 708 |
| Cancelling-offset branch pattern | 737 |
| Total resolved branch instructions | 2,682 |
| Removed balanced SP pairs | 737 pairs / 1,474 instructions |
| Total instruction locations changed in the analysis IDB | 4,156 |
| Local branch-equivalence comparisons | 8,046 |
| Local stack-pair-equivalence comparisons | 2,211 |
| Functions with a pseudocode export | 843 |

The verification compared original and normalized local sequences. Branch tests compared registers, SP, NZCV, and the tested local stack region. Stack-pair tests compared final register state after the complete paired sequence. These checks support the selected rewrites under the tested entry conditions; they are not whole-program equivalence proofs.

`LC_FUNCTION_STARTS` supplied a canonical boundary reference when generated transfers caused IDA to fragment functions. Correcting boundaries, stack tracking, and selected prototypes allowed the pseudocode export to complete, but the exports can still contain residual type and structuring errors.

## 13. Reproducing the evidence

Inspect the section marker and initializer directly from the original sample:

```sh
python tools/inspect_obfuscation.py /path/to/TMXProfiling
```

The tool writes `results/obfuscation_layout.json`; the captured result is stored in [evidence/obfuscation_layout.json](../evidence/obfuscation_layout.json). It parses the Mach-O headers rather than searching arbitrary file bytes for a section-name string.

The original instructions used in this document are recorded with their addresses and bytes in [evidence/obfuscation_examples.json](../evidence/obfuscation_examples.json). Existing verification commands cover the guard tables, local branch transformations, stack pairs, and selected runtime signals:

```sh
python tools/verify_guard_tables.py /path/to/TMXProfiling
python tools/verify_tmx.py /path/to/TMXProfiling
python tools/verify_stack_pairs.py /path/to/TMXProfiling
python tools/verify_runtime_signals.py /path/to/TMXProfiling
```

The supplied SDK file is read-only throughout these tools. Host Mach and random-number APIs are modelled during emulation. Live iOS execution, a nonzero ASLR slide, and server-side interpretation remain outside the verified scope.
