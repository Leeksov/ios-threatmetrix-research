# TMXProfiling: Tables, Guard Signals, and Serialization

Addresses below assume image base 0. On a device, account for ASLR. This analysis applies to the sample identified by the hash in the repository's root README.

## 1. Protection layer structure

The protector mixes meaningful checks with generated branches, opaque predicates, table-driven range descriptions, and global state. The expression `x*(x-1)&1` always evaluates to 0, but is often compared with a meaningful condition. Removing the whole expression together with that condition would remove behavior.

Normalization covered only three strictly recognized constant-target branch patterns and balanced `SP -= 8; …; SP += 8` pairs with no intervening use of the stack. System checks, tables, hashing, and failure handling remain in the analysis code.

Initially, IDA split functions into spurious fragments and propagated incorrect `noreturn` annotations and stack arguments. Boundaries were reconstructed from 843 `LC_FUNCTION_STARTS` entries, and types were corrected for the investigated call chains. The pseudocode remains analysis material: a C export does not guarantee that every Hex-Rays error has been resolved.

## 2. Table format

A table is a sequence of little-endian u32 triples. The first triple initializes decoder state `(pa,pb,pc)`. Each subsequent triple `(a,b,c)` is decoded as follows:

```text
relative = int32(a - pa - pb - pc)
address = table_address + relative
length = uint32(pb + a - b)
aux = uint32(c - b - pc)
```

`length == 0` terminates enumeration. After a valid record, state becomes `(a,b,c)`.

`aux == 0` means no preliminary adjustment of address-bearing words. When `aux` is nonzero, the code copies the range and subtracts the ASLR slide from 4-byte words if `length == 4*aux`, or from 8-byte words otherwise. The offline model uses image base 0 and slide 0. A nonzero slide has not been tested separately.

Tables were identified through accesses to triples in saved listings, followed by boundary and terminator checks. The result is 24 tables containing 28,947 records. The catalog is in `data/table_catalog.json`; `tools/decode_guard_tables.py` reconstructs the full list in `results/decoded_guard_ranges.json`.

## 3. Initialization: table 0xb3088

`InitFunc_0` at **0x27640** processes range table 0xb3088 once. In this sample, it describes a single range:

```text
address = 0xefd50
length = 28
aux = 0
```

The data is XORed with a repeating 128-byte key at 0xb00f4. The key position resets at the start of each range.

```python
plaintext[i] = stored[i] ^ key[i & 127]
```

Result: `8VDTV2QZMS.com.threatmetrix\0`.

This transformation was verified by executing the original ARM64 instructions in Unicorn. Table 0xb3088 is an initialization table and should not be counted as a 24th checksum check.

Initialization affects data-integrity verification. Table **0xce5b8** did not match its expected constants while the data was still encrypted; after the XOR transformation, all three values matched. The discrepancy therefore does not require attributing a modification to the original file.

## 4. Common checksum algorithm

Three accumulators, `S1,S2,S3`, operate modulo 2^32. All start at 0. Their state carries across ranges, while local position `i` resets to 0 for each range.

```python
for region in decoded_regions:
    data = normalize_relocations(region)
    for i in range(len(data)):
        if i + 4 <= len(data):
            value = load_u32_le(data, i)  # Sliding, potentially unaligned window
        else:
            value = data[i]
        S1 = uint32(S1 + value)
        if i + 4 > len(data) or i % 4 == 0:
            S2 = uint32(S2 - value)
        S3 = uint32(S3 + S1 + S2 - (i + 1))
```

The accumulators are then compared with three separately stored constants. This is a custom checksum, **not SHA-256**. The SDK also has a separate SHA-256 check of a code section; the two mechanisms must be distinguished.

### Example: table 0xb7ec4 inside 0x32444

| Start | Length | Exclusive end |
|---|---:|---|
| 0x32444 | 10664 | 0x34dec |
| 0x1234c | 204 | 0x12418 |
| 0x5e13c | 516 | 0x5e340 |
| 0x7c7f7 | 117 | 0x7c86c |
| 0x7c5fc | 507 | 0x7c7f7 |

The last two records split a function into parts and process them in exactly this order. Reordering or merging ranges changes S3 and the resulting checksum.

```text
S1 = 0x5c8a255c  expected constant at: 0xc70c0
S2 = 0x5a3444f9  expected constant at: 0xed110
S3 = 0xecb54935  expected constant at: 0xcbfb0
```

The offline model matched all three values for every one of the 23 checksum tables. Evidence and constant locations are recorded in `evidence/integrity_tables_verification.json`. For one table, not all references are visible in the decompilation; the numerical match and common pattern are reported separately from that static cross-reference evidence.

## 5. Failures accumulate in ten slots

Write chain:

```text
handler -> 0x43804 -> 0x7245c -> 0x559d8
```

The last function implements atomic fetch-or through LDXR/LDAXR and STXR/STLXR, with selectable memory ordering. Handlers return after recording the failure; IDA's initial `noreturn` annotations were incorrect.

| Handler | Slot | OR mask |
|---|---|---:|
| 0x79544 | 0x13e590 | 1 |
| 0x578d4 | 0x13e578 | 2 |
| 0x732c8 | 0x13e558 | 3 |
| 0x3aec8 | 0x13e4f0 | 4 |
| 0x5e3b0 | 0x13e520 | 5 |
| 0x28558 | 0x13e4a8 | 6 |
| 0x3c714 | 0x13e598 | 7 |
| 0x7eb24 | 0x13e640 | 8 |
| 0x7beb4 | 0x13e5c8 | 9 |
| 0x8a388 | 0x13e588 | 10 |

Aggregator **0x17efc** atomically reads all ten slots through `0x8d2f4 → 0x41520 → 0x55b54` and returns true if any slot is nonzero.

All ten handlers and eleven aggregate states were tested by executing original instructions: each individual slot set, and all slots clear.

## 6. Separate debugger and integrity signals

**0x32444** first executes generated checksum checks, then calls `sysctl([1,14,1,getpid()])` and tests `p_flag & 0x800`. A sysctl error produces false. The preceding code can record a guard mask independently of the sysctl result.

Single bytes were changed independently at 0x1234c, 0x5e13c, and 0x7c5fc in isolated copies of the original code. Each mutation produced:

```text
debugger_result = false      # The API model reports no debugger
slot[0x13e598] = 7           # The checksum guard fires
any_guard_failed = true
```

The mutations existed only in emulator memory. The file and application were unchanged.

The path at **0x1234c** combines the result of 0x32444, the exception-port check at 0x5e13c, and the disk-versus-memory code SHA-256 comparison at 0x7c5fc. At 0x82e38, the result is serialized as the string `true` or `false` under **`dbgc`** when option 0x100000 is set. A separate `dbg` key is written alongside it; the full source of its global byte was not established here.

## 7. How the integrity signal reaches prst

Signal path:

```text
failure slots -> 0x17efc
  -> 0x87ac0 -> 0x11c84
  -> 0x35590, TMXProfiling.cuatu
  -> 0xa180, eeace.sreel1 -> boeCe1
  -> 0x8cd98, eeace.boeCe
  -> 0x7eff8 -> profile["prst"]
```

**0x11c84** takes `seed`, two other boolean signals A/B, and a boolean `guard_failed`. The value starts as eight random bytes from `arc4random_buf`. It is then modified as follows:

```text
bit 20 = A
bit 41 = B
bit (seed % 20 + 21*(seed % 3)) = guard_failed
```

The selected position falls in 0–19, 21–40, or 42–61 and does not overlap bits 20 and 41. The complete business meaning of A/B was not inferred from the packing function alone. Function 0x85650, called before 0x87ac0, derives a value from the sum of bytes in a UTF-8 string; the ultimate business source of that string was not independently confirmed.

`prst` is written using **`%lld`**: a signed decimal representation of the 64-bit pattern. A negative value does not mean the flags are absent.

The packing formula matched original ARM64 execution for 192 combinations of seed, random fill, and flags. Calls and property accesses establish the static path to `prst`. Transmission of this field to a real server was not tested.

## 8. SHA-256 and section selection: clarification of the initial analysis

The separate check at 0x7c5fc compares SHA-256 representations of a section on disk and in memory. Helper **0x6b404** was subsequently identified: it looks for an entry selector from LC_MAIN (a file offset) or LC_UNIXTHREAD (a value from thread state). This selector influences section lookup at 0x74474.

The supplied TMXProfiling contains **neither LC_MAIN nor LC_UNIXTHREAD**, so it uses the `__TEXT,__text` lookup. The helper's behavior had been explicitly marked as unresolved in the initial analysis.

## 9. Confidence and remaining limitations

The following were established algorithmically and through tests:

- range decoding and XOR initialization;
- the three checksum accumulators and matches for 23 tables;
- ten atomic failure handlers and the aggregator;
- independence of the debugger return value and integrity failure in the examined path;
- guard-flag packing and the static path to `prst`;
- local equivalence of the normalization rewrites.

The following have not been validated through a live run: the complete SDK lifecycle, behavior with a nonzero ASLR slide, all sources of product flags, all network fields, and server-side decisions. Pseudocode for every function is not formal verification of the entire application. The subsequently confirmed `__ETC,__PII` marker and the basis for Arxan attribution are documented separately in [Arxan-Attributed Obfuscation](ARXAN_OBFUSCATION.md). The marker's exclusivity and exact protector version have not been independently established.
