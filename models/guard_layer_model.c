/* Readable analyst reconstruction. Not a replacement binary or bypass.
 * Original TMXProfiling / ThreatMetrix 7.3.29, image base 0.
 */

/* Chained triples: table[0] seeds the decoder; length=0 terminates it. */
Range next_range(Decoder *d) {
    uint32_t a = d->table[d->i][0];
    uint32_t b = d->table[d->i][1];
    uint32_t c = d->table[d->i][2];
    int32_t relative = a - d->prev_a - d->prev_b - d->prev_c;
    uint32_t length = d->prev_b + a - b;
    uint32_t relocations = c - b - d->prev_c;
    Range r = { (uint8_t *)d->table + relative, length, relocations };
    if (length) { d->prev_a=a; d->prev_b=b; d->prev_c=c; ++d->i; }
    return r;
}

/* InitFunc_0 0x27640: table 0xb3088, XOR key 0xb00f4 (128 bytes).
 * Observed payload is 28 bytes at 0xefd50. Only emulated memory was decoded.
 */
void decode_initial_data(uint8_t *bytes, size_t length, const uint8_t key[128]) {
    for (size_t i=0; i<length; ++i) bytes[i] ^= key[i & 127];
}

/* Common checksum, modulo 2^32. Running sums carry between ranges;
 * byte index resets within each range. Relocation-bearing ranges must first
 * have ASLR slide subtracted from the indicated 4/8-byte words.
 */
void checksum_range(Sums *s, const uint8_t *p, uint32_t length) {
    for (uint32_t i=0; i<length; ++i) {
        uint32_t v = i+4<=length ? unaligned_load_u32le(p+i) : p[i];
        s->one += v;
        if (i+4>length || (i & 3)==0) s->two -= v;
        s->three += s->one + s->two - (i+1);
    }
}

/* Actual guard failure emitters use atomic OR, not a process-exit API. */
void record_failure(uint64_t *slot, uint64_t mask) {
    atomic_fetch_or(slot, mask);
}
/* Ten independent slots use masks 1 through 10 respectively:
 * 13e590,13e578,13e558,13e4f0,13e520,13e4a8,13e598,13e640,13e5c8,13e588.
 */
bool any_failure(void) {
    for (unsigned i=0; i<10; ++i)
        if (atomic_load(slots[i]) != 0) return true;
    return false;
}

/* 0x11c84: original ARM64 checked on 192 combinations.
 * Flag A and B business meanings are not asserted by this reconstruction.
 */
uint64_t package_flags(uint64_t seed, bool flag_a, bool flag_b, bool failure) {
    uint64_t value;
    arc4random_buf(&value, 8);
    unsigned bit = (seed % 20) + 21*(seed % 3);
    set_bit(&value,20,flag_a);
    set_bit(&value,41,flag_b);
    set_bit(&value,bit,failure);
    return value;
}

/* Verified static path:
 * 17efc -> 87ac0 -> 11c84 -> 35590 -> [eeace sreel1] -> boeCe1
 * -> [eeace boeCe] -> 7eff8 -> profile["prst"] = signed_decimal(value).
 * The separate profile["dbgc"] is a string boolean from the combined
 * debugger/exception-port/disk-memory check, when option 0x100000 is set.
 */
