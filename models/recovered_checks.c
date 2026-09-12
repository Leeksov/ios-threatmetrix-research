/* Analyst reconstruction for TMXProfiling / ThreatMetrix 7.3.29.
 * Addresses use image base 0. Not a compilable replacement or bypass.
 * See README.md and the original/normalized IDA listings for evidence.
 */

/* 0x5e13c; verified by original ARM64 execution with mocked Mach responses. */
bool exception_port_signal(void) {
    uint32_t count = 0; /* This is what the original code passes, not a correction. */
    uint32_t masks[14], handlers[14], behaviors[14], flavors[14];
    int status = task_get_exception_ports(mach_task_self(), 0x1bfe,
        masks, &count, handlers, behaviors, flavors);
    if (status != 0) return false;
    for (uint32_t i = 0; i < count; i++)
        if (handlers[i] != 0 && handlers[i] != 0xffffffff)
            return true;
    return false;
}

/* Semantic tail of 0x32444 at 0x34cb8; preceding generated guard logic omitted. */
bool process_trace_signal_tail(void) {
    struct kinfo_proc info;
    info.kp_proc.p_flag = 0;
    int mib[4] = {1, 14, 1, getpid()};
    size_t bytes = 648;
    if (sysctl(mib, 4, &info, &bytes, NULL, 0) != 0) return false;
    return (info.kp_proc.p_flag & 0x800) != 0;
}

/* 0xa784: dladdr(address).dli_fbase, or NULL on failure. */
void *image_base_containing(void *address);

/* 0x41094 +[mnoIe Ttych]: relevant ARM64 path.
 * Helpers validate readability, Mach-O header, load commands and section bounds.
 * The selected section is __TEXT,__text when no alternative selector is found.
 */
NSData *text_region(struct mach_header_64 *header, bool mapped_from_file) {
    if (!readable(header, 32) || !accepted_macho_magic(header->magic)) return NULL;
    /* 0x6b404 selects LC_MAIN/LC_UNIXTHREAD entry data; neither exists in this dylib. */
    selector = parse_auxiliary_load_command(header);
    section = find_text_section(header, selector, &text_segment_vmaddr); /* 0x74474 */
    if (!section) return NULL;
    void *bytes = mapped_from_file
        ? (char *)header + section->offset
        : (char *)header + section->addr - text_segment_vmaddr;
    if (!readable(bytes, section->size)) return NULL;
    return data_no_copy(bytes, section->size);
}

/* 0x286e4 +[mnoIe ASetH] -> 0x35960 +[mnoIe ASetH1]. */
NSString *disk_text_digest(void) {
    info = dladdr(image_base_containing);
    if (!info.success || !info.filename) return NULL;
    fd = open(info.filename, O_RDONLY);
    if (fd == -1) return NULL;
    if (fstat(fd, &st) == -1 || st.st_size == 0) { close(fd); return NULL; }
    mapping = mmap(NULL, st.st_size, PROT_READ, MAP_SHARED, fd, 0);
    if (mapping == MAP_FAILED) { close(fd); return NULL; }
    header = select_macho_slice(mapping, st.st_size); /* FAT selection: 0x73ec8 */
    NSData *data = header ? text_region(header, true) : NULL;
    NSString *digest = data && data.length ? sha256_lowercase_hex(data) : @"";
    munmap(mapping, st.st_size);
    close(fd);
    return digest;
}

/* 0x7c5fc. a1 is an optional precomputed memory digest. */
bool text_mismatch_signal(NSString *optional_memory_digest) {
    NSString *disk_digest = disk_text_digest();
    if (disk_digest == NULL) return false;
    NSString *memory_digest = optional_memory_digest;
    if (memory_digest == NULL) {
        /* TesTn mode 0 selects the module containing 0xa784.
         * Generated guards surrounding this selection are not represented here. */
        NSData *data = [mnoIe TesTn:0 address:NULL];
        memory_digest = sha256_lowercase_hex(data); /* 0x90f50 -> 0x46000 -> CC_SHA256 */
    }
    return ![disk_digest isEqualToString:memory_digest];
}

/* 0x1234c: short-circuit composition, not evidence of application termination. */
bool combined_signal(NSString *optional_memory_digest) {
    return guarded_process_trace_signal() /* 0x32444, including generated range-checksum guards */
        || exception_port_signal()
        || text_mismatch_signal(optional_memory_digest);
}
