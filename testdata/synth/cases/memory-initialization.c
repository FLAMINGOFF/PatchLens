#if PATCHLENS_NEW
static __attribute__((noinline)) void RtlZeroMemory(volatile unsigned char *bytes) {
    for (unsigned index = 0; index < 4u; ++index) {
        bytes[index] = 0;
    }
}
#endif

unsigned patchlens_case(unsigned input) {
    volatile unsigned char scratch[4] = {1, 2, 3, 4};
#if PATCHLENS_NEW
    RtlZeroMemory(scratch);
#endif
    return scratch[input & 3u];
}
