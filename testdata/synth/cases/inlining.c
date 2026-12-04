#if PATCHLENS_NEW
#define INLINE_POLICY inline __attribute__((always_inline))
#else
#define INLINE_POLICY __attribute__((noinline))
#endif

static INLINE_POLICY unsigned patchlens_inline_step(unsigned value) {
    return (value ^ 0x29u) * 3u;
}

unsigned patchlens_case(unsigned input) {
    return patchlens_inline_step(input) & 0x7fffu;
}
