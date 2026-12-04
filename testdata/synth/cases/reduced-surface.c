#if !PATCHLENS_NEW
static __attribute__((noinline)) unsigned LegacyAction(unsigned selector) {
    volatile unsigned recorded = selector;
    return recorded + 1u;
}
#endif

unsigned patchlens_case(unsigned input) {
    if (input == 7u) {
#if PATCHLENS_NEW
        return (unsigned)-22;
#else
        return LegacyAction(input);
#endif
    }
    return input & 63u;
}
