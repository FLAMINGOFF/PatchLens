static __attribute__((noinline)) unsigned CountValue(unsigned length) {
    return (length & 63u) + 1u;
}

unsigned patchlens_case(unsigned input) {
#if PATCHLENS_NEW
    if (input > 32u) {
        return (unsigned)-22;
    }
#endif
    return CountValue(input);
}
