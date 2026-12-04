static __attribute__((noinline)) unsigned AcceptedValue(unsigned input) {
    return input & 63u;
}

unsigned patchlens_case(unsigned input) {
#if PATCHLENS_NEW
    if (input > 24u) {
#else
    if ((int)input > 24) {
#endif
        return (unsigned)-22;
    }
    return AcceptedValue(input);
}
