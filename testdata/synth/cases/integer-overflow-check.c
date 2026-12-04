#if PATCHLENS_NEW
static __attribute__((noinline)) int RtlULongAdd(unsigned left, unsigned right, unsigned *result) {
    if (right > ~0u - left) {
        return -22;
    }
    *result = left + right;
    return 0;
}
#endif

unsigned patchlens_case(unsigned input) {
    unsigned step = ((input >> 8) & 15u) + 1u;
#if PATCHLENS_NEW
    unsigned total;
    if (RtlULongAdd(input, step, &total) != 0) {
        return (unsigned)-22;
    }
    return total & 255u;
#else
    return (input + step) & 255u;
#endif
}
