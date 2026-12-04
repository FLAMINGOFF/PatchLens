static const unsigned sample = 7u;

#if PATCHLENS_NEW
static __attribute__((noinline)) int ProbeForRead(const unsigned *value) {
    return value == &sample;
}
#endif

unsigned patchlens_case(unsigned input) {
    const unsigned *value = input == 0u ? 0 : &sample;
#if PATCHLENS_NEW
    if (!ProbeForRead(value)) {
        return (unsigned)-22;
    }
#endif
    return value == 0 ? 0u : *value;
}
