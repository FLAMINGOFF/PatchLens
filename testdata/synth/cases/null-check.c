static const unsigned sample = 17u;

static __attribute__((noinline)) const unsigned *SelectSample(unsigned selector) {
    return selector == 0u ? 0 : &sample;
}

static __attribute__((noinline)) unsigned ReadOptional(const unsigned *value) {
    return value == 0 ? 0u : *value;
}

unsigned patchlens_case(unsigned input) {
    const unsigned *value = SelectSample(input);
#if PATCHLENS_NEW
    if (value == 0) {
        return (unsigned)-22;
    }
#endif
    return ReadOptional(value);
}
