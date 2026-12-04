__attribute__((noinline)) static unsigned mix(unsigned value) {
    return (value ^ 0x37u) * 5u;
}

unsigned patchlens_case(unsigned input) {
    return (mix(input) + 0x21u) & 0x7fffu;
}
