static __attribute__((noinline)) unsigned LegacyMode(unsigned input) {
    return input & 7u;
}

#if PATCHLENS_NEW
static __attribute__((noinline)) int Feature_1234__private_IsEnabled(unsigned selector) {
    return (selector & 1u) != 0u;
}

static __attribute__((noinline)) unsigned EnabledMode(unsigned input) {
    return input & 15u;
}
#endif

unsigned patchlens_case(unsigned input) {
#if PATCHLENS_NEW
    if (Feature_1234__private_IsEnabled(input)) {
        return EnabledMode(input);
    }
#endif
    return LegacyMode(input);
}
