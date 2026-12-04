#if PATCHLENS_NEW
static __attribute__((noinline)) int SeAccessCheck(unsigned role) {
    return (role & 1u) != 0u;
}
#endif

unsigned patchlens_case(unsigned input) {
#if PATCHLENS_NEW
    if (!SeAccessCheck(input)) {
        return (unsigned)-13;
    }
#endif
    return 19u + (input & 7u);
}
