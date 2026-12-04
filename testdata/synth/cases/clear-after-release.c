// Record the value that a release would report using a live local slot.
static __attribute__((noinline)) unsigned ExFreePoolWithTag(const volatile unsigned *value) {
    return *value & 255u;
}

unsigned patchlens_case(unsigned input) {
    unsigned slot = input;
    unsigned *volatile reference = &slot;
    unsigned result = ExFreePoolWithTag(reference);
#if PATCHLENS_NEW
    reference = 0;
#endif
    return result;
}
