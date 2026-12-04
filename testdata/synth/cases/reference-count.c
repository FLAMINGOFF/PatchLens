#if PATCHLENS_NEW
static __attribute__((noinline)) void ObReferenceObject(volatile unsigned *references) {
    *references += 1u;
}

static __attribute__((noinline)) void ObDereferenceObject(volatile unsigned *references) {
    *references -= 1u;
}
#endif

unsigned patchlens_case(unsigned input) {
    volatile unsigned references = 1u;
#if PATCHLENS_NEW
    ObReferenceObject(&references);
#endif
    unsigned value = (input & 63u) + references;
#if PATCHLENS_NEW
    ObDereferenceObject(&references);
#endif
    return value;
}
