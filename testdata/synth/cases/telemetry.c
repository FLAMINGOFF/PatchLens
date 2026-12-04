#if PATCHLENS_NEW
__attribute__((noinline)) void wil_details_PatchLensLocalTelemetry(void) {
    // A volatile local access retains the call without recording input or state.
    volatile unsigned marker = 0u;
    (void)marker;
}
#endif

unsigned patchlens_case(unsigned input) {
#if PATCHLENS_NEW
    wil_details_PatchLensLocalTelemetry();
#endif
    return (input ^ 0x5au) & 0x7fffu;
}
