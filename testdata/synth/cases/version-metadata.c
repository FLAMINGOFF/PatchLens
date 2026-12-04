#if PATCHLENS_NEW
#define SYNTH_VERSION "1.0.1"
#else
#define SYNTH_VERSION "1.0.0"
#endif

const volatile char patchlens_version_metadata[] = "PATCHLENS_SYNTH_VERSION=" SYNTH_VERSION;

unsigned patchlens_case(unsigned input) {
    (void)patchlens_version_metadata[0];
    return input;
}
