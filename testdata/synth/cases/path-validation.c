#if PATCHLENS_NEW
static __attribute__((noinline)) int IsParentComponent(const char *component) {
    return component[0] == '.' && component[1] == '.' && component[2] == '\0';
}
#endif

unsigned patchlens_case(unsigned input) {
    const char *component = input == 0u ? ".." : "leaf";
#if PATCHLENS_NEW
    if (IsParentComponent(component)) {
        return (unsigned)-22;
    }
#endif
    return (unsigned char)component[0];
}
