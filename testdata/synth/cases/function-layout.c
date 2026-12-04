#define DEFINE_LAYOUT_FUNCTION(name, offset) \
    __attribute__((noinline)) unsigned name(unsigned value) { \
        return value * 3u + (offset); \
    }

#if PATCHLENS_NEW
DEFINE_LAYOUT_FUNCTION(patchlens_layout_second, 11u)
DEFINE_LAYOUT_FUNCTION(patchlens_layout_first, 7u)
#else
DEFINE_LAYOUT_FUNCTION(patchlens_layout_first, 7u)
DEFINE_LAYOUT_FUNCTION(patchlens_layout_second, 11u)
#endif

unsigned patchlens_case(unsigned input) {
    unsigned result = patchlens_layout_first(input);
    return patchlens_layout_second(result) & 0x7fffu;
}
