#include <stddef.h>

#if PATCHLENS_NEW
static __attribute__((noinline)) int memcpy_s(
    unsigned char *destination, size_t capacity, const unsigned char *source, size_t length
) {
    if (length > capacity) {
        return -22;
    }
    for (size_t index = 0; index < length; ++index) {
        destination[index] = source[index];
    }
    return 0;
}
#else
static __attribute__((noinline)) void *memcpy(void *destination, const void *source, size_t length) {
    unsigned char *out = destination;
    const unsigned char *in = source;
    for (size_t index = 0; index < length; ++index) {
        out[index] = in[index];
    }
    return destination;
}
#endif

unsigned patchlens_case(unsigned input) {
    unsigned char source[4] = {(unsigned char)input, 2, 3, 4};
    unsigned char destination[4] = {0};
    size_t length = (input & 3u) + 1u;
#if PATCHLENS_NEW
    if (memcpy_s(destination, sizeof(destination), source, length) != 0) {
        return (unsigned)-22;
    }
#else
    memcpy(destination, source, length);
#endif
    return destination[length - 1u];
}
