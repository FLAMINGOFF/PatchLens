#if defined(_WIN32)
unsigned long long __security_cookie = 0x0163B17CB5A52005ULL;

void __security_check_cookie(unsigned long long value) {
    if (value != __security_cookie) {
        __builtin_trap();
    }
}
#else
unsigned long __stack_chk_guard = 0x0163B17CB5A52005UL;

__attribute__((noreturn)) void __stack_chk_fail(void) {
    __builtin_trap();
}
#endif

#define SHARED_FUNCTION(index, salt)                            \
    __attribute__((used, noinline))                             \
    unsigned patchlens_shared_##index(unsigned input) {         \
        return (input ^ ((salt) * 37u)) + (salt) * 17u;           \
    }

SHARED_FUNCTION(00, 1u)
SHARED_FUNCTION(01, 2u)
SHARED_FUNCTION(02, 3u)
SHARED_FUNCTION(03, 4u)
SHARED_FUNCTION(04, 5u)
SHARED_FUNCTION(05, 6u)
SHARED_FUNCTION(06, 7u)
SHARED_FUNCTION(07, 8u)
SHARED_FUNCTION(08, 9u)
SHARED_FUNCTION(09, 10u)
SHARED_FUNCTION(10, 11u)
SHARED_FUNCTION(11, 12u)
SHARED_FUNCTION(12, 13u)
SHARED_FUNCTION(13, 14u)
SHARED_FUNCTION(14, 15u)
SHARED_FUNCTION(15, 16u)
SHARED_FUNCTION(16, 17u)
SHARED_FUNCTION(17, 18u)
SHARED_FUNCTION(18, 19u)
SHARED_FUNCTION(19, 20u)
SHARED_FUNCTION(20, 21u)
SHARED_FUNCTION(21, 22u)
