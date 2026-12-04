unsigned patchlens_case(unsigned input) {
    volatile unsigned char buffer[16];
    unsigned slot = input & 15u;
    buffer[slot] = (unsigned char)(input >> 4);
    return buffer[slot];
}
