/* A small bytecode interpreter, for vm tasks. Built and read statically; never run. */
__attribute__((noinline)) int run(const unsigned char *pc) {
    int acc = 0, sp = 0, st[16];
    for (;;) {
        switch (*pc++) {
        case 0: return acc;
        case 1: acc += pc[0]; pc++; break;
        case 2: acc -= pc[0]; pc++; break;
        case 3: acc *= 3; break;
        case 4: st[sp++ & 15] = acc; break;
        case 5: acc = st[--sp & 15]; break;
        case 6: acc ^= pc[0]; pc++; break;
        case 7: acc = -acc; break;
        case 8: acc >>= 1; break;
        case 9: pc += (signed char)pc[0]; break;
        default: return -1;
        }
    }
}
const unsigned char prog[] = {1, 5, 3, 6, 0x55, 0};
int main(void) { return run(prog); }
