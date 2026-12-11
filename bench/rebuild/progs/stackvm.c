/* stackvm: runs a bytecode program given as hex on stdin (whitespace ignored), prints what it OUTs.
   Opcodes: 01 nn PUSH byte, 02 ADD, 03 SUB, 04 MUL, 05 DIV, 06 DUP, 07 SWAP, 08 DROP, 09 OUT,
   0a aa JMP, 0b aa JZ (pops), 0c HALT, 0d nn nn PUSH16 (big-endian), 0e MOD, 0f LT.
   Values are signed 32-bit, wrapping. Exit 0 on HALT or end of code; errors print a message
   naming the program counter and exit with 10 + error number. At most 100000 steps. */
#include <stdint.h>
#include <stdio.h>

enum { E_STACK_UNDER = 1, E_STACK_OVER, E_DIV0, E_BAD_OP, E_TRUNC, E_STEPS, E_HEX };
static const char *MSG[] = {"", "stack underflow", "stack overflow", "division by zero",
                            "bad opcode", "truncated operand", "step limit", "bad hex"};

static uint8_t code[256];
static int ncode;
static int32_t st[64];
static int sp;

/* @fn load | in: stdin (hex text) | out: 0, or E_HEX on a non-hex character or an odd digit count, or E_TRUNC past 256 bytes | fx: fills the global code[] and ncode */
static int load(void) {
    int c, hi = -1;
    while ((c = getchar()) != EOF) {
        int v;
        if (c == ' ' || c == '\n' || c == '\t' || c == '\r') continue;
        if (c >= '0' && c <= '9') v = c - '0';
        else if (c >= 'a' && c <= 'f') v = c - 'a' + 10;
        else if (c >= 'A' && c <= 'F') v = c - 'A' + 10;
        else return E_HEX;
        if (hi < 0) hi = v;
        else { if (ncode == 256) return E_TRUNC; code[ncode++] = (uint8_t)(hi << 4 | v); hi = -1; }
    }
    return hi < 0 ? 0 : E_HEX;
}

/* @fn run | in: global code[] | out: 0 on HALT or end of code, else an error number ; *where = pc of the failing instruction | fx: pushes and pops the global stack ; prints each OUT value on its own line */
static int run(int *where) {
    int pc = 0;
    for (long steps = 0; pc < ncode; steps++) {
        int op = code[pc], at = pc++;
        int32_t a, b;
        *where = at;
        if (steps >= 100000) return E_STEPS;
        switch (op) {
        case 0x01: if (pc >= ncode) return E_TRUNC; if (sp == 64) return E_STACK_OVER; st[sp++] = code[pc++]; break;
        case 0x0d: if (pc + 1 >= ncode) return E_TRUNC; if (sp == 64) return E_STACK_OVER;
                   st[sp++] = code[pc] << 8 | code[pc + 1]; pc += 2; break;
        case 0x02: case 0x03: case 0x04: case 0x05: case 0x0e: case 0x0f:
            if (sp < 2) return E_STACK_UNDER;
            b = st[--sp]; a = st[--sp];
            if ((op == 0x05 || op == 0x0e) && b == 0) return E_DIV0;
            if ((op == 0x05 || op == 0x0e) && a == INT32_MIN && b == -1) { st[sp++] = op == 0x05 ? a : 0; break; }
            st[sp++] = op == 0x02 ? (int32_t)((uint32_t)a + (uint32_t)b)
                     : op == 0x03 ? (int32_t)((uint32_t)a - (uint32_t)b)
                     : op == 0x04 ? (int32_t)((uint32_t)a * (uint32_t)b)
                     : op == 0x05 ? a / b : op == 0x0e ? a % b : a < b;
            break;
        case 0x06: if (sp < 1) return E_STACK_UNDER; if (sp == 64) return E_STACK_OVER; st[sp] = st[sp - 1]; sp++; break;
        case 0x07: if (sp < 2) return E_STACK_UNDER; a = st[sp - 1]; st[sp - 1] = st[sp - 2]; st[sp - 2] = a; break;
        case 0x08: if (sp < 1) return E_STACK_UNDER; sp--; break;
        case 0x09: if (sp < 1) return E_STACK_UNDER; printf("%d\n", st[--sp]); break;
        case 0x0a: if (pc >= ncode) return E_TRUNC; pc = code[pc]; break;
        case 0x0b: if (pc >= ncode) return E_TRUNC; if (sp < 1) return E_STACK_UNDER;
                   pc = st[--sp] == 0 ? code[pc] : pc + 1; break;
        case 0x0c: return 0;
        default: return E_BAD_OP;
        }
    }
    return 0;
}

/* @fn main | in: stdin (hex bytecode) | out: exit 0, or 10 + error number | fx: prints OUT values ; on error prints "error at <pc>: <message>" to stdout */
int main(void) {
    int where = 0, e = load();
    if (e) { printf("error at load: %s\n", MSG[e]); return 10 + e; }
    e = run(&where);
    if (e) { printf("error at %d: %s\n", where, MSG[e]); return 10 + e; }
    return 0;
}
