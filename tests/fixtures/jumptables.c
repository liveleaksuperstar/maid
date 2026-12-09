/* Jump-table shapes for maid's recovery tests. Built and read statically; never run. */
#define N __attribute__((noinline))
volatile int sink;
N void h0(void){sink=0;} N void h1(void){sink=1;} N void h2(void){sink=2;} N void h3(void){sink=3;}
N void h4(void){sink=4;} N void h5(void){sink=5;} N void h6(void){sink=6;} N void h7(void){sink=7;}
N void h8(void){sink=8;} N void h9(void){sink=9;} N void h10(void){sink=10;} N void h11(void){sink=11;}

/* dense switch, a call per case */
N int calls(int x) {
  switch (x) { case 0: h0(); break; case 1: h1(); break; case 2: h2(); break; case 3: h3(); break;
               case 4: h4(); break; case 5: h5(); break; case 6: h6(); break; default: return -1; }
  return 0;
}
/* biased range: index has a constant subtracted */
N int biased(int x) {
  switch (x) { case 100: h0(); break; case 101: h1(); break; case 103: h2(); break; case 104: h3(); break;
               case 105: h4(); break; case 107: h5(); break; case 108: h6(); break; default: h7(); }
  return x;
}
/* characters: signed char index */
N int chars(char c) {
  switch (c) { case 'a': h0(); return 1; case 'b': h1(); return 2; case 'd': h2(); return 3;
               case 'e': h3(); return 4; case 'g': h4(); return 5; case 'h': h5(); return 6;
               case 'j': h6(); return 7; }
  return 0;
}
/* 64-bit index */
N long wide(unsigned long x) {
  switch (x) { case 0: h8(); break; case 1: h9(); break; case 2: h10(); break; case 3: h11(); break;
               case 4: h0(); break; case 5: h1(); break; case 6: h2(); break; }
  return (long)x;
}
/* a nested switch */
N int nested(int a, int b) {
  switch (a) {
  case 0: switch (b) { case 0: h0(); break; case 1: h1(); break; case 2: h2(); break; case 3: h3(); break;
                       case 4: h4(); break; case 5: h5(); break; } break;
  case 1: h6(); break; case 2: h7(); break; case 3: h8(); break; case 4: h9(); break; case 5: h10(); break;
  }
  return 0;
}
/* a bytecode interpreter with an indexed pc (clang keeps pc as an index) */
N int interp(const unsigned char *code, int n) {
  int acc = 0, i = 0, st[8], sp = 0;
  while (i < n) {
    switch (code[i++]) {
    case 0: return acc;
    case 1: acc += code[i++]; break;
    case 2: acc -= code[i++]; break;
    case 3: acc *= 5; h0(); break;
    case 4: st[sp++ & 7] = acc; h1(); break;
    case 5: acc = st[--sp & 7]; h2(); break;
    case 6: acc ^= code[i++]; break;
    case 7: acc = -acc; h3(); break;
    case 8: acc >>= 1; h4(); break;
    case 9: i += (signed char)code[i]; break;
    case 10: h5(); break;
    case 11: acc |= 1; h6(); break;
    case 12: acc &= 0xff; h7(); break;
    default: return -1;
    }
  }
  return acc;
}
/* direct-threaded interpreter: computed goto, no bounds check */
N int threaded(const unsigned char *pc) {
  static void *ops[] = {&&op_halt, &&op_inc, &&op_dec, &&op_call0, &&op_call1, &&op_call2, &&op_neg, &&op_dbl};
  int acc = 0;
#define NEXT goto *ops[*pc++ & 7]
  NEXT;
op_halt: return acc;
op_inc: acc++; NEXT;
op_dec: acc--; NEXT;
op_call0: h8(); NEXT;
op_call1: h9(); NEXT;
op_call2: h10(); NEXT;
op_neg: acc = -acc; NEXT;
op_dbl: acc *= 2; NEXT;
}
/* a switch whose cases fall through and share code */
N int fall(int x) {
  int r = 0;
  switch (x) { case 0: r += 1; case 1: h0(); r += 2; break; case 2: case 3: h1(); break;
               case 4: r = 9; case 5: h2(); break; case 6: h3(); case 7: h4(); break; case 8: h5(); break; }
  return r;
}
static const unsigned char prog[] = {1, 5, 3, 6, 0x55, 0};
int main(int c, char **v) {
  return calls(c) + biased(c) + chars(v[0][0]) + (int)wide(c) + nested(c, c) + interp(prog, 6) + threaded(prog) + fall(c);
}
