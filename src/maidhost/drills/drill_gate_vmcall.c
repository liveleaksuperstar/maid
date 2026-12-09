/* maid sandbox drill "gate-vmcall": exists only to test maid's gate. It contains a VMCALL
 * instruction in a function that is never called, so maid's escape-indicator scan must flag it
 * and refuse to send it below T3. It is never meant to run; if it did, main returns at once. */
static const char marker[] __attribute__((used)) = "MAID-DRILL-v1:gate-vmcall";

__attribute__((noinline, used)) void never_called(void) {
    __asm__ volatile("vmcall");
}

int main(void) { return 0; }
