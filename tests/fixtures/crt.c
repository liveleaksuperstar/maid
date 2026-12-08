/* A stand-in C runtime DLL so tests can link PE executables without a Windows SDK. */
__declspec(dllexport) int puts(const char *s) { (void)s; return 0; }
__declspec(dllexport) int strcmp(const char *a, const char *b) { while (*a && *a == *b) { a++; b++; } return *a - *b; }
__declspec(dllexport) int printf(const char *f, ...) { (void)f; return 0; }
__declspec(dllexport) void exit(int c) { (void)c; for (;;) {} }
