/* Non-cryptographic string hashes whose constants are only distinctive next to their operation. */
unsigned djb2(const char *s) { unsigned h = 5381; int c; while ((c = *s++)) h = ((h << 5) + h) + c; return h; }
unsigned fnv1a(const char *s) { unsigned h = 2166136261u; while (*s) { h ^= (unsigned char)*s++; h *= 16777619u; } return h; }
unsigned long sdbm(const char *s) { unsigned long h = 0; int c; while ((c = *s++)) h = c + (h << 6) + (h << 16) - h; return h; }
int main(int argc, char **argv) { (void)argc; return (int)(djb2(argv[0]) ^ fnv1a(argv[0]) ^ sdbm(argv[0])); }
