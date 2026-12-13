extern int external_number(int);
__attribute__((noinline)) static int internal_sum(int a, int b) { return a + b; }
int public_sum(int a) { return external_number(internal_sum(a, 2)) + 1; }
