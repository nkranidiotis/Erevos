struct Point { int x,y; };
__attribute__((visibility("default"),noinline)) int sum_point(const struct Point *p) {
    return p->x + p->y;
}
__attribute__((visibility("default"),noinline)) int add_numbers(int a, int b) {
    return a + b;
}
__attribute__((visibility("default"))) const char *description(void) {
    return "https://portable.example.invalid";
}
