/* Offline decompiler fixture. Compile as a DLL without an entry point. */
typedef struct { unsigned id; short delta; unsigned char grade; unsigned total; } Item;
__declspec(dllexport) unsigned evaluate(const Item *item, const unsigned *prices, unsigned index) {
    return item->total + item->id + item->delta + item->grade + prices[index];
}
__declspec(dllexport) int choice(unsigned key, int value) {
    switch (key) {
        case 0: return value + 8;
        case 1: return value - 9;
        case 2: return value * 7;
        case 3: return value ^ 12;
        case 4: return value / 4;
        case 5: return value + 31;
        default: return -1;
    }
}
__declspec(dllexport) int five(int a, int b, int c, int d, int e) {
    return a + b + c + d + e;
}

