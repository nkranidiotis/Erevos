/* Compile for each Windows ARM target. Static test inputs only. */
__declspec(dllexport) __declspec(noinline) int adjust(int value, int bias) {
    return value + bias;
}
__declspec(dllexport) int total(const int *values, unsigned count) {
    int sum = 0;
    for (unsigned i = 0; i < count; ++i)
        sum += adjust(values[i], 3);
    return sum;
}
