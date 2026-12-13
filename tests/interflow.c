/* Benign arithmetic, built as shared libraries for static inspection only. */
#define LOCAL __attribute__((noinline, visibility("hidden")))
typedef unsigned U;
LOCAL U increment(U x) { return x+1; }
LOCAL U second(U x) { return increment(x)+1; }
LOCAL U third(U x) { return second(x)+1; }
LOCAL U fourth(U x) { return third(x)+1; }
LOCAL U fifth(U x) { return fourth(x)+1; }
U example(U x) { return fifth(x)+1; }
U known(void) { return fifth(37)+1; }
