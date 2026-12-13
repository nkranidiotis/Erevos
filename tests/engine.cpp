struct Point { int x; int y; };
struct Box { int bias; Point *point; };
struct Scale {
    virtual int apply(int x) { return x * 2; }
    virtual int adjust(int x) { return x + 3; }
};
#define API extern "C" __declspec(dllexport) __declspec(noinline)
API int read_point(Box *b) { return b->point->x + b->point->y + b->bias; }
API int with_offset(int n) { volatile int offset = 19; return n + offset; }
API int forward_value(int n) { return with_offset(n) + 1; }
API int choose_value(unsigned n) { return n > 12 ? n - 4 : n; }
API int virtual_value(Scale *s, int n) { return s->adjust(n) + 1; }
API Scale *make_scale(Scale *s) { *s = Scale(); return s; }
extern "C" __declspec(dllexport) Scale instance; 
Scale instance;
