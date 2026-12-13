struct Basic { virtual int read() { return 1; } };
struct Middle : Basic { int read() override { return 2; } };
struct Other { virtual int other() { return 3; } };
struct Combined : Middle, Other {
    int read() override { return 4; }
    int other() override { return 5; }
};
extern "C" __declspec(dllexport) Combined sample;
Combined sample;

