/* Compile twice, the second time with /DREVISION. Read as PE data only. */
#define PUBLIC __declspec(dllexport) __declspec(noinline)
PUBLIC unsigned sum(unsigned left, unsigned right) {return left+right;}
PUBLIC unsigned total(unsigned price, unsigned count) {
    unsigned subtotal = price * count;
#ifdef REVISION
    if (subtotal > 120) subtotal -= 10;
    return subtotal + 4;
#else
    if (subtotal > 100) subtotal -= 5;
    return subtotal + 2;
#endif
}
PUBLIC unsigned reduce(unsigned a, unsigned b) {return a ^ b;}
#ifdef REVISION
PUBLIC unsigned round_up(unsigned amount){return (amount+3) & ~3u;}
#else
PUBLIC unsigned twice(unsigned value){return value*2;}
#endif
PUBLIC unsigned invoice(unsigned a, unsigned b) {return total(a,b) + sum(a,b);}

