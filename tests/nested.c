typedef unsigned U;
U grid(U a,U b) {
    U sum=0;
    for(U i=0;i<a;i++)
        for(U j=0;j<b;j++)
            if (i<3 && j!=2) sum+=i+j;
    return sum;
}
U choose_value(U a,U b){
    U r;
    if (a>3 || b<2) r=a+b;
    else r=a^b;
    return r;
}
int sample_signed(const short *a,U index){return a[index];}
U sample_byte(const unsigned char *a,U index){return a[index];}
U positive(int a){return a>0;}
U adjusted(U a,U b){
    U saved=a;
    if (b>4) saved=a;
    return saved+b;
}
