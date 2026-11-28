int f(int x) {
    __try {
        if (x) *(volatile int *)0 = 1;
        return x + 1;
    } __except (1) {
        return -1;
    }
}
int g(int x) {
    __try { return x * 2; }
    __finally { x++; }
}
