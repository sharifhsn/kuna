/* Entry-point fixture: the CRT runs and main's return is the exit status. */
volatile int sink;
int main(void) {
    sink = 42;
    return sink;
}
