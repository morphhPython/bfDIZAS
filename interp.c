#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* interp.c - brainfuck interpreter, 8-bit wrapping cells.
 * usage: interp program.bf < input > output
 */

static unsigned char *slurp(FILE *f, size_t *len)
{
    size_t cap = 1 << 16, n = 0;
    unsigned char *buf = malloc(cap);
    if (!buf)
        exit(1);
    for (;;) {
        if (n == cap) {
            cap <<= 1;
            buf = realloc(buf, cap);
            if (!buf)
                exit(1);
        }
        size_t got = fread(buf + n, 1, cap - n, f);
        n += got;
        if (got == 0)
            break;
    }
    *len = n;
    return buf;
}

int main(int argc, char **argv)
{
    if (argc < 2) {
        fputs("usage: interp program.bf < input\n", stderr);
        return 2;
    }
    FILE *f = fopen(argv[1], "rb");
    if (!f) {
        perror(argv[1]);
        return 2;
    }
    size_t nsrc;
    unsigned char *src = slurp(f, &nsrc);
    fclose(f);

    unsigned char *ops = malloc(nsrc ? nsrc : 1);
    size_t m = 0;
    for (size_t i = 0; i < nsrc; i++) {
        unsigned char c = src[i];
        if (strchr("><+-.,[]", c))
            ops[m++] = c;
    }
    free(src);

    long *jump = calloc(m ? m : 1, sizeof(long));
    long *stk = malloc((m ? m : 1) * sizeof(long));
    long sp = 0;
    for (size_t i = 0; i < m; i++) {
        if (ops[i] == '[') {
            stk[sp++] = (long)i;
        } else if (ops[i] == ']') {
            if (sp == 0) {
                fputs("interp: unmatched ]\n", stderr);
                return 1;
            }
            long j = stk[--sp];
            jump[i] = j;
            jump[j] = (long)i;
        }
    }
    if (sp != 0) {
        fputs("interp: unmatched [\n", stderr);
        return 1;
    }

    enum { TAPE = 65536 };
    unsigned char *tape = calloc(TAPE, 1);

    size_t cap = 1 << 16, inlen = 0;
    unsigned char *in = malloc(cap);
    if (!in)
        return 1;
    for (;;) {
        if (inlen == cap) {
            cap <<= 1;
            in = realloc(in, cap);
            if (!in)
                return 1;
        }
        size_t got = fread(in + inlen, 1, cap - inlen, stdin);
        inlen += got;
        if (got == 0)
            break;
    }

    size_t p = 0, ii = 0;
    for (size_t ip = 0; ip < m; ip++) {
        switch (ops[ip]) {
        case '>': p = (p + 1) % TAPE; break;
        case '<': p = (p + TAPE - 1) % TAPE; break;
        case '+': tape[p]++; break;
        case '-': tape[p]--; break;
        case '.': putchar(tape[p]); break;
        case ',': tape[p] = ii < inlen ? in[ii++] : 0; break;
        case '[': if (!tape[p]) ip = (size_t)jump[ip]; break;
        case ']': if (tape[p]) ip = (size_t)jump[ip]; break;
        default: break;
        }
    }
    fflush(stdout);
    return 0;
}
