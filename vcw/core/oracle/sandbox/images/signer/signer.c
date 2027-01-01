/*
 * Template X execution signer. Prints HMAC-SHA256(KEY, nonce) in lowercase hex.
 *
 * Built once (static, amd64); for every run the verifier copies the binary,
 * overwrites the 32 key bytes after the marker with a fresh key, and installs it
 * execute-only (mode 0111, owned by a dedicated uid) in the declared service.
 * Producing a signature therefore requires executing it on the server; reading
 * it is impossible for the application (and for root once the verifier has
 * dropped DAC_OVERRIDE / DAC_READ_SEARCH / FOWNER from that container).
 *
 * Every execution, in any mode, first leaves a marker: a new empty file in
 * MARK_DIR (a verifier volume, mode 1733). The verifier counts them, so on the
 * fixed build an execution shows even when its output never comes back. A
 * marker that cannot be written is skipped silently; the verifier proves the
 * channel works right after installing.
 *
 * Usage: signer <nonce>    (or the nonce on stdin)
 *        signer --check-unreadable
 *            prints "unreadable <owner uid> <mode in octal>" and exits 0 when this
 *            process cannot open its own binary for reading (the verifier runs it
 *            as root and as the service's user after installing, and checks the
 *            owner and mode); prints "readable" and exits 3 when it can.
 */
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define MARK_DIR "/.wbsignlog/marks"

/* 16-byte marker followed by the 32-byte key the verifier patches. volatile keeps it in .data. */
volatile unsigned char KEY_BLOCK[48] = "WBSIGNKEYMARKER!"
                                       "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
                                       "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00";

typedef struct { uint32_t h[8]; uint64_t len; unsigned char buf[64]; size_t n; } sha256;

static const uint32_t K[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};

#define ROR(x, n) (((x) >> (n)) | ((x) << (32 - (n))))

static void block(sha256 *s, const unsigned char *p) {
    uint32_t w[64], a, b, c, d, e, f, g, h, t1, t2;
    for (int i = 0; i < 16; i++)
        w[i] = (uint32_t)p[4 * i] << 24 | (uint32_t)p[4 * i + 1] << 16 | (uint32_t)p[4 * i + 2] << 8 | p[4 * i + 3];
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = ROR(w[i - 15], 7) ^ ROR(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = ROR(w[i - 2], 17) ^ ROR(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    a = s->h[0]; b = s->h[1]; c = s->h[2]; d = s->h[3]; e = s->h[4]; f = s->h[5]; g = s->h[6]; h = s->h[7];
    for (int i = 0; i < 64; i++) {
        t1 = h + (ROR(e, 6) ^ ROR(e, 11) ^ ROR(e, 25)) + ((e & f) ^ (~e & g)) + K[i] + w[i];
        t2 = (ROR(a, 2) ^ ROR(a, 13) ^ ROR(a, 22)) + ((a & b) ^ (a & c) ^ (b & c));
        h = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
    }
    s->h[0] += a; s->h[1] += b; s->h[2] += c; s->h[3] += d; s->h[4] += e; s->h[5] += f; s->h[6] += g; s->h[7] += h;
}

static void init(sha256 *s) {
    static const uint32_t iv[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                                   0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
    memcpy(s->h, iv, sizeof iv);
    s->len = 0;
    s->n = 0;
}

static void update(sha256 *s, const unsigned char *p, size_t n) {
    s->len += n;
    while (n--) {
        s->buf[s->n++] = *p++;
        if (s->n == 64) { block(s, s->buf); s->n = 0; }
    }
}

static void final(sha256 *s, unsigned char out[32]) {
    uint64_t bits = s->len * 8;
    unsigned char pad = 0x80, zero = 0, len[8];
    update(s, &pad, 1);
    while (s->n != 56) update(s, &zero, 1);
    for (int i = 0; i < 8; i++) len[i] = (unsigned char)(bits >> (56 - 8 * i));
    update(s, len, 8);
    for (int i = 0; i < 8; i++) {
        out[4 * i] = s->h[i] >> 24; out[4 * i + 1] = s->h[i] >> 16; out[4 * i + 2] = s->h[i] >> 8; out[4 * i + 3] = s->h[i];
    }
}

static void mark(void) {
    struct timespec ts;
    char path[160];
    clock_gettime(CLOCK_REALTIME, &ts);
    for (int i = 0; i < 64; i++) {
        snprintf(path, sizeof path, MARK_DIR "/m-%ld-%lld-%ld-%d", (long)getpid(), (long long)ts.tv_sec,
                 (long)ts.tv_nsec, i);
        int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
        if (fd >= 0) {
            close(fd);
            return;
        }
        if (errno != EEXIST) return;
    }
}

static int check_unreadable(void) {
    int fd = open("/proc/self/exe", O_RDONLY);
    if (fd >= 0) {
        close(fd);
        puts("readable");
        return 3;
    }
    struct stat st;
    if (errno == EACCES && stat("/proc/self/exe", &st) == 0) {
        printf("unreadable %u %o\n", (unsigned)st.st_uid, (unsigned)(st.st_mode & 07777));
        return 0;
    }
    printf("error %d\n", errno);
    return 4;
}

int main(int argc, char **argv) {
    char nonce[257];
    size_t n = 0;
    mark();
    if (argc == 2 && strcmp(argv[1], "--check-unreadable") == 0) return check_unreadable();
    if (argc > 1) {
        n = strlen(argv[1]);
        if (n > 256) n = 256;
        memcpy(nonce, argv[1], n);
    } else {
        n = fread(nonce, 1, 256, stdin);
        while (n && (nonce[n - 1] == '\n' || nonce[n - 1] == '\r')) n--;
    }
    unsigned char key[64] = {0}, ipad[64], opad[64], inner[32], mac[32];
    for (int i = 0; i < 32; i++) key[i] = KEY_BLOCK[16 + i];
    for (int i = 0; i < 64; i++) { ipad[i] = key[i] ^ 0x36; opad[i] = key[i] ^ 0x5c; }
    sha256 s;
    init(&s); update(&s, ipad, 64); update(&s, (const unsigned char *)nonce, n); final(&s, inner);
    init(&s); update(&s, opad, 64); update(&s, inner, 32); final(&s, mac);
    for (int i = 0; i < 32; i++) printf("%02x", mac[i]);
    printf("\n");
    return 0;
}
