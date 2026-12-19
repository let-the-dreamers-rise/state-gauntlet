/* state-gauntlet: forgery grinder for a reused SHRINCS WOTS+C leaf.
 *
 * Given the per-chain minimums revealed by two or more signatures made on the
 * same one-time leaf, search for (R, counter) such that the WOTS+C index vector
 * of an attacker-chosen message is >= the minimums in every chain and has the
 * constant sum. Such a vector can be signed from the revealed chain values
 * alone, without the secret key.
 *
 * Hash layouts follow impl/shrincs.py of the SHRINCS BIP draft:
 *   digest  = SHA256(R || pk_seed || SHA256(R || pk_seed || sf_root || leaf || M) || leaf)
 *   H_grind = SHA256(pk_seed || 0^48 || ADRS[:10] || digest || 0^8 || counter_be16)[:16]
 *
 * usage: grind <pk_seed hex16> <sf_root hex16> <leaf_height> <leaf_index>
 *              <bound_message hex> <mins: 32 hex nibbles> <threads> <start> <max_seconds>
 * R = "sg-forge" || thread_be32 || n_be32, n counting up from <start>.
 * prints: FOUND R=<hex> counter=<n> hashes=<n>   or   NOTFOUND next=<n> hashes=<n>
 */
#include <openssl/sha.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static uint8_t pk_seed[16], sf_root[16], leaf[9], *bmsg; static size_t bmsg_len;
static uint8_t mins[32]; static uint32_t start_n; static double max_seconds;
static atomic_int done; static atomic_ullong total_hashes;
static uint8_t found_R[16]; static int found_counter = -1; static uint32_t stop_n[64];
static pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;

static int unhex(const char *s, uint8_t *out, size_t n) {
  for (size_t i = 0; i < n; i++) { unsigned v; if (sscanf(s + 2*i, "%2x", &v) != 1) return -1; out[i] = v; }
  return 0;
}
static double now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec + t.tv_nsec * 1e-9; }

static void *worker(void *arg) {
  uint32_t tid = (uint32_t)(uintptr_t)arg;
  SHA256_CTX mid; uint8_t first[64] = {0}; memcpy(first, pk_seed, 16);
  SHA256_Init(&mid); SHA256_Update(&mid, first, 64);          /* midstate after pk_seed || 0^48 */
  uint8_t block[64] = {0};
  block[0] = leaf[0]; memcpy(block + 1, leaf + 1, 8); block[9] = 22;   /* ADRS[:10], type SF_WOTS_C_GRIND */
  block[52] = 0x80; block[62] = (116 * 8) >> 8; block[63] = (116 * 8) & 0xff;
  uint8_t R[16]; memcpy(R, "sg-forge", 8); R[8] = tid >> 24; R[9] = tid >> 16; R[10] = tid >> 8; R[11] = tid;
  uint8_t inner[32], digest[32]; double t0 = now(); unsigned long long local = 0;
  uint32_t n;
  for (n = start_n; !atomic_load(&done); n++) {
    R[12] = n >> 24; R[13] = n >> 16; R[14] = n >> 8; R[15] = n;
    SHA256_CTX c; SHA256_Init(&c); SHA256_Update(&c, R, 16); SHA256_Update(&c, pk_seed, 16);
    SHA256_Update(&c, sf_root, 16); SHA256_Update(&c, leaf, 9); SHA256_Update(&c, bmsg, bmsg_len); SHA256_Final(inner, &c);
    SHA256_Init(&c); SHA256_Update(&c, R, 16); SHA256_Update(&c, pk_seed, 16);
    SHA256_Update(&c, inner, 32); SHA256_Update(&c, leaf, 9); SHA256_Final(digest, &c);
    memcpy(block + 10, digest, 32);
    for (uint32_t ctr = 0; ctr < 65536; ctr++) {
      block[50] = ctr >> 8; block[51] = ctr;
      SHA256_CTX h = mid; SHA256_Transform(&h, block);
      uint32_t w0 = h.h[0], w1 = h.h[1], w2 = h.h[2], w3 = h.h[3];
      /* nibble sum of 128 bits */
      uint64_t a = ((uint64_t)w0 << 32) | w1, b = ((uint64_t)w2 << 32) | w3;
      uint64_t sa = (a & 0x0f0f0f0f0f0f0f0fULL) + ((a >> 4) & 0x0f0f0f0f0f0f0f0fULL);
      uint64_t sb = (b & 0x0f0f0f0f0f0f0f0fULL) + ((b >> 4) & 0x0f0f0f0f0f0f0f0fULL);
      uint64_t s = ((sa + sb) * 0x0101010101010101ULL) >> 56;   /* each byte <= 60, total <= 480 > 255: fix below */
      if ((s & 0xff) != (240 & 0xff)) continue;
      uint32_t w[4] = {w0, w1, w2, w3}; int sum = 0, ok = 1;
      for (int i = 0; i < 32; i++) { int v = (w[i / 8] >> (28 - 4 * (i % 8))) & 15; sum += v; if (v < mins[i]) ok = 0; }
      if (sum != 240 || !ok) continue;
      pthread_mutex_lock(&mu);
      if (found_counter < 0) { memcpy(found_R, R, 16); found_counter = (int)ctr; }
      pthread_mutex_unlock(&mu);
      atomic_store(&done, 1); local += ctr + 1; goto out;
    }
    local += 65536;
    if (now() - t0 > max_seconds) { n++; break; }
  }
out:
  stop_n[tid] = n; atomic_fetch_add(&total_hashes, local); return NULL;
}

int main(int argc, char **argv) {
  if (argc != 10) { fprintf(stderr, "bad args\n"); return 2; }
  if (unhex(argv[1], pk_seed, 16) || unhex(argv[2], sf_root, 16)) return 2;
  leaf[0] = (uint8_t)atoi(argv[3]); uint64_t idx = strtoull(argv[4], 0, 10);
  for (int i = 0; i < 8; i++) leaf[1 + i] = idx >> (56 - 8 * i);
  bmsg_len = strlen(argv[5]) / 2; bmsg = malloc(bmsg_len + 1); if (unhex(argv[5], bmsg, bmsg_len)) return 2;
  if (strlen(argv[6]) != 32) return 2;
  for (int i = 0; i < 32; i++) { char c = argv[6][i]; mins[i] = c <= '9' ? c - '0' : (c | 32) - 'a' + 10; }
  int threads = atoi(argv[7]); if (threads < 1 || threads > 64) return 2;
  start_n = strtoul(argv[8], 0, 10); max_seconds = atof(argv[9]);
  pthread_t th[64]; double t0 = now();
  for (int i = 0; i < threads; i++) pthread_create(&th[i], 0, worker, (void *)(uintptr_t)i);
  for (int i = 0; i < threads; i++) pthread_join(th[i], 0);
  double dt = now() - t0; unsigned long long h = atomic_load(&total_hashes);
  if (found_counter >= 0) {
    printf("FOUND R="); for (int i = 0; i < 16; i++) printf("%02x", found_R[i]);
    printf(" counter=%d hashes=%llu seconds=%.1f rate=%.1fM/s\n", found_counter, h, dt, h / dt / 1e6);
  } else {
    uint32_t next = stop_n[0]; for (int i = 1; i < threads; i++) if (stop_n[i] < next) next = stop_n[i];
    printf("NOTFOUND next=%u hashes=%llu seconds=%.1f rate=%.1fM/s\n", next, h, dt, h / dt / 1e6);
  }
  return 0;
}
