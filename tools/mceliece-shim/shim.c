/*
 * Test-only native backend for the Classic McEliece suite tests. Not part of the package.
 *
 * Wraps the PQClean "clean" Classic McEliece (Round 4) code with a deterministic randombytes so that
 * keygen and encapsulation are reproducible:
 *
 *   keypair  stdin: seed(32)              stdout: pk || sk
 *   enc      stdin: pk || r(32)           stdout: ct || ss
 *   dec      stdin: ct || sk              stdout: ss
 *   sizes    prints "pk sk ct ss"
 *
 * keypair: the first randombytes call returns the 32-byte seed unchanged. PQClean crypto_kem_keypair
 * makes exactly one 32-byte randombytes call and expands it with SHAKE256, so this is SeededKeyGen(delta)
 * of the Round 4 specification with delta = seed. sk starts with the delta of the attempt that succeeded
 * (equal to seed only when the first attempt succeeds), as the specification requires.
 * enc: randombytes is the SHAKE256 output stream of r (fixed randomness for vectors only).
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "api.h"
#include "fips202.h"

#define CAT_(a, b) a##b
#define CAT(a, b) CAT_(a, b)
#define F(x) CAT(NS, x)

static int mode_keypair = 0;
static uint8_t key_seed[32];
static size_t key_seed_used = 0;
static shake256incctx stream;

int PQCLEAN_randombytes(uint8_t *out, size_t n);
int PQCLEAN_randombytes(uint8_t *out, size_t n) {
  if (mode_keypair) {
    if (key_seed_used + n > 32) {
      fprintf(stderr, "keypair asked for more than 32 random bytes\n");
      exit(3);
    }
    memcpy(out, key_seed + key_seed_used, n);
    key_seed_used += n;
    return 0;
  }
  shake256_inc_squeeze(out, n, &stream);
  return 0;
}

static void read_exact(uint8_t *buf, size_t n) {
  size_t got = 0;
  while (got < n) {
    size_t r = fread(buf + got, 1, n - got, stdin);
    if (r == 0) {
      fprintf(stderr, "short read: wanted %zu got %zu\n", n, got);
      exit(2);
    }
    got += r;
  }
}

int main(int argc, char **argv) {
  const size_t PK = F(CRYPTO_PUBLICKEYBYTES), SK = F(CRYPTO_SECRETKEYBYTES), CT = F(CRYPTO_CIPHERTEXTBYTES), SS = F(CRYPTO_BYTES);
  if (argc != 2) {
    fprintf(stderr, "usage: %s keypair|enc|dec|sizes\n", argv[0]);
    return 1;
  }
  if (strcmp(argv[1], "sizes") == 0) {
    printf("%zu %zu %zu %zu\n", PK, SK, CT, SS);
    return 0;
  }
  uint8_t *pk = malloc(PK), *sk = malloc(SK), ct[512], ss[32], r[32];
  if (!pk || !sk || CT > sizeof(ct) || SS != 32) return 4;
  if (strcmp(argv[1], "keypair") == 0) {
    read_exact(key_seed, 32);
    mode_keypair = 1;
    F(crypto_kem_keypair)(pk, sk);
    fwrite(pk, 1, PK, stdout);
    fwrite(sk, 1, SK, stdout);
  } else if (strcmp(argv[1], "enc") == 0) {
    read_exact(pk, PK);
    read_exact(r, 32);
    shake256_inc_init(&stream);
    shake256_inc_absorb(&stream, r, 32);
    shake256_inc_finalize(&stream);
    F(crypto_kem_enc)(ct, ss, pk);
    fwrite(ct, 1, CT, stdout);
    fwrite(ss, 1, SS, stdout);
  } else if (strcmp(argv[1], "dec") == 0) {
    read_exact(ct, CT);
    read_exact(sk, SK);
    F(crypto_kem_dec)(ss, ct, sk);
    fwrite(ss, 1, SS, stdout);
  } else {
    return 1;
  }
  return fflush(stdout) == 0 ? 0 : 5;
}
