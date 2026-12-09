// The C verifier as a command-line filter, for cross-checks with other signers (the Python
// reference host/leansphincs_ref.py, the device, the Rust oracle).
//
//   ls_verify_cli < lines
//
// Each input line is "pk msg sig [anything]" in hex (32, 32 and LS_SIG_BYTES bytes); further
// fields are ignored. One output line per input line:
//   accept idx=<leaf index> permutations=<n>
//   reject reason=<encoding|root> idx=<leaf index> permutations=<n>
//   error <what>            (a malformed line)
// The exit code is 0 when every line was well formed (accepted or not).

#include "ls_test_util.h"
#include "ls_verify.h"

// Decodes exactly len bytes from a hex token of n characters. Returns 0 on any mismatch.
static int token_bytes(uint8_t *out, size_t len, const char *token, size_t n) {
    if (n != 2 * len) return 0;
    for (size_t i = 0; i < len; i++) {
        int hi = hex_digit(token[2 * i]), lo = hex_digit(token[2 * i + 1]);
        if (hi < 0 || lo < 0) return 0;
        out[i] = (uint8_t) (hi * 16 + lo);
    }
    return 1;
}

int main(void) {
    static char    line[2 * LS_SIG_BYTES + 4096];
    static uint8_t sig[LS_SIG_BYTES];
    uint8_t        pk[LS_PK_BYTES], msg[LS_MSG_BYTES];
    int            malformed = 0;
    keccak_setup();
    while (fgets(line, sizeof(line), stdin) != NULL) {
        const char *pk_hex = line + strspn(line, " \t");
        size_t      pk_len = strcspn(pk_hex, " \t\r\n");
        const char *msg_hex = pk_hex + pk_len + strspn(pk_hex + pk_len, " \t");
        size_t      msg_len = strcspn(msg_hex, " \t\r\n");
        const char *sig_hex = msg_hex + msg_len + strspn(msg_hex + msg_len, " \t");
        size_t      sig_len = strcspn(sig_hex, " \t\r\n");
        if (pk_len == 0) continue;  // an empty line
        if (!token_bytes(pk, LS_PK_BYTES, pk_hex, pk_len) || !token_bytes(msg, LS_MSG_BYTES, msg_hex, msg_len) ||
            !token_bytes(sig, LS_SIG_BYTES, sig_hex, sig_len)) {
            printf("error expected hex of %d, %d and %d bytes\n", LS_PK_BYTES, LS_MSG_BYTES, LS_SIG_BYTES);
            malformed = 1;
            continue;
        }
        ls_verify_info_t info;
        if (ls_verify(pk, msg, sig, &info)) {
            printf("accept idx=%u permutations=%u\n", (unsigned) info.leaf_index, (unsigned) info.permutations);
        } else {
            printf("reject reason=%s idx=%u permutations=%u\n",
                   info.reason == LS_VERIFY_BAD_ENCODING ? "encoding" : "root", (unsigned) info.leaf_index,
                   (unsigned) info.permutations);
        }
    }
    return malformed;
}
