// See ls_hash_generic.h: ls_hash.c once more, generic paths only, every external name prefixed.
#undef LS_HASH_FAST
#define LS_HASH_FAST 0

#define g_ls_permutations g_ls_generic_permutations
#define ls_adrs_bytes     ls_generic_adrs_bytes
#define ls_keccak_init    ls_generic_keccak_init
#define ls_keccak_update  ls_generic_keccak_update
#define ls_keccak_final   ls_generic_keccak_final
#define ls_th16           ls_generic_th16
#define ls_th16_chain     ls_generic_th16_chain
#define ls_th32           ls_generic_th32
#define ls_th_begin       ls_generic_th_begin
#define ls_th_end         ls_generic_th_end
#define ls_prf            ls_generic_prf
#define ls_enc_init       ls_generic_enc_init
#define ls_enc_hash       ls_generic_enc_hash
#define ls_h_msg          ls_generic_h_msg
#define ls_prf_msg        ls_generic_prf_msg
#define ls_ref_expand_key ls_generic_ref_expand_key
// Names the review fixes added to ls_hash.c (ls_hash.h): their own copies here, so nothing is
// defined twice at link time.
#define ls_wipe              ls_generic_wipe
#define ls_stack_scrub       ls_generic_stack_scrub
#define ls_th16_chain_walked ls_generic_th16_chain_walked
#define g_ls_fault_chain_stop g_ls_generic_fault_chain_stop

#include "ls_hash.c"
