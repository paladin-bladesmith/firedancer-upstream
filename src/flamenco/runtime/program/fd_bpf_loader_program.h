#ifndef HEADER_fd_src_flamenco_runtime_program_fd_bpf_loader_program_h
#define HEADER_fd_src_flamenco_runtime_program_fd_bpf_loader_program_h

/* fd_bpf_loader_v3_program.h is the third version of the BPF loader
   program.

   Address: BPFLoaderUpgradeab1e11111111111111111111111 */

#include "../../progcache/fd_progcache_rec.h"
#include "../../features/fd_features.h"
#include "../../types/fd_types.h"
#include "../../../funk/fd_funk_base.h"

/* https://github.com/anza-xyz/agave/blob/77daab497df191ef485a7ad36ed291c1874596e5/programs/bpf_loader/src/lib.rs#L67-L69 */
#define DEFAULT_LOADER_COMPUTE_UNITS     (570UL )
#define DEPRECATED_LOADER_COMPUTE_UNITS  (1140UL)
#define UPGRADEABLE_LOADER_COMPUTE_UNITS (2370UL)

/* https://github.com/anza-xyz/agave/blob/77daab497df191ef485a7ad36ed291c1874596e5/sdk/program/src/bpf_loader_upgradeable.rs#L29-L120 */
#define SIZE_OF_PROGRAM                  (36UL  ) /* UpgradeableLoaderState::size_of_program() */
#define BUFFER_METADATA_SIZE             (37UL  ) /* UpgradeableLoaderState::size_of_buffer_metadata() */
#define PROGRAMDATA_METADATA_SIZE        (45UL  ) /* UpgradeableLoaderState::size_of_programdata_metadata() */
#define SIZE_OF_UNINITIALIZED            (4UL   ) /* UpgradeableLoaderState::size_of_uninitialized() */

/* InstructionError conversions
   https://github.com/anza-xyz/agave/blob/ced98f1ebe73f7e9691308afa757323003ff744f/sdk/program/src/program_error.rs#L127-L160 */
#define BUILTIN_BIT_SHIFT                           (32UL)

#define CUSTOM_ZERO                                 ((1UL)  << BUILTIN_BIT_SHIFT)
#define INVALID_ARGUMENT                            ((2UL)  << BUILTIN_BIT_SHIFT)
#define INVALID_INSTRUCTION_DATA                    ((3UL)  << BUILTIN_BIT_SHIFT)
#define INVALID_ACCOUNT_DATA                        ((4UL)  << BUILTIN_BIT_SHIFT)
#define ACCOUNT_DATA_TOO_SMALL                      ((5UL)  << BUILTIN_BIT_SHIFT)
#define INSUFFICIENT_FUNDS                          ((6UL)  << BUILTIN_BIT_SHIFT)
#define INCORRECT_PROGRAM_ID                        ((7UL)  << BUILTIN_BIT_SHIFT)
#define MISSING_REQUIRED_SIGNATURES                 ((8UL)  << BUILTIN_BIT_SHIFT)
#define ACCOUNT_ALREADY_INITIALIZED                 ((9UL)  << BUILTIN_BIT_SHIFT)
#define UNINITIALIZED_ACCOUNT                       ((10UL) << BUILTIN_BIT_SHIFT)
#define NOT_ENOUGH_ACCOUNT_KEYS                     ((11UL) << BUILTIN_BIT_SHIFT)
#define ACCOUNT_BORROW_FAILED                       ((12UL) << BUILTIN_BIT_SHIFT)
#define MAX_SEED_LENGTH_EXCEEDED                    ((13UL) << BUILTIN_BIT_SHIFT)
#define INVALID_SEEDS                               ((14UL) << BUILTIN_BIT_SHIFT)
#define BORSH_IO_ERROR                              ((15UL) << BUILTIN_BIT_SHIFT)
#define ACCOUNT_NOT_RENT_EXEMPT                     ((16UL) << BUILTIN_BIT_SHIFT)
#define UNSUPPORTED_SYSVAR                          ((17UL) << BUILTIN_BIT_SHIFT)
#define ILLEGAL_OWNER                               ((18UL) << BUILTIN_BIT_SHIFT)
#define MAX_ACCOUNTS_DATA_ALLOCATIONS_EXCEEDED      ((19UL) << BUILTIN_BIT_SHIFT)
#define INVALID_ACCOUNT_DATA_REALLOC                ((20UL) << BUILTIN_BIT_SHIFT)
#define MAX_INSTRUCTION_TRACE_LENGTH_EXCEEDED       ((21UL) << BUILTIN_BIT_SHIFT)
#define BUILTIN_PROGRAMS_MUST_CONSUME_COMPUTE_UNITS ((22UL) << BUILTIN_BIT_SHIFT)
#define INVALID_ACCOUNT_OWNER                       ((23UL) << BUILTIN_BIT_SHIFT)
#define ARITHMETIC_OVERFLOW                         ((24UL) << BUILTIN_BIT_SHIFT)
#define IMMUTABLE                                   ((25UL) << BUILTIN_BIT_SHIFT)
#define INCORRECT_AUTHORITY                         ((26UL) << BUILTIN_BIT_SHIFT)

/* The bpf loader's serialization footprint is bounded in the worst case
   by 64 unique writable accounts which are each 10MiB in size (bounded
   by the amount of transaction accounts).  We can also have up to
   FD_INSTR_ACCT_MAX (256) unique accounts in an instruction.

   - 8 bytes for the account count
   For each account:
     If duplicated:
       - 8 bytes for each duplicated account
    If not duplicated:
     - header for each duplicated account (96 bytes)
       - 1 account idx byte
       - 1 is_signer byte
       - 1 is_writable byte
       - 1 executable byte
       - 4 bytes for the original data length
       - 32 bytes for the key
       - 32 bytes for the owner
       - 8 bytes for the lamports
       - 8 bytes for the data length
       - 8 bytes for the rent epoch
     - 10MiB for the data (10485760 bytes)
     - 10240 bytes for resizing the data
     - 0 padding bytes because this is already 8 byte aligned
   - 8 bytes for instruction data length
   - 1232 bytes for the instruction data length (TXN_MTU)
     TODO: This can be bounded tighter
   - 32 bytes for the program id

  So the total footprint is:
  8 header bytes +
  192 duplicate accounts (256 instr accounts - 64 unique accounts) * 8 bytes     = 1536      duplicate account bytes +
  64 unique accounts * (96 header bytes + 10485760 bytes + 10240 resizing bytes) = 671750144 unique account bytes +
  8 + 1232 + 32                                                                  = 1272 bytes for the trailing data byt + program id = 671751416 bytes
  Total footprint: 671752952 bytes
*/
#define BPF_LOADER_SERIALIZATION_FOOTPRINT (671752952UL)

FD_PROTOTYPES_BEGIN

/* Mirrors solana_sdk::transaction_context::BorrowedAccount::get_state()

   Acts on a fd_txn_account_t for ease of API use.

   https://github.com/anza-xyz/agave/blob/v2.1.14/sdk/src/transaction_context.rs#L965-L969 */

int
fd_bpf_loader_program_get_state( fd_txn_account_t const *            acct,
                                 fd_bpf_upgradeable_loader_state_t * state );

int
fd_deploy_program( fd_exec_instr_ctx_t * instr_ctx,
                   fd_pubkey_t const *   program_key,
                   uchar const *         programdata,
                   ulong                 programdata_size );

int
fd_bpf_execute( fd_exec_instr_ctx_t *      instr_ctx,
                fd_progcache_rec_t const * program,
                uchar                      is_deprecated );

int
fd_bpf_loader_program_execute( fd_exec_instr_ctx_t * instr_ctx );

/* Public APIs */

/* This function is called from `fd_runtime.c` and only performs the ELF
   and VM validation checks necessary to deploy a program, specifically
   for the core native program BPF migration. Since this call is done at
   the epoch boundary every time a new BPF core migration feature is
   activated, we need to mock up a transaction and instruction context
   for execution.  We do not do any funk operations here - instead, the
   BPF cache entry will be created at the end of the block.  Because of
   this, our logic is slightly different than Agave's.  See the
   documentation for our `fd_deploy_program` for more information.

   https://github.com/anza-xyz/agave/blob/v2.1.0/runtime/src/bank/builtins/core_bpf_migration/mod.rs#L155-L233 */
int
fd_directly_invoke_loader_v3_deploy( fd_bank_t *               bank,
                                     void *                    accdb_shfunk,
                                     fd_funk_txn_xid_t const * xid,
                                     fd_pubkey_t const *       program_key,
                                     uchar const *             elf,
                                     ulong                     elf_sz );

FD_PROTOTYPES_END

#endif /* HEADER_fd_src_flamenco_runtime_program_fd_bpf_loader_program_h */
