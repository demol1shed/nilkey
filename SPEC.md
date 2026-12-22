# nilkey — Zero-Knowledge CLI Password Vault Technical Specification (`SPEC.md`)

**Project name:** `nilkey`  
**Version:** 1.0 (V1 design contract)  
**Target platform:** Linux (POSIX)  
**Language and build stack:** Modern C++ (C++20), `libsodium` (>= 1.0.18), `CMake`  
**Distribution model:** Open source (the only external dependency: `libsodium`)

---

## 1. Project Overview and Core Principles

`nilkey` is an open source, command-line (CLI) password vault with a **zero-knowledge** architecture. It keeps the user's passwords in a single encrypted `.vault` file on the local disk.

### Immutable Principles
1. **Zero-Knowledge:** The master password, or a hash of it, is never stored anywhere. Verification happens only by checking the AEAD decryption tag (Auth Tag).
2. **The Golden Rule of Cryptography:** No cryptographic primitive is written from scratch. All key derivation, encryption, random number generation, hashing and constant-time comparison goes through audited `libsodium` APIs.
3. **A Single External Dependency (`libsodium`):** Serialization inside the vault, error handling, CLI parsing and unit tests are written without adding any external library (no JSON, Catch2, GTest and the like).
4. **Auditable, Exception-Free C++20:** Every security-critical line is developed to be human-readable, plain, RAII-based, and with C++ exceptions turned off (`-fno-exceptions -fno-rtti`).

---

## 2. Threat Model

### 2.1 In Scope (Protected Scenarios)
* **Stolen vault file (offline brute force):** GPU/ASIC-based offline password cracking attempts against a captured `.vault` file (`Argon2id` + a unique salt).
* **File manipulation (tampering / bit flipping / downgrade):** Single-bit changes in the header or the encrypted payload (ciphertext), and attempts to lower the KDF parameters (the whole 66-byte header is verified as `AAD`).
* **Swap and core dump leaks:** Plaintext passwords or keys being written from RAM to the on-disk swap area, or landing in a core dump file at crash time.
* **Residual memory (post-use memory):** Sensitive data being read from memory blocks that were freed but not zeroed after an operation.
* **Clipboard leak:** The copied password staying in the system clipboard for a long time.
* **Corruption caused by interruption (crash corruption):** A half-written file caused by a power cut or by the process ending while the vault is being saved.

### 2.2 Out of Scope (Unprotected Scenarios)
* A rootkit, a kernel-level keylogger, or root-privileged malware that reads memory, already active on the operating system.
* The user choosing a weak or easily guessed master password.
* Physical screen observation (shoulder surfing).
* The kernel writing all of RAM to disk when the system goes into hibernation (suspend-to-disk) (an encrypted disk/swap is recommended to the user; `nilkey doctor` counts the active swap areas and warns about hibernation, but it does not check whether the swap is encrypted or how hibernation is configured; see §9.4).

---

## 3. Technology Stack, Error Handling and Build Gates

* **Language standard:** C++20 (`CMAKE_CXX_STANDARD 20`, `CMAKE_CXX_STANDARD_REQUIRED ON`, `CMAKE_CXX_EXTENSIONS OFF`).
* **The only external dependency:** `libsodium` (>= 1.0.18; for Argon2id, XChaCha20-Poly1305-IETF and `sodium_stackzero` support).
* **Error handling contract:**
  * All targets (tests included) are built with `-fno-exceptions -fno-rtti`; `try`, `catch` and `throw` are not used in the code base.
  * A dependency-free, `std::variant`-based `nilkey::Result<T, Error>` marked `[[nodiscard]]` (and `nilkey::Status` for operations that return no value) is used. Values are accessed with `std::get_if`; `std::get` is not used (under `-fno-exceptions` it calls `abort` on the wrong alternative); a wrong access ends explicitly with `std::abort()`.
  * The `Error` structure holds only a structural `ErrorCode` (`enum class`) and a fixed, static description; a password, a key or a piece of plaintext is never written into error objects.
* **Test framework:** `tests/test_framework.hpp` (a single-file, lightweight set of test macros with no external dependency) + CMake `CTest`. The framework is compatible with `-fno-exceptions` and uses `return`-based assertion macros; it prints no value in an error output (only the expression text and `file:line`); it compares bytes that contain secrets with a `sodium_memcmp`-based macro (so the test targets link against `libsodium` too).
* **Mandatory compiler flags:** `-Wall -Wextra -Werror -Wpedantic -Wconversion -Wshadow -fno-exceptions -fno-rtti`. So that packagers do not break on new compiler versions, `-Werror` can be turned off with the `NILKEY_WERROR` CMake option (default `ON`); development and CI builds keep it `ON`.
* **Sanitizer gate (Debug / tests):** `-fsanitize=address,undefined -fno-omit-frame-pointer -fno-sanitize-recover=all` (ASan + UBSan) is mandatory; without `-fno-sanitize-recover=all`, UBSan prints the finding and carries on with exit code 0. All tests must pass with zero findings. The CTest environment takes the `ASAN_OPTIONS` / `UBSAN_OPTIONS` values from CMake.
* **Hardening flags (Release):** `-O2 -fstack-protector-strong -D_FORTIFY_SOURCE=2 -fPIE` and, on the linker side, `-Wl,-z,relro,-z,now`.

### Recommended Open Source Directory Layout
```text
nilkey/
├── CMakeLists.txt
├── .gitignore
├── LICENSE
├── README.md
├── SPEC.md
├── CLAUDE.md
├── include/nilkey/
│   ├── error.hpp
│   ├── result.hpp
│   ├── secure_buffer.hpp
│   ├── hardening.hpp
│   ├── crypto.hpp
│   ├── vault_format.hpp
│   ├── atomic_file.hpp
│   ├── tlv.hpp
│   ├── vault.hpp
│   ├── store.hpp
│   ├── fd_io.hpp
│   ├── display.hpp
│   ├── passgen.hpp
│   ├── terminal.hpp
│   ├── args.hpp
│   ├── cli.hpp
│   ├── commands.hpp
│   ├── clipboard.hpp
│   └── doctor.hpp
├── src/
│   ├── main.cpp
│   └── ... (the matching .cpp files)
└── tests/
    ├── test_framework.hpp
    ├── test_*.cpp
    └── fuzz/
```

---

## 4. Cryptographic Pipeline

### 4.1 Key Derivation (KDF) — Argon2id
* **Algorithm:** `Argon2id` (RFC 9106 / `crypto_pwhash_ALG_ARGON2ID13`).
* **Password input rule (OWASP compliant):** Master passwords are processed through buffers that carry their length (`SecureBuffer` / `std::span<const std::byte>`), so that all UTF-8 characters (international alphabets, emoji) and embedded NUL (`\0`) bytes are supported; `strlen` or C-string termination is not used.
* **Salt:** `16 bytes` (`crypto_pwhash_SALTBYTES`), generated with `randombytes_buf` only in the `init` and `passwd` operations.
* **Output key:** `32 bytes` (256 bits).
* **Default cost parameters:**
  * `mem_kib = 65536` (64 MiB — the same memory and pass values as the RFC 9106 recommendation for memory-constrained systems, above the OWASP minimums. *Note:* that RFC recommendation uses `p = 4`; because `libsodium` fixes `p = 1`, V1 is not exactly the same parameter set.)
  * `iterations = 3` (`opslimit = 3`).
  * `parallelism = 1` (**`libsodium` API note:** the `crypto_pwhash()` API of `libsodium` works internally with `p = 1` and takes no parallelism parameter from outside. For forward format compatibility, a 4-byte `kdf_parallelism` field is kept in the header; V1 writes `1` when writing, and when reading it returns an unsupported-parameter error if `kdf_parallelism != 1`).
* **Parameter bounds check (downgrade and OOM protection):**
  * **Lower bound (downgrade protection):** A vault file that is read is rejected if `mem_kib < 19456` (19 MiB) or `iterations < 2` *(only in isolated unit tests can a lower cost be used, through the compile-time `NILKEY_ALLOW_TEST_KDF` flag)*.
  * **Upper bound (OOM/DoS protection):** It is rejected before any memory is allocated if `mem_kib > 2097152` (2 GiB) or `iterations > 20`.

### 4.2 Authenticated Encryption (AEAD) — XChaCha20-Poly1305
* **Algorithm:** `XChaCha20-Poly1305-IETF` combined mode (`crypto_aead_xchacha20poly1305_ietf_encrypt` / `_decrypt`).
* **Key size:** `32 bytes` (256 bits).
* **Nonce size:** `24 bytes` (192 bits), generated anew on every save with `randombytes_buf`. The same `(key, nonce)` pair is never used again.
* **Auth tag size:** `16 bytes` (128 bits, appended to the end of the ciphertext).
* **AAD (additional authenticated data):** The whole of the 66-byte fixed file header (`offset 0..65`).
* **Maximum payload size:** The encrypted payload size is limited to at most `16 MiB` (`16 * 1024 * 1024` bytes) + the `16 byte` Auth Tag; files that exceed this limit are rejected without allocating memory.

---

## 5. Binary Vault File Format (V1)

All multi-byte integers are encoded in **Little-Endian (LE)** format.

### 5.1 Fixed Header (66 Bytes — All of It Is Verified as AAD)

| Offset (bytes) | Field | Size | Type / Value | Description |
| :--- | :--- | :--- | :--- | :--- |
| `0..7` | `magic` | 8 bytes | ASCII constant | `"NILKEY1\0"` (`4E 49 4C 4B 45 59 31 00`) |
| `8..9` | `version` | 2 bytes | `uint16_t` (LE) | Format version; `1` for V1 |
| `10..13` | `kdf_mem_kib` | 4 bytes | `uint32_t` (LE) | Argon2id memory cost (KiB) |
| `14..17` | `kdf_iterations` | 4 bytes | `uint32_t` (LE) | Argon2id pass (iteration) count |
| `18..21` | `kdf_parallelism` | 4 bytes | `uint32_t` (LE) | Argon2id parallelism (`1` for `libsodium` V1) |
| `22..37` | `salt` | 16 bytes | Raw bytes | Argon2id salt (renewed in `init` / `passwd`) |
| `38..61` | `nonce` | 24 bytes | Raw bytes | XChaCha20-Poly1305 nonce (renewed on every save) |
| `62..65` | `payload_len` | 4 bytes | `uint32_t` (LE) | Total length in bytes of `Ciphertext + 16B Auth Tag` |

### 5.2 Encrypted Payload (`offset 66..end`)
* `payload_len >= 16` (at least the 16-byte Poly1305 tag).
* `payload_len <= (16 * 1024 * 1024) + 16`.
* The total file size must be **exactly** equal to `66 + payload_len`; truncated files, and files that contain extra (trailing) bytes, are rejected.

---

## 6. Encrypted Payload Inner Format (Dependency-Free Binary TLV)

After decryption succeeds, the plaintext obtained follows this frame structure in memory:

### 6.1 Top-Level Envelope
```text
[record_count: uint32_t LE]
[record_0_len: uint32_t LE][record_0_tlv_bytes...]
[record_1_len: uint32_t LE][record_1_tlv_bytes...]
...
```

### 6.2 Field TLV Structure
Each record consists of consecutive TLV fields:
```text
[type: uint8_t (1B)][length: uint32_t LE (4B)][value: length byte]
```

| Type code | Field name | Required? | Data format |
| :--- | :--- | :--- | :--- |
| `0x01` | `name` | Yes (unique) | UTF-8 text (cannot be empty) |
| `0x02` | `username` | No | UTF-8 text |
| `0x03` | `password` | Yes | Raw byte array / UTF-8 (processed in secure memory) |
| `0x04` | `url` | No | UTF-8 text |
| `0x05` | `notes` | No | UTF-8 text (may be multi-line) |
| `0x06` | `created_at` | Yes | 8-byte `int64_t` LE (Unix timestamp, seconds) |
| `0x07` | `updated_at` | Yes | 8-byte `int64_t` LE (Unix timestamp, seconds) |

### 6.3 Parser Security Rules
* Before every read, integer overflow and the remaining buffer size (`remaining >= length`) are verified.
* Unrecognized `type` codes are skipped safely if the `length` value stays within the record bounds (forward compatibility).
* If a repeated field code within the same record, or a repeated `name` across the vault, is detected, the file is considered inconsistent and is rejected.
* Reasonable upper limits are applied to the record and field counts and to the field lengths (the numbers are in §6.4).

### 6.4 Phase 3 Implementation Decisions

**Implementation decisions** (`include/nilkey/tlv.hpp`, `vault.hpp`):
* **Limits:** at most 100,000 records, at most 64 fields per record, and a `name` of at most 1024 bytes. The total payload cannot exceed 16 MiB (including the 4-byte `record_count` and the 4-byte `record_len` prefix of each record).
* **A repeated field code** is rejected for unknown types as well. Records are written in increasing type order; the parser does not check for an order.
* **Optional fields:** absent and empty are the same; an empty `username`/`url`/`notes` is not written. The `password` field is required but may be empty; preventing an empty password belongs to the CLI (done in Phase 4: `ReadSecret` rejects an empty line, see §9.4).
* **UTF-8:** `name`/`username`/`url`/`notes` go through strict RFC 3629 validation both when written and when parsed (overlong sequences, surrogates and anything above U+10FFFF are rejected; NUL is valid). `password` is raw bytes. `name` comparison is byte by byte; there is no Unicode normalization (NFC and NFD are different names).
* **Unknown fields:** records that are not touched are copied byte by byte; `Update` carries the unknown fields of the old record over to the new record, so data written by a newer version is not lost. If the field count would exceed 64 after carrying them over, `kOutOfRange` is returned (the record written could not be read back).
* **The `Vault` model:** the plaintext payload is held in a single `SecureBuffer`, and the record locations in an index that holds no secrets. Every change sizes the new payload before allocating it, writes it, parses it again, and only then swaps it in; on the error path the vault does not change. The timestamp is supplied from outside (`now`). `Update` replaces all user fields (renaming included); `created_at` is kept. While a `VaultReader` is open, a change returns `kInvalidArgument`.

**Known limitations:**
* **~2× locked memory:** while a change is made, the old and the new payload are in memory at the same time. With a typical 8 MiB `RLIMIT_MEMLOCK` value, a vault above about 4 MiB can be opened but cannot be changed; the policy stays fail-closed (§7.3).
* **Linear search:** `Find` is linear and every change is O(n); it is practical even with 100,000 records.
* **Strict UTF-8 and lock-out:** the strict validation in parsing means that a single corrupt field coming from another writer can make the whole vault unopenable.
* **Clock and lock:** `Vault` reads no clock and holds no file lock (see §8).

---

## 7. Memory Safety and Linux Operating System Hardening

### 7.1 Process Startup Hardening (`main` entry)
Before reading any vault or password data, the application runs the following, in this order:
1. `sodium_init()` is called (immediate exit if `< 0`).
2. `prctl(PR_SET_DUMPABLE, 0)` turns off core dumps and unauthorized `ptrace` attachment.
3. `setrlimit(RLIMIT_CORE, {0, 0})` sets the core file size to zero.
4. `umask(0077)` guarantees that every newly created file is private to the user.

### 7.2 RAII Secure Memory Buffer (`SecureBuffer`)
* **Copy ban:** `SecureBuffer(const SecureBuffer&) = delete` and `operator=(const SecureBuffer&) = delete`. Only transfer of ownership (move semantics) is supported.
* **Guarded memory allocation:** `sodium_malloc(size)` is used (guard pages + canary + `MADV_DONTDUMP`).
* **Contiguous allocation principle:** Because `sodium_malloc()` spends 3-4 extra virtual memory pages on every call, it is not called separately for each small field; the key and the plaintext TLV buffers are allocated as a small number of contiguous blocks.
* **Access protection:** When not in use, `sodium_mprotect_noaccess()` is applied; reading and writing are opened only briefly, through scoped RAII guards (`ScopedReadGuard`, `ScopedWriteGuard`).
* **Destructor cleanup:** The canary check, secure zeroing, unlocking and release with `sodium_free()` happen automatically.
* **Stack hygiene:** Plaintext passwords, keys and plaintext TLV data are never held in a `std::string` or a standard `std::vector`. After sensitive operation blocks, local leftovers are cleared with `sodium_memzero()` and `sodium_stackzero(4096)`.

### 7.3 Hybrid `RLIMIT_MEMLOCK` Failure Policy
Because `sodium_malloc()` can silently return unlocked memory when locking fails, the return value of `sodium_mlock()` is checked explicitly after every sensitive allocation:
* **Default mode (strict / fail-closed):** If `sodium_mlock()` returns `-1` (`ENOMEM` / `EPERM`), the operation is stopped at once, the sensitive buffer is released, and a clear error is printed to `stderr` that explains that the `RLIMIT_MEMLOCK` limit is insufficient and directs the user to the `nilkey doctor` command (and to checking `ulimit -l`).
* **Deliberate override (`--allow-unlocked-memory`):** If the user passes this global flag explicitly, a visible warning is written to `stderr` that the memory could not be locked out of swap, and execution continues.

**Known limitation (Argon2 working memory):** `libsodium` allocates the Argon2id working memory (`mem_kib`, 64 MiB by default) itself and makes a best-effort `mlock` attempt; it swallows the failure. Because this memory holds the blocks from which the final key is produced, the fail-closed policy above does **not** cover this area. Mitigation: `nilkey doctor` reports whether the `RLIMIT_MEMLOCK` value is sufficient for `mem_kib`; **Phase 2 decision:** `NewVaultKey` and `DeriveVaultKey` write a warning to `stderr` and continue if the `RLIMIT_MEMLOCK` value is smaller than `mem_kib` bytes; they return no error, and this is independent of the `--allow-unlocked-memory` flag. Reason: the key itself is already in a fail-closed `SecureBuffer`; if this pre-check were fail-closed, `nilkey` would be unusable with the default 64 MiB on systems with a typical 8 MiB limit. Also, a payload of up to 16 MiB may not be openable in fail-closed mode at a typical 8 MiB `RLIMIT_MEMLOCK` value. Because changes (add/update/delete) hold the old and the new payload at the same time, this limit is roughly halved (§6.4).

### 7.4 Phase 1 Implementation Decisions and Known Limitations

**Implementation decisions** (`include/nilkey/secure_buffer.hpp`, `hardening.hpp`):
* The lock policy is not global; it is a parameter of `SecureBuffer::Create(size, MemlockPolicy)`; the CLI (Phase 4) connects the `--allow-unlocked-memory` flag to it.
* Only one guard can be open on a buffer at a time; a second `Open()` returns `kInvalidArgument` (there is no reference counting).
* Moving a buffer while a guard is open calls `abort()`; the guard would point to the buffer that was moved from.
* If a guard cannot make the buffer `PROT_NONE` again, it calls `abort()`; carrying on would leave the secret readable.

**Known limitations:**
* **A lock failure cannot be simulated under a sanitizer:** ASan/UBSan intercepts the `mlock()` call and always returns success. For this reason the lock policy test of §10 item 7 (`tests/test_memlock_policy.cpp`) is registered with CTest only when the sanitizer is off, and runs in CI's release profile. This is a deliberate exception to the rule "all tests run under a sanitizer".
* **Root / `CAP_IPC_LOCK`:** With this privilege `RLIMIT_MEMLOCK` is ignored; the lock policy test writes `SKIP` and passes green.
* **Not tested:** an `mprotect` violation (SIGSEGV) and canary corruption (signal behavior under ASan is fragile); the `prctl`/`setrlimit` error paths inside `HardenProcess()` (they cannot be made to fail).

**Left to later phases:**
* The `sodium_stackzero` call in the password reading flow: done in Phase 4 (called at the end of `ReadSecret`). Added in Phase 2 in the KDF and decryption flows (§7.5).
* The hardening error branch inside `main()`: not changed in Phase 4; it prints the error message and exits with code 1, so no refactoring was needed.

### 7.5 Phase 2 Implementation Decisions

* `sodium_stackzero(4096)` is called when key derivation (`DeriveKey`) and decryption (`Open`) complete successfully; it is not called on the error return paths. *(Phase 4, external review fix: it is also called on the failed `crypto_pwhash` and authentication failure paths; see §9.4.)*
* `Seal` generates a new random nonce on every call; the same (key, nonce) pair is never reused.

---

## 8. Atomic File Saving and Permission Policy

The vault file is always kept with `0600` permissions (read/write for the owner only).

### Atomic Write Flow
1. The parent directory is opened (`O_RDONLY | O_DIRECTORY`). If it cannot be opened, the save stops here: the directory could not be synced in step 6.
2. A unique temporary file is created in the **same directory** as the target `.vault` file (`O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW`, mode `0600`).
3. The whole header and the encrypted payload are written to the file (partial writes and `EINTR` are handled).
4. `fsync(temp_fd)` verifies that the data has reached durable storage, and the return value of `close(temp_fd)` is checked.
5. `rename(temp_path, vault_path)` replaces the old file with the new one atomically.
6. `fsync(dir_fd)` is called on the directory opened in step 1, and it is closed.
7. If any error occurs before `rename`, the temporary file is deleted with `unlink` and the existing vault file is never touched.

**Phase 2 decisions:**
* **Symlink:** If the vault path is a symlink, writing and reading are rejected with `kSymlinkRejected` (with `lstat` before writing, with `O_NOFOLLOW` when reading). The symlink is not followed and is not resolved with `realpath`.
* **Concurrent writing (known limitation):** The `atomic_file` layer uses no file lock; if two `nilkey` processes read and change the same vault at the same time, the last writer wins. The lock (`flock`) is handled in the upper layer that owns the read-modify-write cycle (Phase 4, CLI). *(Phase 4: the lock was handled in the command layer with `VaultLock` (`flock` on `<vault>.lock`); see §9.4.)*
* **Reading:** `ReadVaultFile` accepts only regular files and rejects files larger than `66 + 16 MiB + 16 B` without allocating memory; header/size consistency is verified inside `OpenWithPassword`.
* **Directory `fsync` error:** If the directory `fsync` fails after `rename`, the new file is in place and `kSavedNotDurable` is returned. The message says that the change was saved but may be lost after a power failure; the exit code is 1.
* **New directories:** `init` creates the missing directories above the vault with mode `0700` and calls `fsync` on the parent of each one it creates. If that fails, the new directory is removed again and `kIoError` is returned; no vault is written.

---

## 9. CLI Interface and Clipboard Policy

### 9.1 Global Flags
* `--vault <path>`: Path of the target vault file (default: `$NILKEY_PATH` or `~/.local/share/nilkey/default.vault`).
* `--allow-unlocked-memory`: Deliberate override in the hybrid memory locking policy.
* `--help`, `--version`: Usage and version information.

### 9.2 Subcommands

| Command | Function | Security rule |
| :--- | :--- | :--- |
| `nilkey init` | Creates a new vault file | Asks for the master password twice interactively and saves it atomically with `0600` permissions. |
| `nilkey add <name>` | Adds a new record | Reads the password from a terminal with echo off, or generates it from the CSPRNG with `--generate`. |
| `nilkey get <name>` | Fetches a record | By default it does not print to `stdout`; it copies to the clipboard and clears it after 15 s (explicit printing with `--print`, duration set with `--timeout <sec>`). |
| `nilkey list` | Lists the record names | Does not put passwords into the output flow; shows only `name` (and optionally `username` / `updated_at`). Headed and aligned on a terminal, tab-separated in a pipe or file (§9.4). |
| `nilkey update <name>` | Updates an existing record | Re-encrypts with a new 24-byte nonce and saves atomically. |
| `nilkey delete <name>` | Deletes the record | Asks for interactive confirmation (can be skipped with `--yes`), saves atomically with a new nonce. |
| `nilkey generate` | Generates a cryptographic password | Picks characters without bias (unbiased) with `randombytes_uniform`; supports length and character set flags. |
| `nilkey passwd` | Changes the master password | Verifies the current password, re-encrypts the whole vault with a **new 16-byte salt** and a **new 24-byte nonce**, and saves atomically. |
| `nilkey doctor` | Security and environment check | Reports file permissions (`0600`), directory permissions, `RLIMIT_MEMLOCK`, `PR_SET_DUMPABLE` / `RLIMIT_CORE`, the `/proc/swaps` state and the clipboard tool. |

### 9.3 Terminal Password Reading and Clipboard Safety
* **Ban on CLI arguments:** The master password and record passwords are never accepted as a command line argument (to prevent leaks through `ps` and shell history).
* **Echo off:** Interactive input is taken directly into a `SecureBuffer` through `/dev/tty`, with the `ECHO` flag turned off with `termios`; the terminal settings are restored by an RAII guard even in error or signal cases.
* **Clipboard tool detection:** If `WAYLAND_DISPLAY` is defined, `wl-copy`/`wl-paste` are used; otherwise, under `DISPLAY`, `xclip` or `xsel` is used.
* **`fork()` safety and 15-second smart clearing:**
  * Because `mlock(2)` locks are not passed to the child process after `fork()` and this creates a Copy-on-Write risk, the cleaner child process is started after all of the vault's open memory buffers have been zeroed and released.
  * No plaintext password is passed to the child process; only the `BLAKE2b` (`crypto_generichash`) digest of the copied password is passed.
  * When the time is up, the digest of the data currently in the clipboard is computed and compared with `sodium_memcmp`; the clipboard is cleared only if the same password is still there.

Phase 4 implementation decisions and known limitations are in §9.4.

### 9.4 Phase 4 Implementation Decisions and Known Limitations

**Implementation decisions** (`include/nilkey/commands.hpp`, `terminal.hpp`, `store.hpp`, `clipboard.hpp`, `doctor.hpp`):

*Commands and flow*
* **Order:** the command line is validated → checks that need no password are made (does the vault exist, `--notes-stdin`) → all prompts are asked → the lock is taken → the change is made → it is saved. This way the lock is not held while the user types, and nobody is made to type a password for a faulty command line. Commands that ask for one more prompt after the master password (`add` without `--generate`, `update --prompt-password`, `passwd`) open the vault once (without the lock, discarding the result) as soon as the master password prompt is done, to verify the password; if it is wrong, the later prompts are never asked. In `add` and `update` the record names are also checked in the same open (`add`: the name must be unused; `update`: the record must exist and the `--rename` target must not belong to another record); the error is reported before the record password is asked. The cost, in these commands, is one extra key derivation; commands that are followed by no prompt verify the password only in the open under the lock. The open under the lock is still the deciding one: the open vault and the key are not held during the prompts (the file may change while the user types).
* **Exit codes:** 0 success; 1 the command ran and failed; 2 a malformed command line (the message points to `--help`); 130 the user gave up (Ctrl-C, Ctrl-D at the start of a line).
* **Password input:** only from `/dev/tty` (stdin and stdout are not touched), `ECHO` off, at most 1024 bytes; an empty line is rejected with `kEmptyInput` (this is the empty password rule left to the CLI in §6.4). No option takes a password. `--notes-stdin` reads the notes from stdin (at most 64 KiB); the record password is typed twice, or generated with `--generate` (20 characters, four classes).
* **Lock:** commands that change the vault take a `flock` on `<vault>.lock` and hold it for the whole read-modify-write cycle (the lock that §8 postponed in Phase 2). The master password is destroyed as soon as the vault is open. `list` and `get` take no lock: because saving is done with `rename`, they always see one whole version. Nothing `fork`s while the lock is held (the child would inherit the lock).
* **`delete`:** the confirmation is asked **before** the master password prompt (so nobody types the password and then gives up); the question contains no record name (so that text from the command line does not reach the terminal unchecked); "no" gives exit code 1 with `kNotConfirmed`; `--yes` skips the question.
* **`passwd`:** the new key is derived after the current password has opened the vault, and under the lock (a wrong password costs one key derivation, not two); a new salt and a new nonce (§10 item 4).
* **`update`:** untouched fields are moved straight from the vault buffer into the new payload; no hidden copy is made (`Vault::Patch`).
* **`list`:** if the output goes to a terminal (`isatty`) it has headings and is aligned: the headings `NAME`, `USERNAME` and `UPDATED`; the name and user name columns are as wide as the longest entry, with two spaces between them. The width is measured in terminal cells (`PrintableWidth`: East Asian and emoji characters count as 2, combining marks and joiners as 0, a character replaced with `?` as 1). An empty vault prints nothing. When going to a pipe or a file, the lines are `name\tuser\ttime` as before; because names may contain spaces, a script can split safely only on the tab. The text is not truncated: a name of 1024 bytes widens every row.
* **`generate`:** a fixed 88-character alphabet (26 lowercase, 26 uppercase, 10 digits, 26 symbols: `!@#$%^&*()-_=+[]{};:,.<>/?`), `randombytes_uniform`; length 8..1024 (default 20), classes are turned off with `--no-lower`, `--no-upper`, `--no-digits`, `--no-symbols`; if no class is left, it is a usage error.
* **Output safety:** error messages are static text; user input is not echoed. Names and text that come from the command line or from the vault are written to the terminal only with `WritePrintable` (control characters become `?`). Secrets do not go through a stdio buffer; they are written directly to the file descriptor; if the output is not a terminal, no trailing newline is added (`nilkey generate | xclip` does not put a `\n` on the clipboard).
* **No control characters in new text:** in `add` the name, `--username` and `--url`; in `update` `--rename`, `--username` and `--url`: if the text does not show on screen as written (`ShowsAsWritten`: everything `WritePrintable` would turn into `?`; C0/C1 controls, DEL, direction and line controls, invalid UTF-8), it is a usage error (exit 2, before any password is asked). Because the rule walks over the same `NextPiece` as `WritePrintable`, the two cannot drift apart. Only the text being **written** is checked: the positional record name of `update`, `get` and `delete` is a lookup and stays with the old behavior (the UTF-8 check); this way a record left by an old version or by another writer, with a control character in its name, can be found, renamed and deleted. Notes and passwords are not affected (notes may carry newlines).
* **A new master password of at least 12 characters:** the new master password of `init` and `passwd` (`ReadNewSecret`, `kMinMasterCharacters = 12`) is counted in **characters**, not bytes (`CountCharacters`: a valid UTF-8 sequence is one character, and every byte that is not part of a sequence also counts as one character; only empty text is zero). The count is made at the first entry, before the repeat prompt is shown; a short password is rejected with `kMasterTooShort` (`the new master password must be at least 12 characters`, exit 1). 12 Turkish letters are accepted, 11 are rejected. The master password of an existing vault is not checked when it is opened: an old password shorter than 12 characters still opens the vault; only the new password given with `passwd` must be 12 or more. Record passwords are not affected.
* **Memory warning:** the warning about memory that cannot be locked, shown with `--allow-unlocked-memory`, is written once per process. If `RLIMIT_MEMLOCK` is below the Argon2id cost, the warning that is given (§7.3) is also once per process (one command may derive several keys).

*`get` and the clipboard*
* **Options:** `--field password|username|url|notes` (default `password`), `--print`, `--timeout <sec>` (1..3600, default 15). Using `--print` together with `--timeout` is a usage error. An empty field is rejected for the clipboard with `kFieldEmpty` (the clipboard is not touched); with `--print` an empty output and exit code 0 are given. The value is written from the vault buffer straight to the tool or to the output; no intermediate copy is made.
* **Tool detection (§9.3):** if `WAYLAND_DISPLAY` is set, `wl-copy` **and** `wl-paste`; otherwise, if `DISPLAY` is set, `xclip`, then `xsel` (always with `--clipboard`; otherwise PRIMARY would be used). There is no fallback between families: if `wl-clipboard` is missing in a Wayland session, it does not switch silently to XWayland and returns `kNoClipboardTool`; the user picks `--print` on their own. The tool is looked up only in the **absolute** entries of `PATH` (relative or empty entries are ignored, to prevent running from the current directory). The tool is found **before** the master password is asked.
* **Tool call:** no shell; with `posix_spawn` from an absolute path, passing the environment (`DISPLAY`, `XAUTHORITY`, `WAYLAND_DISPLAY`, `XDG_RUNTIME_DIR`); the value is written to the tool's stdin (no argument or temporary file), and the tool's stdout/stderr are `/dev/null`. The tool starts with an empty signal mask, whatever nilkey has blocked. Writing and waiting together are limited to 5 seconds; a tool that hangs is killed. A tool that does not read cannot kill the process through `SIGPIPE` (`SIGPIPE` is ignored while writing).
* **Cleaner process:** it is `fork`ed after the vault buffers and the key have been destroyed, the stack has been zeroed with `sodium_stackzero`, and after `fflush`; only plain data passes to the child (the tool, the BLAKE2b digest and its length, the duration). The child opens a new session (`setsid`), ignores `SIGHUP`/`SIGINT`/`SIGQUIT`/`SIGTSTP`, unblocks every signal (`SIGTERM` ends it), connects the standard streams to `/dev/null`, and closes the other descriptors. Before `fork`, the parent blocks `SIGHUP` (until the child moves to its own session it is in the old process group), and it does not say "will be cleared in N seconds" before it sees the child's "I am ready" byte (at most 2 s); if the child does not start, the parent clears the clipboard itself at once and reports an error.
* **Signals during a copy:** `SIGINT`, `SIGTERM`, `SIGHUP`, `SIGQUIT` and `SIGTSTP` are blocked from just before the value is handed to the tool until the cleaner has reported that it runs, or the clipboard has been cleared instead. A signal that arrives meanwhile takes effect right after that, possibly before the "Copied" line. The password prompt, the key derivation and `--print` are not covered: Ctrl-C works there at once.
* **A failed copy:** the tool may have taken the value before it failed (Ctrl-C at the terminal reaches the tool too, because it is in the same process group), so `get` clears the clipboard at once, without comparing; if that fails as well, it says that the clipboard may still hold the value. This happens only if the copy was tried: a wrong password, a missing record or an empty field leaves the clipboard alone.
* **Clearing decision:** the time is measured with `CLOCK_BOOTTIME` (it runs while the machine is suspended too). When the time is up, the clipboard is read back (at most as long as the length that was copied), and the length and the digest are compared with `sodium_memcmp`; it is cleared only if both are equal. Different content, or a clipboard that cannot be read, is left untouched. The child locks the digest page with `mlock`; if it cannot lock it (`kRequire`), it does not start at all.
* **Clearing with xclip:** xclip has no clear option; `xclip -selection clipboard -in` with an empty stdin takes over the selection and removes the old owner (verified on a real xclip). `--clipboard --clear` is used for `xsel`, and `wl-copy --clear` for Wayland.

*`doctor`*
* Every check is one line: `ok`, `note` (information specific to this machine) or `problem` (breaks an assumption nilkey relies on). The exit code is 1 only if there is a `problem`. It asks for no password, allocates no `SecureBuffer`, takes no lock, and writes no file.
* Checks: the mode of the vault and of the `.lock` file (exactly `0600`), their owner, and that they are not symbolic links; the owner and mode of the parent directory (a `problem` if group or others can write, a `note` if they can only read); `RLIMIT_MEMLOCK`; `PR_GET_DUMPABLE` and `RLIMIT_CORE`; `/proc/swaps`; the clipboard tool.
* `RLIMIT_MEMLOCK` is three lines and follows the distinction of §7.3. The locked memory needed for the vault is two lines: **reading** (`list`, `get`: the payload once, rounded up to pages, plus 32 KiB) and **changing** (`add`, `update`, `delete`, `passwd`: the payload twice, rounded up to pages, plus 256 KiB). A line that does not fit is a `problem` (nilkey refuses those commands); a limit that is enough for reading but not for changing therefore gives `ok` and `problem`, and exit code 1. The third line: if the Argon2id working memory does not fit, a `note` (nilkey only warns). The vault header is read without a password. The constants were measured by finding, by binary search, the smallest limit at which each command runs in a release build without a sanitizer (glibc, 4 KiB pages; 4 KiB steps): reading payload + 10 to 12 KiB, `add`/`update` 2 × payload + 12 KiB, `add` with 64 KiB of notes (the worst case) 2 × payload + 132 KiB. The allowances were chosen with a margin. The numbers are for this machine and build; `doctor` stays an estimate. On large pages every buffer locks at least one whole page, so the allowances are at least a number of pages: reading `max(32 KiB, 4 × page)`, changing `max(256 KiB, 8 × page)`. With 4 KiB pages the result does not change; these page counts were estimated from the 4 KiB measurements and were not measured on a machine with large pages.

**Known limitations:**
* **Clipboard:**
  * The Wayland (`wl-clipboard`) path was not verified with the real tool; the development machine has only an X11 session. Only its argument patterns were tested, with a fake tool. It is not known whether `wl-copy` uses a temporary file under `$XDG_RUNTIME_DIR` while reading from stdin.
  * The `xsel` path was verified by hand with xsel 1.2.1 on X11 (2026-12-06), with `xsel` as the only clipboard tool in `PATH`: `xsel --clipboard --output` adds no trailing newline, so the cleaner's digest matches; `get --timeout 3` left the password on the clipboard and cleared it when the time was up; text that somebody else had copied in between was left alone. This is a manual check; no test runs it.
  * Desktop clipboard history managers may keep the copy; on a real desktop one took over the clipboard selection at once. nilkey clears only the selection.
  * The clipboard tool's own process memory is not `mlock`ed and is not zeroed.
  * If the cleaner dies with `SIGKILL` or at session close, the clipboard is not cleared.
  * `SIGKILL` and `SIGSTOP` cannot be blocked: if one of them hits nilkey between the copy and the start of the cleaner, the value stays on the clipboard.
  * Ctrl-C during the copy waits for the tool (at most 5 s) and for the cleaner to start (at most 2 s); if either fails, also for the clearing (at most 5 s more). Ctrl-Z stops the tool but not nilkey: the tool is killed at its time limit, the clipboard is cleared, and only then does nilkey stop.
  * Clearing after a failed copy can remove something else that was on the clipboard, if the tool failed without taking the value.
  * Only the CLIPBOARD selection is used, not PRIMARY. The chosen field (user name, URL, notes) is handled with the same duration and the same path.
  * The cleaner keeps the digest in memory for the whole wait (an unsalted BLAKE2b; a weak password could be guessed offline). The digest's page is locked, but the other pages that the child inherited from the parent are not.
  * The tool and ready-pipe timeouts use `CLOCK_MONOTONIC`; they stretch while the machine is suspended. The duration promised to the user is kept with `CLOCK_BOOTTIME`.
  * `get --print` writes the fields other than the record name (password, user name, URL, notes) to the terminal as raw bytes; a field that carries an escape sequence can affect the terminal. Records created by nilkey cannot carry escape sequences in the name, user name and URL (the rule above); what can carry them are records from older versions or from other writers, and notes and passwords. This was left deliberately, to keep the full value in a pipe or file; the field is only the vault owner's own data.
* **Commands:**
  * The early check of the record names takes no lock: if, between that open and the lock, another process takes the name or deletes the record, the error is still reported **after** the record password has been typed, in the deciding check under the lock. In the paths that follow with no prompt (`add --generate`, `update` without `--prompt-password`) the name is checked only under the lock; nothing typed is wasted.
  * Only the length of the master password is checked, not its strength: `aaaaaaaaaaaa` passes. A long but guessable password is accepted.
  * `passwd` derives the new key while holding the lock; other writers wait meanwhile.
  * The alignment of `list` guesses the character width of the terminal. The width tables were generated once from the `wcwidth()` output of glibc 2.39; nilkey does not call `wcwidth()` at run time and does not depend on the locale. Sequences that are drawn as a single picture from several code points (flags, families, skin-tone emoji) are counted code point by code point and can shift by a few cells in a terminal.
  * A rejected `delete` gives exit code 1 (scripts cannot tell "failed" from "gave up").
  * Old encrypted versions of a deleted or changed record can remain in backups and disk remnants.
  * The `<vault>.lock` file stays in the directory (deleting it would reopen the race). `flock` is weak on some network file systems.
  * Record names have no Unicode normalization (§6.4).
  * The "no control characters in new text" rule rejects only the characters that would be replaced with `?`. Characters that can leave no trace on screen are accepted in the name, `--username` and `--url`: zero-width and tag characters (e.g. U+180E, U+200B–U+200D, U+2060–U+2064, U+206A–U+206F, U+FEFF, U+E0001, U+E0020–U+E007F), variation selectors (e.g. U+FE00–U+FE0F) and the soft hyphen U+00AD (`PrintableWidth` counts it as 1 cell and the others as 0). The list is not complete. Because of this, two separate records that look the same on screen can be created; this is a deliberate limit.
* **Terminal:** on `SIGKILL` and on a crash, the terminal settings are not restored; if `ECHO` stays off, use `stty sane`.
* **`doctor`:** whether the swap is encrypted and how hibernation is configured are not checked, only the active swap areas are counted; `ptrace_scope` and `core_pattern` are not reported; only the direct parent directory of the vault is checked; the clipboard line shows that the tool is installed, not that it works; the locked memory need is an estimate and looks only at the limit of this process.

**Not backed by tests** (they rest on the design and on review):
* The cleaner process's memory containing no password: `/proc/<pid>/mem` cannot be read because of `dumpable=0`. The assurance is in the structure (`StartCleaner` takes only plain data, the calling scope ended earlier).
* The effect of the `fflush` and `sodium_stackzero` before `fork`, the `sodium_stackzero` on error paths and the deletion of digest copies: the memory content cannot be observed from outside.
* The `SIGHUP` mask: it cannot be told apart by a test, since the ready pipe already prevents the parent from exiting inside the window.
* `SIGTSTP` being held back during a copy: the test child is alone in its session, where the kernel discards the default stop anyway.
* The "may still hold the value" warning being written before a held back signal takes effect (it needs a tool that takes the value, a signal, and then a failing clear).
* The `fork` failure and ready-pipe timeout paths (they cannot be triggered reliably), the machine going into suspend (`CLOCK_BOOTTIME`).
* The `problem` branch of `doctor`'s hardening check (the binary always hardens itself) and the branch where `/proc/swaps` cannot be read.
* The child's `mlock` check (`VmLck`) and the single warning test run only in a build without a sanitizer; ASan/UBSan intercepts `mlock()` and returns success (§7.4).

**Test infrastructure:** a harness with a pseudo-terminal (pty), a fake `xclip` script instead of a real screen and clipboard, the `nilkey_e2e` binary with a cheap Argon2id cost (the production binary never defines this macro), and a smoke test with the production costs, labelled `slow`. Mutation verification was done by hand; it does not run in CI.

**External review (2026-11-22):** a model review (`/code-review high`) was done over all of `src` and `include`; it found no memory safety, cryptography or file format bug. The eight findings ended as follows:
* *Fixed in code:* the cleaner not counting suspended time; writing to the clipboard not being bound to a timeout; the missing `sodium_stackzero` on the failed key derivation and decryption paths; the repeated memory lock warning; `doctor` reading `/proc/swaps` for at most 8 KiB (the finding said "short read", but `fread` loops; the real bug was the 8 KiB limit).
* *Partly fixed:* digest copies (the copy in the child is locked, but the inherited pages are not).
* *Only the documentation was fixed, behavior is the same:* the temporary file claim about `wl-copy`.
* *Left as a deliberate limit:* the raw writing of `get --print`.
This is a single model review; it does not replace an independent audit done by a human or by a second tool.

---

## 10. Mandatory Automated Test Matrix

All tests must pass in full with `tests/test_framework.hpp` + `CTest`, under an `-fno-exceptions` build with **ASan + UBSan** enabled:

1. **Bit-flipping / tampering:** every single-bit change in each field of the 66-byte header (magic, version, KDF parameters, salt, nonce, payload_len), in the ciphertext body and in the 16-byte Auth Tag must be rejected. *Test cost note:* bit flips inside `kdf_mem_kib` can produce very large values within the valid range (e.g. a single bit makes Argon2 run with ~1 GiB). In the tests, these runs are rejected by a compile-time upper bound macro that exists only in the test target (e.g. `NILKEY_TEST_MAX_KDF_MEM_KIB`); this macro is not defined in the main `nilkey` binary.
2. **Zero-knowledge verification:** when a wrong master password is given, an error must be returned and zero bytes of plaintext must come out.
3. **Nonce uniqueness:** in successive add/update operations it must be verified that the 24-byte nonce in the file header changes every time.
4. **Re-keying (`passwd`):** after a master password change, both the 16-byte salt and the 24-byte nonce must change, the old password must be rejected, and the new password must decrypt all the records completely.
5. **File integrity and permissions:** the permissions of a created or updated `.vault` file must be exactly `0600`; truncated files, files with extra (trailing) bytes, and files that exceed the 16 MiB limit must be rejected.
6. **TLV bounds and corruption tests:** corrupt length fields, integer overflow attempts, and repeated field/record names must be rejected; unknown TLV type codes must be skipped safely; passwords that contain UTF-8 and embedded NUL bytes must round-trip without problems.
7. **Hybrid `RLIMIT_MEMLOCK` test:** in a lock failure simulation it must be verified that the default mode behaves fail-closed, and that with `--allow-unlocked-memory` it continues with a warning.
8. **Parser fuzzing (libFuzzer):** the two targets under `tests/fuzz/` use only the clang libFuzzer (no new library). `fuzz_header`: an accepted header must stay within the limits of §4.1 and §5, and must be byte for byte identical when serialized again. `fuzz_envelope`: in an accepted envelope the records must be contiguous and fill the payload exactly, the names must be unique, there must be at most 64 fields per record, and the known fields must be preserved when rewritten and read back. The seed inputs are generated from code and run in every build with the `fuzz_*_replay` tests. These targets use their own `NILKEY_FUZZ_CHECK` macro instead of `test_framework.hpp` (if a condition does not hold the process stops; only the expression text and `file:line` are printed). Fuzzing is built with `NILKEY_ENABLE_FUZZING=ON` (Clang and a sanitizer are required); CI runs each target for 60 s. An input that finds a bug is added to the seed list together with the fix. *Limit:* a short run that finds nothing does not prove there is no bug; `ParseArgs` is not fuzzed.

---

## 11. Phased Development Roadmap

* **Phase 0 — Project Skeleton and Build Gate:** `CMakeLists.txt`, `libsodium` (>= 1.0.18) detection, `-Wall -Wextra -Werror -fno-exceptions -fno-rtti`, the ASan/UBSan profile, `Result<T, Error>`, `tests/test_framework.hpp` and the first `CTest` run.
* **Phase 1 — Secure Memory and Process Hardening:** `SecureBuffer` (RAII + hybrid `sodium_mlock` + `sodium_mprotect` + guard classes), `ProcessHardening` (`sodium_init`, `prctl`, `RLIMIT_CORE`, `umask`) and unit tests.
* **Phase 2 — Cryptographic Core and File Layer:** 66-byte header parsing/writing (`"NILKEY1\0"`), `Argon2id` + `XChaCha20-Poly1305` (AAD), atomic file saving (`0600` + `fsync` + `rename` + directory `fsync`) and all the bit-flipping/tampering tests.
* **Phase 3 — Binary TLV Serialization and the Vault Data Model:** A dependency-free TLV reader/writer, record CRUD logic, bounds/overflow/UTF-8+NUL and forward compatibility tests.
* **Phase 4 — CLI, Terminal Input, Clipboard and `doctor`:** The subcommand router, `termios` echo-off password reading, the Wayland/X11 15 s smart clipboard cleaner, the `doctor` check and end-to-end integration tests.
