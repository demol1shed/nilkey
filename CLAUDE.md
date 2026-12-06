# CLAUDE.md — `nilkey` Development Contract and Engineering Rules

This file defines the binding working rules for AI coding agents (Claude Code) that work on **`nilkey`** (Zero-Knowledge CLI Password Vault), an open source C++20 project.

The single source of truth (Single Source of Truth) for technical requirements, the binary file format, the cryptographic parameters and the test matrix is **`SPEC.md`** in the project root. Do not make any assumption that conflicts with `SPEC.md`; if you see an ambiguity, ask the user before writing code.

---

## 1. Role, Communication and Workflow (Mandatory)

* **Division of roles:** You implement as a senior C++ systems/security developer; the user is the architect and the security auditor (code reviewer). One of the core goals of this project is that every security-critical line can be easily read and audited by a human.
* **Language rule:**
  * All communication with the user (plans, explanations, questions and code review) is conducted in **Turkish**.
  * For the sake of open source hygiene, all source code, identifiers, comments, CLI help/error messages, test names and all Markdown documents (`README.md`, `SPEC.md`, `CHANGELOG.md`, `CLAUDE.md`) are written in **English**.
* **Plan-first approval gate:**
  1. In any phase or task, **before writing code**, always present a short implementation plan and the list of files that will be created or changed.
  2. Do not create files or change code **without the user's explicit approval**.
* **Single-phase rule:** Work on only the active phase (`SPEC.md` Section 11) at a time. Do not move on to the next phase before all of a phase's tests pass under ASan + UBSan with zero warnings and the user has approved.
* **Simplicity rule:** Do not write overly complex template metaprogramming, unnecessary abstraction layers, or "clever" one-line tricks. Write clear, plain, readable and predictable C++20.

---

## 2. Absolute Prohibitions (C++20 Security Guardrails)

A violation of the following rules is never acceptable:

1. **C++ exception ban (`-fno-exceptions -fno-rtti`):**
   * **NEVER** use `try`, `catch`, `throw` in the code base and in the tests.
   * Every function that can return an error must return `[[nodiscard]] nilkey::Result<T, Error>` or `[[nodiscard]] nilkey::Status`.
   * Avoid STL operations that can throw exceptions (e.g. `std::stoi`, an out-of-range `.at()`); use `std::from_chars` and explicit bounds checks.
2. **Ban on standard containers for sensitive data:**
   * **NEVER** use `std::string`, `std::vector` or `std::stringstream` for the master password, the derived key, a record password or decrypted TLV buffers.
   * All sensitive data is held only in the copy-proof RAII class `nilkey::SecureBuffer`.
3. **C-string / `strlen` ban (for passwords):**
   * Passwords can contain Unicode characters and embedded `\0` (NUL) bytes. Never use `strlen` or a null-terminated C string assumption for password lengths; always use `SecureBuffer` / `std::span<const std::byte>`, which carry their length.
4. **Ban on custom cryptography and weak RNGs:**
   * Never write any encryption, KDF, MAC or hash algorithm from scratch.
   * **NEVER** use `std::rand`, `rand()`, `std::mt19937` or `std::random_device` to generate random data. Use only `libsodium`'s `randombytes_buf()` and, for unbiased selection, `randombytes_uniform()`.
5. **Timing attack ban:**
   * **NEVER** use `==`, `!=` or `std::memcmp` when comparing keys, digests (hashes), passwords or verification data. Use only the constant-time `sodium_memcmp()`.
6. **Ban on ignoring return values:**
   * The return values of the calls `sodium_init`, `sodium_mlock`, `sodium_mprotect_*`, `crypto_pwhash`, `crypto_aead_*`, `prctl`, `setrlimit`, `open`, `read`, `write`, `fsync`, `close`, `rename`, `unlink` are **NEVER** ignored.
   * `read`/`write` calls must handle partial reads/writes and `EINTR` loops correctly.
7. **Ban on logging sensitive data / leaking it through errors:**
   * Never print a password, a key, or nonce/plain TLV content into `Error` structures, into `stderr`/`stdout` output, or into failed test messages.
8. **Ban on external dependencies:**
   * **NEVER** add a third-party library (JSON, a CLI library, Catch2, GoogleTest, OpenSSL and the like) other than `libsodium` (>= 1.0.18). Tests are written with our own single-file `tests/test_framework.hpp` framework and `CTest`.

---

## 3. Architectural Implementation Details

* **`SecureBuffer` contiguous allocation:** Because of the guard pages, `sodium_malloc()` spends 3-4 extra virtual memory pages on every allocation. Instead of calling a separate `sodium_malloc` for every small record field, manage the plaintext TLV payload and the keys in a small number of contiguous blocks.
* **Hybrid `RLIMIT_MEMLOCK` check:** `sodium_malloc()` can return unlocked memory even if locking fails; for this reason the return value of `sodium_mlock()` must be verified separately. The default behavior is **fail-closed** (give an error + direct the user to `nilkey doctor`); only when `--allow-unlocked-memory` is given explicitly does it continue, writing a warning to `stderr`.
* **Stack hygiene:** At the end of sensitive key derivation, decryption and password reading flows, call `sodium_stackzero(4096)`.
* **`libsodium` Argon2id parallelism note:** `crypto_pwhash()` uses `p = 1` internally. `kdf_parallelism = 1` is written in the V1 file header; when reading, an error is returned if `kdf_parallelism != 1` is seen.
* **Memory cleanup before `fork()`:** Before the clipboard cleaner child process is started, all open vault buffers and keys must have been zeroed and released; no plaintext password is passed to the child process, only the `BLAKE2b` digest.
* **KDF test cost:** Production code enforces the lower bounds `mem_kib >= 19456` and `iterations >= 2`. So that unit tests run quickly, a compile-time macro specific to the test target (`NILKEY_ALLOW_TEST_KDF`) can be defined; this macro is NEVER defined in the main `nilkey` binary.

---

## 4. Build and Verification Gate (Definition of Done)

Before you report a phase or a change as "done", **run the following commands yourself** and summarize their results:

```bash
# 1. Configure with Debug + ASan + UBSan + -Werror
cmake -B build-debug \
  -DCMAKE_BUILD_TYPE=Debug \
  -DNILKEY_ENABLE_SANITIZERS=ON

# 2. Build with zero warnings
cmake --build build-debug -j

# 3. Run all the tests under the sanitizer
ctest --test-dir build-debug --output-on-failure
```

Also verify, when needed, that the release hardening build is not broken:
```bash
cmake -B build-release -DCMAKE_BUILD_TYPE=Release -DNILKEY_ENABLE_SANITIZERS=OFF
cmake --build build-release -j
```

**Acceptance criteria:**
* Number of compiler warnings: **0** (`-Wall -Wextra -Werror -Wpedantic -Wconversion -Wshadow`).
* Number of ASan / UBSan findings: **0**.
* Number of failed tests: **0**.

**Sanitizer and test rules:**
* The sanitizer build is made with `-fno-sanitize-recover=all`; otherwise UBSan prints the finding and carries on with exit code 0, and the "0 findings" criterion is not enforced in CTest. The CTest environment takes the `ASAN_OPTIONS` / `UBSAN_OPTIONS` values from CMake; they are not set by hand.
* `Result`/`Status` access is done with `std::get_if`; `std::get` is not used (under `-fno-exceptions` it silently calls `abort` on the wrong alternative).
* The test framework prints no value in an error message (only the expression text and `file:line`); bytes that contain secrets are compared with a `sodium_memcmp`-based macro.
* New behavior requires a new test. A new test file is added to the relevant target in `CMakeLists.txt`.

---

## 5. End-of-Phase Security Self-Audit Report

After the coding and the test run of each phase are finished, present the user with a short **Security Self-Audit Summary**:
1. The files that were created/changed and their short tasks.
2. Memory safety check (which buffers were managed with `SecureBuffer`, the zeroing and `mprotect` flow).
3. Bounds/overflow and error path checks (which POSIX/`libsodium` return values and integer overflows were checked).
4. A summary of the test and ASan/UBSan run output.

---

## 6. Phase Tracking

* **Current phase:** None (Phases 0-4 in SPEC §11 are complete)
* **Completed phases:** Phase 0 (Project Skeleton and Build Gate), PR #2; Phase 1 (Secure Memory and Process Hardening), PR #5 and #6; Phase 2 (Cryptographic Core and File Layer), PR #10, #11, #12 and #13; Phase 3 (Binary TLV Serialization and the Vault Data Model), PR #15, #16 and #17; Phase 4 (CLI, Terminal Input, Clipboard and `doctor`), PR #18, #19, #20, #21, #22, #23, #24, #25, #26 and #27.

---

## 7. Git Workflow

The history is kept clean: small, descriptive commits at logical points; one commit = one logical change. Refactoring, behavior changes and tests are separate commits so that the reviewer can read the code piece by piece. Commit messages and PR texts are in **English**.

* There is **no** direct commit or push to `main`. A topic branch of the form `<type>/<short-description>` (e.g. `build/phase-0-skeleton`, `docs/project-conventions`) → push → `gh pr create` (Summary + Test plan) → merge with a PR once CI passes → delete the branch. A PR carries a single concern.
* **Merge method: rebase-merge** (linear history, atomic commits are kept). Exception: if the PR's commits are scattered/WIP, squash-merge; the squash message must also follow the format below. Plain merge commits are not used.
* Ask the user before committing; push, tag and release are outward-facing operations and are done only if the user asks.
* Every commit is a single logical change, builds, and passes the tests. No WIP/fixup commits are left in a PR (`--amend` before push).
* Never commit a secret, a key, a `.vault` file or build output; no unrelated formatting changes are made.

### Commit messages

Conventional Commits 1.0:

* Subject: `<type>(<optional-scope>): <imperative summary>`. Imperative mood ("add", not "added"), lowercase after the colon, at most 72 characters, no period at the end. The scope names the module/area (e.g. `core`, `crypto`, `cli`).
* Types: `feat`, `fix`, `perf`, `refactor`, `docs`, `test`, `build`, `ci`, `chore`, `style`, `revert`.
* Body (after a blank line, ~72 columns): what and **why**, not how. Required except for trivial one-liners.
* Breaking change: `!` after the type/scope and a `BREAKING CHANGE:` footer. Issues go in the footer (`Fixes #123`, `Refs #123`).
* The PR title follows the same format; the PR body contains a **Summary** (what and why) and a **Test plan** (the build/ctest commands that were run).

### Releases

* SemVer 2.0 `MAJOR.MINOR.PATCH`: `feat` → MINOR, `fix`/`perf` → PATCH, breaking change → MAJOR (MINOR before 1.0.0). Pre-releases are `-rc.1`, `-beta.1`. The vault file format version (the `version` field) is independent of the application version.
* Tag: `vX.Y.Z` annotated (`git tag -a v1.2.0 -m "v1.2.0"`), only on the default branch after the release PR has been merged. A published tag is never moved or deleted; a new patch is released.
* `CHANGELOG.md`: Keep a Changelog format (`Added`, `Changed`, `Deprecated`, `Removed`, `Fixed`, `Security`; newest first, `Unreleased` at the top), derived from Conventional Commits since the last tag.
* Release PR: titled `chore(release): vX.Y.Z`, it only raises the version and moves `Unreleased` into the new version section.
* GitHub Release: `gh release create vX.Y.Z --title "vX.Y.Z" --notes-file <notes>`; `--prerelease` for pre-releases. Tag/release only if the user asks.
