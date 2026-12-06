# Audit guide

A short reader's guide for anyone who wants to review `nilkey`. It does not repeat
the design: [`SPEC.md`](SPEC.md) is the single source of truth, and this file
points into it by section number.

## Status

`nilkey` is pre-alpha and has **not been independently audited**. The only review
so far is one model-assisted review of all of `src` and `include` (2026-11-22),
described in [`SPEC.md`](SPEC.md) section 9.4 under "External review", with how
each finding ended. It does not replace a review by a person who is not the
author. Do not store real secrets with it yet.

## Where to start

1. [`SPEC.md`](SPEC.md) section 2: the threat model, what is in scope and what is
   not.
2. Sections 4 to 6: the cryptography, the 66-byte file header, the encrypted
   payload format.
3. Sections 7 and 8: memory handling and process hardening, atomic saving.
4. Section 9.4: decisions of the command line and the known limits.

## Code map

About 4,050 lines in `src/` and 1,300 in `include/nilkey/`. Read in this order;
the line counts are from `wc -l` on this revision.

**Tier 1: cryptography, memory and the file**

| File | Lines | What it does |
| :--- | ---: | :--- |
| `src/crypto.cpp` | 179 | Argon2id key derivation, XChaCha20-Poly1305 seal and open |
| `src/vault_format.cpp` | 122 | The 66-byte header: parsing, writing, parameter bounds |
| `src/secure_buffer.cpp` | 143 | `SecureBuffer`: guarded, locked memory with scoped access |
| `src/tlv.cpp` | 291 | The binary TLV payload: reader, writer, limits, UTF-8 checks |
| `src/vault.cpp` | 285 | The record model on top of one `SecureBuffer` |
| `src/store.cpp` | 121 | Loading, saving and the `flock` lock |
| `src/atomic_file.cpp` | 163 | Temporary file, `fsync`, `rename`, symlink refusal |
| `src/hardening.cpp` | 23 | `PR_SET_DUMPABLE`, `RLIMIT_CORE`, `umask` |
| `src/main.cpp` | 21 | Start-up order |

**Tier 2: where secrets enter and leave**

| File | Lines | What it does |
| :--- | ---: | :--- |
| `src/commands.cpp` | 1045 | Every subcommand: order of prompts, lock and save |
| `src/terminal.cpp` | 309 | Echo-off password reading from `/dev/tty` |
| `src/fd_io.cpp` | 50 | Whole reads and writes on a file descriptor |
| `src/cli.cpp` | 153 | Dispatch and exit codes |
| `src/args.cpp` | 150 | Command line parsing |

**Tier 3: the rest**

| File | Lines | What it does |
| :--- | ---: | :--- |
| `src/clipboard.cpp` | 496 | Clipboard tools and the cleaner process |
| `src/passgen.cpp` | 95 | Password generation |
| `src/display.cpp` | 317 | Printable output and column widths |
| `src/doctor.cpp` | 87 | The `doctor` report |

## Invariants and how to check them

The rules are in [`CLAUDE.md`](CLAUDE.md) section 2. They fall into three groups.

**Checked by a search.** From the repository root:

```bash
grep -rnwE 'memcmp|strlen|rand|srand|mt19937|random_device' src include
grep -rnE '\b(try|catch|throw)\b' src include
```

The first search finds two lines. `src/terminal.cpp:204` calls `strlen` on a
constant prompt text, not on a password. `include/nilkey/crypto.hpp:6` is a
comment. The second search finds one line, `include/nilkey/cli.hpp:37`, where
"catch" is a word in a comment. Passwords and digests are compared with
`sodium_memcmp` (`src/terminal.cpp`, `src/clipboard.cpp`), and random data
comes from `randombytes_buf` and `randombytes_uniform`.

**Enforced by the build.** `-fno-exceptions -fno-rtti`, `-Wall -Wextra -Werror
-Wpedantic -Wconversion -Wshadow`, and `-fno-sanitize-recover=all` in the
sanitizer build, so a finding aborts the test. See `CMakeLists.txt`.

**Only a reader can check these.**

- Secrets live only in `SecureBuffer`; no `std::string` or `std::vector` ever
  holds a password, a key or decrypted payload bytes.
- Every return value in the list of `CLAUDE.md` section 2.6 is checked.
- Error messages are static text and carry no secret.
- Nothing `fork`s while the vault lock is held, and the vault buffers are gone
  before the cleaner process starts.

## What the tests show

- The test matrix is in [`SPEC.md`](SPEC.md) section 10: tampering with every
  header field and the ciphertext, wrong password, nonce and salt renewal, file
  modes, TLV corruption.
- Two libFuzzer targets, `fuzz_header` and `fuzz_envelope`, run for 60 seconds
  each in CI. A short run that finds nothing is not proof. `ParseArgs` is not
  fuzzed.
- Some parts have no test and rest on the design and on review: the list "Not
  backed by tests" in [`SPEC.md`](SPEC.md) section 9.4.
- The test of the lock policy runs only in a build without a sanitizer, because
  ASan and UBSan intercept `mlock()` ([`SPEC.md`](SPEC.md) section 7.4).
- Mutation checks of the tests were done by hand and do not run in CI.

## Reproduce

The build, test and fuzz commands are in the [`README.md`](README.md). The three
configurations used for every change are g++ Debug with ASan and UBSan, g++
Release, and clang++ with sanitizers; CI runs them and the fuzz job.

## Questions for a reviewer

1. `SecureBuffer`: can any path leave a guard open, or leave a buffer readable,
   without reaching one of the `abort()` calls?
2. TLV and header parsing: is every length checked against the remaining bytes
   before it is used, and is every sum or product checked for overflow?
3. Is the whole 66-byte header really the AAD in both `Seal` and `Open`, and does
   any parameter that is read get checked before memory is allocated for it?
4. `atomic_file`: can a symbolic link or a swapped file between the `lstat` and
   the `open` redirect a write or a read?
5. The `.lock` file and `rename`: does the lock cover the whole read, change and
   save cycle, including when two processes start at once?
6. The cleaner process: does anything of the password reach the child, and are
   there paths where the clipboard is left uncleared that the documentation does
   not mention?
7. Terminal handling: after a signal or an error, are the terminal settings
   always restored, and can a prompt be answered from anything but `/dev/tty`?
8. `GeneratePassword` retries until every chosen class is present. Does that
   change the distribution of the result in a way that matters?
9. The memory lock policy: are there allocations of secrets that bypass
   `SecureBuffer`, such as the Argon2id working memory
   ([`SPEC.md`](SPEC.md) section 7.3)?
10. Output: can text that comes from the vault reach the terminal without
    `WritePrintable`, and what does `get --print` leave to the caller
    ([`SPEC.md`](SPEC.md) section 9.4)?

## Known limits

They are listed where they belong, with the reasons: [`SPEC.md`](SPEC.md)
sections 2.2 (out of scope), 7.3 and 7.4 (memory), and 9.4 (command line,
clipboard, `doctor`). The memory lock estimate of `doctor` for large pages has
not been measured on real hardware.

To report a finding, see [`SECURITY.md`](SECURITY.md).
