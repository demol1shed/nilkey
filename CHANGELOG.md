# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
The version of the vault file format (the `version` field in its header) is
independent of the version of the program.

## [Unreleased]

### Fixed

- A vault in a directory that can be written but not read is no longer changed
  by a save that then reports a failure: the save is refused before anything is
  written.
- When the vault was replaced but syncing its directory failed, the message now
  says that the change was saved but may be lost after a power failure. Before,
  `passwd` looked failed although the new password was already in effect.
- `init` syncs the parents of the directories it creates, so that a power failure
  right after it cannot drop a new directory together with the vault.
- A signal (Ctrl-C, `SIGTERM`, a closed terminal) that reaches `get` while it
  copies no longer leaves the value on the clipboard for good: it takes effect
  only once the process that clears the clipboard is running.
- `get` clears the clipboard when the clipboard tool fails, because the tool may
  have taken the value before it failed.

## [0.2.3] - 2026-12-08

### Added

- `AUDIT.md`, a reader's guide for reviewers: code map, how to check the
  invariants, what the tests show and questions to ask.
- `SECURITY.md`: findings are reported as public issues while the project is
  pre-alpha.

### Changed

- `SPEC.md` and `CLAUDE.md` are now in English, so that all documents are.
- The README status box counts all five phases (0 to 4) of `SPEC.md` section 11.
- `SPEC.md` section 9.4: the `xsel` clipboard path was checked by hand with the real tool; only the Wayland path is still unchecked.

## [0.2.2] - 2026-12-04

### Added

- libFuzzer targets for the vault header parser and the TLV parser, built with
  `-DNILKEY_ENABLE_FUZZING=ON` (Clang). Their seed inputs run as ordinary tests
  in every build, and CI fuzzes each target for 60 seconds.

### Fixed

- **Record name errors are reported before the record prompts.** `add` without
  `--generate` and `update --prompt-password` used to ask for the record
  password twice and only then say that the name was already taken, the record
  did not exist or the `--rename` target belonged to another record. They now
  check the names when they open the vault to verify the master password, with
  no extra key derivation. The check under the vault lock still decides.

## [0.2.1] - 2026-11-27

### Changed

- `add --generate` and `update` without `--prompt-password` derive the key once
  again instead of twice. Nothing is asked after the master password there, so
  the early check had nothing to protect.

### Fixed

- `doctor` grows its memory lock estimate on systems with large memory pages. The
  allowance for small buffers was fixed, so with 64 KiB pages it could report a
  limit as enough when the commands would refuse to run. The new figures are
  estimates that have not been measured on such a system; 4 KiB pages give the
  same numbers as before.
- The warning that `ulimit -l` is below the Argon2id memory cost is printed once
  per command. `add` and `update` printed it twice and `passwd` three times.
- Bytes from `0x80` to `0xBF` that were not part of a UTF-8 sequence (possible
  on a terminal that does not use UTF-8) were not counted as characters. A new
  master password could be counted as too short, and a record password made only
  of such bytes was refused with the message about the master password. Every
  byte that is not part of a valid UTF-8 sequence now counts as one character.

## [0.2.0] - 2026-11-25

### Added

- **A new master password needs at least 12 characters.** `init` and `passwd`
  refuse a shorter one before asking for it a second time. Characters are
  counted, not bytes, so 12 Turkish letters pass and 11 do not. Only the length
  is checked, not how guessable the password is. A vault whose master password is
  shorter still opens; only a new master password must be 12 or more.

### Changed

- **`doctor` sizes the memory lock need per kind of command.** It used one
  estimate (twice the payload plus 256 KiB), so with a 64 KiB `ulimit -l` it
  reported a problem although `list` worked. It now prints one line for reading
  (`list`, `get`: the payload plus 32 KiB) and one for changing (`add`,
  `update`, `delete`, `passwd`: twice the payload plus 256 KiB). A limit that
  covers reading but not changing gives `ok` and `problem`. The numbers come from
  measuring the release build and stay an estimate.
- **No control characters in new names and options.** `add` (the name,
  `--username`, `--url`) and `update` (`--rename`, `--username`, `--url`) now
  refuse text that would not show as written: control characters such as ESC,
  tab and newline, and direction marks such as U+202E. Before, they were
  accepted and `list` showed them as `?`. The command fails with exit
  code 2 before any password is asked. Notes and passwords are not affected, and
  records that already have such a name can still be found, renamed and deleted.
- **`list` on a terminal.** When the output goes to a terminal, `list` prints a
  header and lines up the columns: names, user names and times each start at the
  same place, and each column is as wide as its longest entry (measured in
  terminal cells, so most emoji and East Asian characters line up too). When the
  output goes to a pipe or a file, the rows are still `name`, `username` and
  `updated_at` separated by tabs.

### Fixed

- **A wrong master password is noticed before the record prompts.** `add`,
  `update` and `passwd` used to ask for the record password (or the new master
  password) twice and only then say the master password was wrong. They now open
  the vault right after the master prompt and stop there if it is wrong. The cost
  is one more key derivation per command. A name that already exists, a missing
  record and a taken `--rename` target are still reported after the prompts.

## [0.1.0] - 2026-11-23

First release. nilkey is pre-alpha: its design has not been independently
audited, so do not store real secrets with it. What it does not protect against
and what rests on design and review rather than on a test is listed in
[`SPEC.md`](SPEC.md) section 9.4.

### Added

- **Vault file format.** A 66-byte header that is authenticated in full as
  additional data (magic, format version, Argon2id costs, salt, nonce, payload
  length). The key comes from the master password with Argon2id (64 MiB, 3
  passes by default); the payload is sealed with XChaCha20-Poly1305. Costs
  below a floor or above a ceiling are rejected before any memory is allocated,
  so a tampered header can neither weaken the key derivation nor make it ask for
  an unreasonable amount of memory.
  Every save uses a fresh nonce; `passwd` also uses a fresh salt. All
  cryptography comes from libsodium.
- **Records.** A dependency-free binary TLV payload: strict UTF-8 for names, user
  names, URLs and notes; passwords are raw bytes (embedded NUL bytes are fine);
  limits of 100,000 records, 64 fields per record and 16 MiB in all. Fields that
  a newer version wrote are kept when a record is updated.
- **Memory and process hardening.** `SecureBuffer` (guard pages, `mlock`,
  `mprotect`, zeroed on release) holds every password, key and decrypted
  payload. Locking memory fails closed, with a pointer to `nilkey doctor`;
  `--allow-unlocked-memory` continues with a warning. At start-up the process
  turns off core dumps and ptrace (`PR_SET_DUMPABLE`, `RLIMIT_CORE`) and sets
  `umask` to 0077. The stack is scrubbed after key derivation, decryption and
  password input, on failure paths too.
- **Files.** Saves are atomic and durable (temporary file, `fsync`, `rename`,
  directory `fsync`) with mode `0600`. Symbolic links are refused. Commands that
  change the vault hold an `flock` on `<vault>.lock` for the whole
  read-modify-write cycle; `list` and `get` need no lock.
- **Commands.** `init`, `add`, `get`, `list`, `update`, `delete`, `generate`,
  `passwd` and `doctor`. Master and record passwords are read from the terminal
  with echo off and never from the command line; `--notes-stdin` reads notes from
  stdin. `generate` draws unbiased characters with `randombytes_uniform`.
  Exit status is 0 for success, 1 for a failed command, 2 for a wrong command
  line and 130 when the user aborts.
- **Clipboard.** `get` copies a field with `wl-copy` (Wayland), `xclip` or `xsel`
  (X11) and starts a detached process that clears the clipboard after 15 seconds
  (`--timeout`, 1 to 3600), but only if it still holds the copied text; it
  compares a BLAKE2b digest and never holds the text itself. `get --print` writes
  the field to stdout instead.
- **`doctor`.** Reports the mode and owner of the vault, its lock file and its
  directory, the memory lock limit against what the vault needs, core dump
  settings, active swap areas and the clipboard tool. It asks for no password.
- **Tests and CI.** A single-header test framework, a pseudo-terminal harness, a
  fake clipboard tool and end-to-end suites for every command; the production
  binary is smoke tested with the production Argon2id costs. GitHub Actions
  builds with g++-13 and clang++-18, with and without AddressSanitizer and
  UndefinedBehaviorSanitizer, treats warnings as errors and checks that the
  release binary is position independent with full RELRO and immediate binding.
- **Build.** C++20 with `-fno-exceptions` and `-fno-rtti`; libsodium (1.0.18 or
  newer) is the only dependency. Linux only.

[Unreleased]: https://github.com/demol1shed/nilkey/compare/v0.2.3...HEAD
[0.2.3]: https://github.com/demol1shed/nilkey/compare/v0.2.2...v0.2.3
[0.2.2]: https://github.com/demol1shed/nilkey/compare/v0.2.1...v0.2.2
[0.2.1]: https://github.com/demol1shed/nilkey/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/demol1shed/nilkey/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/demol1shed/nilkey/releases/tag/v0.1.0
