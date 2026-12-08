# stego

CLI in Go that encrypts files in place with age (post-quantum hybrid keys ML-KEM-768 + X25519, ChaCha20-Poly1305). See README.md (Italian) for usage.

## Commands

```
go build -o stego .
go vet ./... && GOOS=windows go vet ./...
go test -race ./...          # ~10 s: includes an end-to-end signal test
go test -short ./...         # skips it
```

Version: `version` constant in `main.go` (currently 0.1.0); it matches the milestone being worked on.

Minimum Go: 1.26 (required by `golang.org/x/crypto`). `go.sum` is committed: never build without it.

## Layout

- `main.go`: CLI, keygen, lock, unlock, ls, passphrase and key loading, file helpers
- `fingerprint.go`: public key fingerprint, `-expect` / `STEGO_EXPECT` pin for lock
- `cleanup.go`: temp file registry, SIGINT/SIGTERM cleanup, leftover temp warnings
- `ui.go`: glyphs, colours, output lines, `safe()` sanitiser for untrusted text
- `vt_windows.go` / `vt_other.go`: ANSI support on Windows consoles
- `*_test.go`: tests; helpers (`testKeys`, `craftAge`, `writeTestKey`, `writePassFile`, `captureOutput`) live in `main_test.go`, `passphrase_test.go`, `ui_test.go`

## Security model

- Anyone with `stego.pub` can create valid `.age` files (age does not authenticate the sender): treat every `.age` file and every decrypted tar header as untrusted input.
- Recovery without stego must keep working: `age -d -i stego.key FILE.age | tar -x` (age CLI ≥ 1.3.0 for hybrid keys).
- Keys are post-quantum only (decided for #24): keygen creates hybrid keys, lock refuses X25519 public keys; unlock/ls still read X25519 identities (old files). No migration command.
- unlock writes only through `os.Root` (no escape via symlinks); every name or error printed goes through `safe()` (helpers in `ui.go` already do it).
- Every temp file registers its cleanup with `trackTemp` (unlock temp files hold plaintext).
- No passphrase in environment variables: terminal or `-passphrase-file` only; every keygen source is validated.
- Security fixes come with a regression test and a mutation check (remove the safeguard, the test must fail).
- No raw bidi/control characters in sources (Trojan Source): write them as `\u` / `\x` escapes.

## Work tracking

Work is split into GitHub issues on `mas-projects/stego`, grouped by milestone:

- 0.1.0: critical fixes (build, baseline tests, exploitable issues) — done
- 0.2.0: hardening and cleanup
- 0.3.0: package layout, CI, signed releases, docs

One branch per issue (`fix/<n>-<slug>`), PR closes the issue, merge commit into `main`.
