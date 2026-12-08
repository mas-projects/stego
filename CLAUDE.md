# stego

CLI in Go that encrypts files in place with age (X25519 + ChaCha20-Poly1305). See README.md (Italian) for usage.

## Commands

```
go build -o stego .
go vet ./... && GOOS=windows go vet ./...
go test -race ./...
```

Version: `version` constant in `main.go` (currently 0.1.0); it matches the milestone being worked on.

Minimum Go: 1.26 (required by `golang.org/x/crypto`). `go.sum` is committed: never build without it.

## Layout

- `main.go`: CLI, keygen, lock, unlock, ls, key loading, file helpers
- `ui.go`: glyphs, colours, output lines
- `vt_windows.go` / `vt_other.go`: ANSI support on Windows consoles

## Security model

- Anyone with `stego.pub` can create valid `.age` files (age does not authenticate the sender): treat every `.age` file and every decrypted tar header as untrusted input.
- Recovery without stego must keep working: `age -d -i stego.key FILE.age | tar -x`.

## Work tracking

Work is split into GitHub issues on `mas-projects/stego`, grouped by milestone:

- 0.1.0: critical fixes (build, baseline tests, exploitable issues)
- 0.2.0: hardening and cleanup
- 0.3.0: package layout, CI, signed releases, docs

One branch per issue (`fix/<n>-<slug>`), PR closes the issue.
