# stego

CLI in Go that encrypts files in place with age (post-quantum hybrid keys ML-KEM-768 + X25519, ChaCha20-Poly1305). See README.md (English) for usage.

## Commands

```
go build -o stego ./cmd/stego
go vet ./... && GOOS=windows go vet ./...
go test -race ./...          # ~12 s: includes an end-to-end signal test
go test -short ./...         # skips it
go test -run '^$' -fuzz FuzzUnlockFile -fuzztime 60s -fuzzminimizetime 5s ./internal/vault/
PATH=<dir with stego, age, age-plugin-batchpass>:$PATH scripts/recovery-test.sh
```

CI (`.github/workflows/ci.yml`, actions pinned by SHA, Dependabot weekly): tests with `-race` on Linux/macOS/Windows; lint job (gofmt, `go mod tidy -diff`, bidi characters, `GOOS=windows go vet`, staticcheck, govulncheck, gosec with G304 excluded, cross-build of every release target); 60 s fuzz; recovery with the age CLI v1.3.0 (minimum promised in README) and GNU tar. Tool versions are pinned in the workflow `env` (keep `GOVULNCHECK` aligned between `ci.yml` and `vulncheck.yml`). `.github/workflows/vulncheck.yml` runs govulncheck every Monday on `main` (failures are emailed); Dependabot security updates are on. Dependabot PRs are merged by hand, never auto-merged. Deliberate lint exceptions are annotated in code (`//lint:ignore`, `#nosec <rule> -- reason`).

Module: `github.com/mas-projects/stego`. Version: `version` variable in `cmd/stego/main.go` (currently 0.4.0) = the last release on `main`; bump it in the PR that closes a milestone. Release builds set it from the tag (`-X main.version`).

Minimum Go: 1.26 (required by `golang.org/x/crypto`); `toolchain go1.27.4` in go.mod so builds embed a patched standard library. `go.sum` is committed: never build without it.

## Layout

- `cmd/stego`: CLI (`main.go`: entry point, usage, signal handling; `commands.go`: keygen, lock, unlock, ls, verify, fingerprint output). Most tests live here and run the commands end to end.
- `internal/ui`: glyphs, colours, output lines, `Safe()` sanitiser for untrusted text; `vt_*.go` ANSI support on Windows.
- `internal/keys`: `Generate`, `LoadRecipient`, `LoadIdentities`, passphrase input (`ReadPassphrase`, `-passphrase-file`), fingerprint and `CheckExpected`, scrypt work factor.
- `internal/vault`: `LockFile` / `CollectLockJobs` (lock.go), `UnlockFile` / `VerifyFile` / `ReadHeader` / `CollectAgeFiles` and `checkStoredName` (unlock.go), temp file registry and `tempFile` (temp.go), Padmé padding, Windows names, hard link count. Tests needing internals or hooks live here.
- `internal/testutil`: test helpers (`TestKeys`, `CraftAge`, `WriteTestKey`, `WritePassFile`, `CaptureOutput`, …). It must not import the other packages (their internal tests import it), so it mirrors their file name constants.
- Dependencies: `cmd/stego` → `vault` → `keys` → `ui`.

## Security model

- Anyone with `stego.pub` can create valid `.age` files (age does not authenticate the sender): treat every `.age` file and every decrypted tar header as untrusted input.
- Recovery without stego must keep working: `age -d -i stego.key FILE.age | tar -x` (age CLI ≥ 1.3.0 for hybrid keys).
- Keys are post-quantum only (decided for stego-dev#24): keygen creates hybrid keys, lock refuses X25519 public keys; unlock/ls still read X25519 identities (old files). No migration command.
- unlock writes only through `os.Root` (no escape via symlinks); every name or error printed goes through `ui.Safe()` (the `ui` line helpers already do it).
- Every temp file goes through `newTempFile` (internal/vault) (registered for interrupt cleanup; unlock temp files hold plaintext).
- lock never follows or deletes a swapped path (Lstat + `os.SameFile` before open and before delete; test hooks `testHookBeforeOpen` / `testHookBeforeRemove`).
- Private key: scrypt work factor 2^20 (~1 GiB, ~3 s to open; decided in stego-dev#8). Tests lower it in `TestMain` (cmd/stego).
- Random output names by default; `lock -names` (opt-in, #7) keeps them, writes each `.age` next to its original, and never replaces an existing file (O_EXCL placeholder, then rename over it).
- Padding on by default (decided in stego-dev#14); restored permissions masked to 0755; stored names ending in `.age` or starting with `.stego-tmp-` refused.
- No passphrase in environment variables: terminal or `-passphrase-file` only; every keygen source is validated.
- Security fixes come with a regression test and a mutation check (remove the safeguard, the test must fail).
- No raw bidi/control characters in sources (Trojan Source): write them as `\u` / `\x` escapes.

## Release

- Tag `vX.Y.Z` on `main` → `.github/workflows/release.yml` runs GoReleaser (`.goreleaser.yaml`): archives for darwin amd64/arm64, windows amd64, linux amd64/arm64/386 (iSH), android arm64 (Termux); `checksums.txt` signed keyless with cosign (`checksums.txt.sigstore.json`); SLSA build provenance (`gh attestation verify`); Homebrew cask pushed to `mas-projects/homebrew-tap`.
- Secret needed: `HOMEBREW_TAP_DEPLOY_KEY` (private half of an ed25519 deploy key with write access on `mas-projects/homebrew-tap` only; no expiry). To rotate: new key, `gh repo deploy-key add --allow-write` on the tap, `gh secret set` on stego, delete the old deploy key.
- Builds are reproducible (`-trimpath`, empty build ID, `mod_timestamp`): two `goreleaser release --snapshot --clean --skip=sign,publish` runs give identical checksums. Check with `goreleaser check` after editing the config.
- Release decisions: repo public at release, cosign keyless, archives + Homebrew tap, no .deb; MIT license. Mac binaries are not Apple-signed: the cask removes the quarantine flag.

## Docs

- README.md (English): installation (Homebrew, Windows, Termux), usage, threat model ("Threat model": keep it in sync with what the code guarantees), recovery without stego.
- SECURITY.md (English): private reporting via GitHub, scope.

## Work tracking

- Public repo: `mas-projects/stego` (issues, PRs, releases from 0.3.0 on).
- Development history 0.1.0–0.3.0 lives in the **private, archived** (read-only) `mas-projects/stego-dev` (issues and PRs #1–#50; references written as `stego-dev#N`). The public history was rewritten to hide a personal email: never push `stego-dev` history to the public repo. Local remote `dev` points to it.
- Commits use the GitHub noreply email (set in this repo's git config).
- Milestones: 0.1.0 critical fixes and 0.2.0 hardening (done, in stego-dev); 0.3.0 package layout, CI, official release (release tracked in issue #1 here).

One branch per issue (`fix/<n>-<slug>`), PR closes the issue, merge commit into `main`.
