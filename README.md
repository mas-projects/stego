# 🦕 stego

Encrypts the files in a folder **in place**: the originals are replaced by unreadable `.age` files that you can move anywhere (Google Drive, USB stick, Backblaze, NAS…). No service, no sync, no dependency on where the files end up.

The name comes from the Stegosaurus: in Greek *stegos* means "covered".

## Cryptography

stego invents nothing: it uses Filippo Valsorda's **age** library (formerly in charge of Go cryptography at Google), with a public, audited format.

| Element | Choice |
|---|---|
| Keys | Post-quantum hybrid ML-KEM-768 + X25519 (`age1pq1…`): files stay safe even against a future quantum computer |
| File encryption | ChaCha20-Poly1305, in authenticated 64 KiB chunks (STREAM construction) |
| Integrity | Every chunk is authenticated; tampering and truncation are detected |
| Private key | Protected by a passphrase with scrypt (cost 2^20: about 1 GiB of RAM and a few seconds at every `unlock`/`ls`, so guessing the passphrase of a stolen `stego.key` is very slow) |
| File names | Encrypted: on disk only random 128-bit names (`k3jq….age`), unless `lock -names` |
| Sub-folders | Flattened: the folder layout is encrypted too, unless `lock -names` |

To **encrypt**, the public key (`stego.pub`) is enough; to **decrypt** you need the private key (`stego.key`) **and** the passphrase.

## Installation

**Mac (and Linux with Homebrew):**

```
brew install mas-projects/tap/stego
```

To update: `brew update && brew upgrade stego`.

**Every other system:** from the [releases page](https://github.com/mas-projects/stego/releases/latest) download the right archive, plus `checksums.txt` and `checksums.txt.sigstore.json`:

| System | Archive |
|---|---|
| Windows | `stego_<version>_windows_amd64.zip` |
| Linux | `stego_<version>_linux_amd64.tar.gz` (or `arm64`) |
| Android (Termux) | `stego_<version>_android_arm64.tar.gz` (see [Android](#android-termux)) |
| iPhone (iSH) | `stego_<version>_linux_386.tar.gz` |
| Mac without Homebrew | `stego_<version>_darwin_arm64.tar.gz` (Apple Silicon) or `darwin_amd64` (Intel) |

**Verify before using it.** A modified binary could send your files elsewhere: check that it is the one built from this repository. You need [cosign](https://docs.sigstore.dev/cosign/system_config/installation/) (`brew install cosign`):

```
V=0.4.0   # the version you downloaded
cosign verify-blob checksums.txt \
  --bundle checksums.txt.sigstore.json \
  --certificate-identity "https://github.com/mas-projects/stego/.github/workflows/release.yml@refs/tags/v$V" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
shasum -a 256 -c --ignore-missing checksums.txt    # Linux: sha256sum -c --ignore-missing checksums.txt
```

Both must answer OK. Alternatively, with the GitHub CLI: `gh attestation verify <archive> --repo mas-projects/stego`.

Builds are reproducible: building from the same tag gives the very same files.

The Mac binary is not signed by Apple: Homebrew removes the Gatekeeper block by itself; if you download it by hand, after verifying it: `xattr -d com.apple.quarantine stego`.

### Windows

In PowerShell (no administrator rights needed):

```powershell
$v = "0.4.0"
$base = "https://github.com/mas-projects/stego/releases/download/v$v"
cd $env:TEMP
Invoke-WebRequest "$base/stego_${v}_windows_amd64.zip" -OutFile stego.zip
Invoke-WebRequest "$base/checksums.txt" -OutFile checksums.txt
(Get-FileHash stego.zip).Hash.ToLower()          # must match the line below
Select-String windows_amd64 checksums.txt
$dir = "$env:LOCALAPPDATA\Programs\stego"
Expand-Archive -Force stego.zip $dir
Unblock-File "$dir\stego.exe"
$p = [Environment]::GetEnvironmentVariable("Path", "User")
[Environment]::SetEnvironmentVariable("Path", "$p;$dir", "User")
```

Open a new terminal and run `stego version`. To update, repeat with the new version in `$v` (the `Path` step only the first time). On a company-managed PC, policies (AppLocker, WDAC) may block the binary: ask your IT department rather than working around them.

## Building from source

You need Go 1.26 or later (`brew install go`); `go.mod` requires toolchain 1.27.4, which Go downloads by itself.

```
cd stego
go mod download      # dependencies verified against go.sum
go build -o stego ./cmd/stego
```

Binaries for other devices, built on the Mac:

```
GOOS=windows GOARCH=amd64 go build -o stego.exe ./cmd/stego
GOOS=darwin  GOARCH=arm64 go build -o stego-mac ./cmd/stego
GOOS=android GOARCH=arm64 go build -o stego-android ./cmd/stego   # Termux
GOOS=linux   GOARCH=386   go build -o stego-ish ./cmd/stego       # iSH on iPhone
```

## Usage

```
stego keygen                    # 1. create the keys (once)
stego lock ~/Secrets            # 2. encrypt: the originals are deleted
                                # 3. move the .age files wherever you like
stego ls ~/Secrets              # 4. list the contents without decrypting the files
stego verify ~/Drive/Secrets    #    check a copy: decrypts everything in memory, writes nothing
stego unlock -rm ~/Secrets      # 5. decrypt and delete the .age files
stego unlock -o ~/Restore ~/Downloads/backup
```

Flags can go before or after the paths (`stego lock ~/Secrets -n`). A path starting with `-` goes after `--`: `stego lock -- -odd`. Useful flags:

- `lock -n`: dry run, shows what would be encrypted.
- `lock -keep`: encrypt without deleting the originals.
- `lock -no-pad`: no padding (see below): the `.age` file reveals the exact size of the original.
- `lock -names`: keep the original name (`contract.pdf` → `contract.pdf.age`) and the folder layout, so you can find and decrypt a single file without `ls`. Names become visible to anyone who can see the folder (see "Threat model"). An existing `.age` file with the same name is never overwritten: that file is skipped and the original stays.
- `unlock -force`: overwrite existing files.
- `-k FILE`: use a key at a path other than the default one.
- `-passphrase-file FILE` (`keygen`, `unlock`, `ls`, `verify`): read the passphrase from a file instead of the terminal, useful in scripts; `-` reads from stdin. The file must be readable only by you (`chmod 600`). The `STEGO_PASSPHRASE` variable is no longer supported.

Default key folder: `~/Library/Application Support/stego` (Mac), `%AppData%\stego` (Windows, i.e. `C:\Users\<you>\AppData\Roaming\stego`), `~/.config/stego` (Linux, Termux, iSH).

## Output

Example:

```
🦕 stego 0.4.0 · lock
🔑 key 8baf-e12b-3810-e41a-c1a2

🔒 Documents/contract.pdf   → k43chqa7fsyp3oitp5wm5y2uku.age
🔒 Photos/2024/IMG_0001.jpg → s7d72zooztvudzkqwz2h7ebx6q.age

2 file(s) encrypted
```

- Emoji and colours turn on by themselves when the terminal supports them: macOS, Linux, Termux, iSH, Windows Terminal, VS Code.
- The old Windows prompt (classic `cmd.exe`), pipes and the Linux console get plain text: `[lock]`, `[FAIL]`…
- To force a mode: `STEGO_PLAIN=1` for plain text, `STEGO_FANCY=1` for emoji, `NO_COLOR=1` to drop colours.
- The exit code is 0 if everything went well, 1 if at least one file failed: useful in scripts.

## Phone

- **Android:** see below.
- **iPhone:** in the iSH app copy the `stego` binary from the `linux_386` archive and `stego.pub`. iSH is slow (it emulates x86): fine for documents, not for gigabytes of photos.

On the phone keep **only** `stego.pub`: it can encrypt but not decrypt. If you lose the phone, the files stay safe.

### Android (Termux)

1. Install **Termux from F-Droid** (https://f-droid.org) or from the [official releases](https://github.com/termux/termux-app/releases) (`.apk` with `arm64-v8a`). Not the Play Store one: it is outdated.
2. Once, in Termux: `termux-setup-storage` and grant access to files.
3. Update Termux and wait for the `$` prompt to come back, answering any questions (Enter accepts the proposed choice):

   ```sh
   pkg upgrade
   ```

   Run it on its own: if the lines below were pasted together with it, one of its questions would consume them as answers.
4. Install or update stego by pasting this block (downloads the latest version, checks the checksum, installs):

   ```sh
   u=$(curl -fsSLI -o /dev/null -w '%{url_effective}' https://github.com/mas-projects/stego/releases/latest)
   v=${u##*/v}
   cd ~
   curl -fLO "https://github.com/mas-projects/stego/releases/download/v$v/stego_${v}_android_arm64.tar.gz"
   curl -fLO "https://github.com/mas-projects/stego/releases/download/v$v/checksums.txt"
   grep android_arm64 checksums.txt | sha256sum -c - \
     && tar -xzf "stego_${v}_android_arm64.tar.gz" stego \
     && mv stego "$PREFIX/bin/" \
     && stego version
   rm -f "stego_${v}_android_arm64.tar.gz" checksums.txt
   ```

   It must print `...: OK` and then the version. If the checksum does not match, stego is not installed.
5. Once: put `stego.pub` in the phone's Download folder, then (replace the fingerprint with yours):

   ```sh
   mkdir -p ~/.config/stego
   cp ~/storage/downloads/stego.pub ~/.config/stego/
   echo 'export STEGO_EXPECT=xxxx-xxxx-xxxx-xxxx-xxxx' >> ~/.bashrc
   source ~/.bashrc
   stego lock -n ~/storage/shared/Download
   ```

   The `key` line must show your fingerprint. Then encrypt, for example, `~/storage/shared/Secrets`.

On Samsung phones, if you cannot see command output while the keyboard is open, switch to Gboard.

## Key fingerprint

`keygen` prints a fingerprint of the key, for example `8baf-e12b-3810-e41a-c1a2`; `lock`, `unlock`, `ls` and `verify` show it at every run. Write it down somewhere safe (for example your password manager).

If someone replaces `stego.pub` with their own key, the files encrypted from then on are readable by them and not by you, and the originals are deleted. To prevent this, pin the expected fingerprint: `lock` refuses to start if the key differs, before touching any file.

```
stego lock -expect 8baf-e12b-3810-e41a-c1a2 ~/Secrets
export STEGO_EXPECT=8baf-e12b-3810-e41a-c1a2   # or once and for all, in your shell profile
```

On a new device check that the fingerprint shown by `stego lock -n` is the one you wrote down.

## Threat model

**What stego protects you from**

- Whoever gets the `.age` files (a breached Drive account, a lost USB stick, a copied backup) reads neither the contents nor the file names nor the folder layout (unless `lock -names`), and learns only the approximate size (padding).
- Not even in the future, with a quantum computer: the keys are post-quantum hybrids.
- A `.age` file that was tampered with, truncated or replaced with random data is rejected; `stego verify` finds it without writing anything.
- A `.age` file crafted by someone cannot write outside the destination folder (not even with symlinks or names like `../`), does not overwrite other `.age` files, does not give files broad permissions and cannot manipulate the terminal with escape sequences.
- A replaced `stego.pub` is revealed by the fingerprint, and blocked with `-expect` / `STEGO_EXPECT`.
- A stolen `stego.key` is not enough: the passphrase is needed too, and every guess costs about 1 GiB of RAM and a few seconds.
- During `lock` and `unlock` an interruption (Ctrl-C) leaves no plaintext copies; a file that was swapped or has several hard links is not deleted.

**What it does NOT protect you from**

- **A compromised device.** Malware or a keylogger on the computer where you decrypt sees the files and the passphrase. stego protects files *at rest*, not a system that is already breached.
- **Anyone with `stego.pub` can create valid `.age` files.** age does not sign files: a `.age` file does not prove who created it. stego prevents such a file from doing harm, but cannot tell you whether the *content* is yours. Treat `stego.pub` as semi-secret and check decrypted files you did not expect.
- **A weak passphrase.** With `stego.key` and a guessable passphrase, the files are readable.
- **Losing the keys.** Without `stego.key` and the passphrase nobody, not even you, can recover the files.
- **Remnants of the originals on disk.** On SSDs and phones deleted files may remain readable: you need disk encryption (FileVault, BitLocker).
- **Some metadata**: the number of files, their approximate size and the dates of the `.age` files.
- **Names, with `lock -names`.** Anyone who can see the folder (the cloud provider included) reads the file and folder names: a name like `diagnosis-2026.pdf` already says a lot. The content stays encrypted.

## Security: what to know

1. **Back up the key.** If you lose `stego.key` or the passphrase, nobody will ever recover the files, not even you. Keep 2 offline copies of `stego.key` (for example a USB stick in a safe and your password manager) and do **not** put it in the same place as the `.age` files.
2. **Passphrase.** At least 12 characters, better 5–6 random words. Never pass it as an environment variable or an argument: it stays in the shell history and is visible to other processes.
3. **Deleting the originals.** On SSDs and phones no program can guarantee that deleted data is physically overwritten. The real protection is **disk encryption**: FileVault on Mac, BitLocker on Windows; modern phones are encrypted by default.
4. **Check the copies.** After moving the `.age` files (Drive, USB stick), run `stego verify` on the copy: it decrypts and checks every file in full without writing anything. `ls` reads only the beginning of the files and does not notice a truncated or damaged file.
5. **Before deleting**, stego checks that the encrypted file on disk is intact and that the original did not change during encryption. When in doubt, the original is **not** deleted.
6. **Visible metadata:** only the number of files and their approximate size. To hide the exact size, `lock` adds padding (Padmé scheme): at most +12%, on average much less. The padding sits inside the encrypted part, after the tar archive, and `tar -x` ignores it.

## Recovery without stego

Every `.age` file is a standard age file holding a tar archive with a single file. If stego one day no longer existed:

```
age -d -i stego.key FILE.age | tar -x
```

`age` is available everywhere: `brew install age`, `winget install FiloSottile.age`, `apt install age`, `pkg install age` (Termux). You need **age 1.3.0 or later**, because older versions do not know post-quantum keys: check with `age --version` (older Linux distributions may ship an earlier version).

Old X25519 keys (stego 0.1.0) are only for reading files already encrypted: `unlock` and `ls` still accept them, `lock` refuses them. To encrypt, create new keys with `stego keygen`.

## Suggested first try

```
mkdir /tmp/test && echo hello > /tmp/test/a.txt
stego lock /tmp/test && ls /tmp/test
stego unlock -rm /tmp/test && cat /tmp/test/a.txt
```
