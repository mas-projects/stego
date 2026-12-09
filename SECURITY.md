# Security policy

stego encrypts files that people may not be able to recover any other way, so security reports are taken seriously.

## Reporting a vulnerability

Please **do not open a public issue**. Report it privately through GitHub: **Security** tab → **Report a vulnerability** (private vulnerability reporting).

Include what you can: the stego version (`stego version`), the operating system, steps or a sample `.age` file that reproduces the problem, and the impact you expect. You should get a first answer within a week.

## Supported versions

Only the latest release receives security fixes.

## Scope

In scope, for example:

- reading or modifying content protected by stego without the private key and passphrase;
- a crafted `.age` file that writes outside the output folder, overwrites other files, injects terminal escape sequences or makes stego crash or hang;
- stego deleting an original that was not safely encrypted, or leaving plaintext behind;
- release binaries that do not match the source or the signed checksums.

Out of scope, as documented in the README threat model:

- a compromised device (malware, keylogger) where files are decrypted;
- a `.age` file created by someone holding `stego.pub` (age does not authenticate the sender), as long as stego handles it safely;
- weak passphrases, lost keys, and recovering deleted originals from an SSD.

Vulnerabilities in [age](https://github.com/FiloSottile/age) itself should be reported to that project.
