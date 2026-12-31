# authenticator-cli

A command-line authenticator for Linux and macOS. It stores TOTP/HOTP accounts for many websites
(several accounts per site) and prints the current code. Secrets are kept in an encrypted vault on
your machine, with the key in the OS keychain (macOS Keychain, or the Secret Service on Linux), or
behind a passphrase on headless machines.

> **Status:** in development. Not ready for real accounts yet.

## Planned usage

```bash
authcli init                      # create the vault, key in the OS keychain
authcli add                       # issuer, account and secret (hidden prompt)
authcli add --uri-file uri.txt    # one otpauth:// URI from a file, or --uri-file - for stdin
authcli import qr.png             # QR image, otpauth:// URIs or a Google Authenticator export
authcli ls github                 # list matching accounts (never secrets)
authcli code github --copy        # print the code, copy it, clear the clipboard after 20 s
authcli watch                     # live codes with a countdown
authcli export -o backup.authcli    # passphrase-encrypted backup for a new machine
```

## Install

Three ways, all for macOS and Linux on arm64 or amd64. Nothing else to set up: no service, no
account, no network.

**From source with `make`** (Go 1.26; an older `go` downloads the pinned toolchain on its own):

```bash
git clone https://github.com/cymon1997/authenticator-cli.git
cd authenticator-cli
make install                      # builds and copies authcli to ~/.local/bin
```

Make sure `~/.local/bin` is on your `PATH`. `make install INSTALL_DIR=/somewhere/else` picks
another directory.

**With `go install`:**

```bash
go install github.com/cymon1997/authenticator-cli/cmd/authcli@latest   # into $(go env GOPATH)/bin
```

**From a release.** Download the archive for your machine and `SHA256SUMS` from the
[releases page](https://github.com/cymon1997/authenticator-cli/releases), then:

```bash
sha256sum -c SHA256SUMS --ignore-missing             # macOS: shasum -a 256 -c SHA256SUMS --ignore-missing
tar -xzf authcli_<version>_<os>_<arch>.tar.gz
install -m 0755 authcli_<version>_<os>_<arch>/authcli ~/.local/bin/authcli
```

On macOS the release binary isn't signed, so Gatekeeper blocks it the first time. Clear the
quarantine flag once (only for a file whose checksum matched):

```bash
xattr -d com.apple.quarantine ~/.local/bin/authcli
```

**First run:**

```bash
authcli init      # creates the vault; the key goes in the OS keychain, or behind a passphrase
authcli doctor    # checks the vault, its key, file modes and disk encryption
```

Then run `authcli export -o backup.authcli` once you have added accounts, and keep your phone
authenticator too.

The keychain holds one vault key per user. A second vault (another `--dir` or `AUTHCLI_DIR`) uses a
passphrase: `authcli init` picks it for you on Linux, and `authcli init --backend keychain` there
refuses rather than replace the first vault's key.

If that refusal names a vault you have deleted (its files are gone but its key is still in the
keychain), remove the key by hand, then run `init` again. Do this only when no vault uses it: it
can't be undone.

```bash
security delete-generic-password -s authcli -a vault-key     # macOS
secret-tool clear service authcli username vault-key         # Linux (libsecret-tools)
```

### Shell completion

```bash
# bash: add to ~/.bashrc
source <(authcli completion bash)

# zsh: add to ~/.zshrc, after compinit
source <(authcli completion zsh)

# fish
authcli completion fish > ~/.config/fish/completions/authcli.fish
```

Completion covers commands, flags, and the values in your vault: accounts (`authcli code git<Tab>`),
issuers and tags. It never asks for anything and never handles a code or a secret. Account names
show on screen when you press Tab, as `authcli ls` shows them. With a passphrase vault, names aren't
completed, because each Tab would need the passphrase.

If you saved a script to a file instead of sourcing it, save it again after upgrading.

## Security model, in short

- Secrets are encrypted at rest (XChaCha20-Poly1305) and never accepted as command-line arguments.
- The vault key lives in the OS keychain, or is derived from a passphrase (Argon2id).
- No network access, no sync, no telemetry. There is no plaintext export.
- Keeping TOTP secrets on the same computer as your passwords puts both factors on one device.
  Keep your phone authenticator as a backup.

## Build from source

Needs Go 1.26 (an older `go` downloads the pinned toolchain on its own).

```bash
make build      # bin/authcli
make check      # gofmt, vet, go mod tidy, race tests, govulncheck, staticcheck
make install    # ~/.local/bin/authcli
make dist       # static binaries for darwin and linux, arm64 and amd64, in dist/
```

Releasing (maintainers): `scripts/release.sh --dry-run v0.1.0` builds the four binaries, the
`authcli_<version>_<os>_<arch>.tar.gz` archives and `SHA256SUMS` in `dist/` and checks them.
Without `--dry-run`, on a clean `master`, it also runs `make check`, tags the version and publishes
a GitHub release with `gh`.

Try a development build against a throwaway directory, never your real vault:
`AUTHCLI_DIR=$(mktemp -d) ./bin/authcli version`.

## License

[Apache License 2.0](LICENSE).
