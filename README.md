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
authcli import qr.png             # QR image, otpauth:// URIs or a Google Authenticator export
authcli ls github                 # list matching accounts (never secrets)
authcli code github --copy        # print the code, copy it, clear the clipboard after 20 s
authcli watch                     # live codes with a countdown
authcli export -o backup.authcli    # passphrase-encrypted backup for a new machine
```

## Security model, in short

- Secrets are encrypted at rest (XChaCha20-Poly1305) and never accepted as command-line arguments.
- The vault key lives in the OS keychain, or is derived from a passphrase (Argon2id).
- No network access, no sync, no telemetry. There is no plaintext export.
- Keeping TOTP secrets on the same computer as your passwords puts both factors on one device.
  Keep your phone authenticator as a backup.

## License

[Apache License 2.0](LICENSE).
