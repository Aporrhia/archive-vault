# Backup and recovery

## What defines your passwords

Every derived password depends on exactly three inputs:

| Input | Where it lives | Secret? |
| --- | --- | --- |
| Master secret | Only in your head / password manager | **Yes** |
| Vault salt | `config.toml` (created by the app or `archive-vault init`) | No, but required |
| Archive identifier | You choose it (case-sensitive, exact spelling) | No, but required |

Plus the fixed algorithm settings: Argon2id (256 MiB, 3 iterations, 1 lane), HKDF-SHA256 with context
`archive-vault/archive-key/v1`, and hex encoding. Changing any of these changes every password.
The master secret must be at least 32 bytes. Use a randomly generated passphrase of 6–7 words;
length alone does not guarantee strength.

If you lose any one input, the passwords **cannot be recovered**. There is no reset.

## Back up

1. Find the config path in the desktop app under **Vault configuration**, or run
   `archive-vault info` (macOS: `~/Library/Application Support/com.archiveVault.archive-vault/config.toml`).
2. Copy `config.toml` to at least two separate locations (for example an encrypted USB drive and a
   password manager attachment). The salt is not secret, so it does not need strong protection, but
   it must not be lost or edited.
3. Record the salt fingerprint shown by the app or `archive-vault info` alongside the backup.
4. Keep a list of archive identifiers (exact spelling and case). Identifiers are not secret.
5. Store the master secret separately from the salt backup, for example in a password manager or
   on paper in a safe.
6. Record the version shown in the app or by `archive-vault --version`, and keep the source or a built binary.

## Restore on a new machine

1. Install or build Archive Vault (same version, or one with the same parameters).
2. Do **not** initialize a new vault: it would generate a new, different salt.
3. Copy the backed-up `config.toml` to the path shown in the app or by `archive-vault info`.
   Create the parent directories if they do not exist.
4. Restart the app or run `archive-vault info` and confirm the salt fingerprint matches your record.
5. Derive a password in the app or run `archive-vault derive <identifier>` for an archive whose password you already know, and
   confirm the result matches before relying on it.

## Common failures

- **Different password than expected:** wrong master secret, different identifier spelling or case,
  a different salt (check the fingerprint), or a different tool version / parameters.
- **`init` run twice or on another machine:** the new salt makes all derived passwords differ.
  Restore the original `config.toml`.
- **`Unsupported configuration version`:** use the tool version that created the file.

After creating your first archive, test-restore the whole procedure once.
