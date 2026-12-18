# Archive Vault

**Deterministic password generation for encrypted archives.**

Archive Vault is an open-source, cross-platform utility designed to generate unique, reproducible passwords for encrypted archives using a single master secret.

Instead of storing a separate password for every archive, Archive Vault derives passwords deterministically from:

- A user-provided master secret.
- A randomly generated vault salt.
- A unique archive identifier.

The same inputs always produce the same password.

> **Status: Experimental / Work in Progress**
>
> Archive Vault is under active development. Its cryptographic components are being implemented and tested, but the application has not undergone an independent security audit. Do not rely on it for protecting important data yet.

## How it works

Archive Vault uses two stages of key derivation:

```text
                 Master Secret
                       |
                       v
                 Argon2id KDF
                       |
                       | Vault Salt
                       v
                   Master Key
                       |
                       v
                   HKDF-SHA256
                       |
                       | Archive Identifier
                       v
                  Archive Key
                       |
                       v
                  Hex Encoding
                       |
                       v
              64-character Password
```

### Cryptographic components

| Component | Purpose |
|---|---|
| Argon2id | Derives a master key from the master secret |
| HKDF-SHA256 | Derives an independent key for each archive |
| Random 16-byte salt | Makes each vault's master key derivation unique |
| Hex encoding | Converts the 32-byte archive key into a 64-character password |

The derivation context is versioned to support future changes to the derivation scheme.

### Deterministic derivation

Given the same:

- Master secret
- Vault salt
- Archive identifier
- Derivation algorithm and parameters

Archive Vault will produce the same password.

Archive identifiers are case-sensitive. For example, `backup-2026` and `Backup-2026` are different identifiers.

## Security model

Archive Vault is designed around the principle that the derivation algorithm does not need to be secret.

The master secret is the primary secret protecting the vault.

Security considerations:

- Master secrets must be at least 32 bytes. Prefer a randomly generated passphrase of 6–7 words;
  length alone does not guarantee randomness or strength. Do not use a quote, song lyric, or
  predictable phrase.
- Master secrets are entered interactively rather than passed as command-line arguments.
- The vault salt is randomly generated and stored locally.
- The salt is not a secret, but it must be backed up.
- Intermediate cryptographic key material is cleared where supported.
- Established cryptographic libraries are used instead of custom cryptographic implementations.

### Important limitations

- A weak master secret can be vulnerable to offline guessing.
- Anyone who obtains both the master secret and vault salt can reproduce the derived passwords.
- If the vault salt is lost, previously derived passwords cannot be reproduced.
- If the master secret is lost, the passwords cannot be recovered.
- Archive encryption security also depends on the archive format and encryption implementation.
- Memory clearing cannot guarantee that every copy of a secret is removed from system memory.

**Keep backups of your vault configuration and master secret.**

## Development

For development, you need:

- Rust toolchain
- Cargo

Clone the repository:

```bash
git clone https://github.com/YOUR_USERNAME/archive-vault.git
cd archive-vault
```

Build:

```bash
cargo build
```

Run tests:

```bash
cargo test
```

### Desktop application

The desktop application and CLI use the same vault configuration and derivation code. To build
the app, install the [Tauri 2 prerequisites](https://v2.tauri.app/start/prerequisites/) for your
operating system, then install the Tauri CLI:

```bash
cargo install tauri-cli --version "^2" --locked
cd desktop
cargo tauri build
```

The resulting application and platform packages are placed under `desktop/target/release/`.
For development, run `cargo run --manifest-path desktop/Cargo.toml` from the repository root.
The interface is bundled locally and does not require Node.js.

Open the application, initialize a vault if needed, and back up the configuration file shown in
the window. Enter an archive identifier or use **Select file** to use a file's name (including
its extension), then enter the master secret to derive a password. The file's contents are not
read. Use **Select** to copy the password and **Clear password** when finished.

Identifiers are case-sensitive: keep the exact identifier even if the file is renamed. Files
with the same name produce the same identifier. The CLI remains available.

The master secret is cleared from the input and the Rust secret buffer is zeroized after use.
The webview and operating system may retain copies of secrets or derived passwords; clearing
the fields cannot guarantee those copies are erased. Clipboard contents may also persist.

## Usage

The planned command interface is:

### Initialize a vault

```bash
archive-vault init
```

Creates a new vault configuration containing a randomly generated salt.

An existing vault configuration will not be overwritten.

### Derive an archive password

```bash
archive-vault derive backup-2026
```

Prompts for the master secret and derives the password for the supplied archive identifier.

The master secret is never intended to be supplied as a command-line argument.

### Display vault information

```bash
archive-vault info
```

Displays non-secret vault configuration information.

> Commands and options are subject to change during development.

See [docs/RECOVERY.md](docs/RECOVERY.md) for backup and recovery procedures.

## Project structure

```text
archive-vault/
├── src/
│   ├── cli/
│   ├── config/
│   ├── crypto/
│   │   ├── master_key.rs
│   │   ├── derivation.rs
│   │   └── encoding.rs
│   ├── input/
│   ├── lib.rs
│   └── main.rs
├── tests/
├── Cargo.toml
└── README.md
```

The exact structure may evolve as the project develops.

## Contributing

Contributions, bug reports, and security feedback are welcome.

Please do not publish vulnerabilities involving exploitable security issues as public issues. Contact the maintainer privately instead.

## License

License: To be determined.
