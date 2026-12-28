# Encryption and key management

Status: design (M3). Nothing here is implemented. Until it is, microd stores no agent data.

## What it protects against

| Situation | Protected? |
|---|---|
| Stolen or discarded disk, copied files, leaked backup | **Yes** |
| Another cell | Yes, together with isolation |
| Another program running as you, while the store is unlocked | **No.** It can ask the same key store or read memory |
| An administrator of the machine | **No** |
| The model provider | **No.** It sees whatever the agent sends it |

## Keys

```text
unlock method (OS key store | passphrase | external KMS)
  `- root key                       one per microd user
       `- agent key                 random, one per agent, stored wrapped
            |- brain file key
            |- home key
            `- backup and export keys, one per file
```

- Keys are random, never derived from names. A clone gets new ones.
- Wrapping is authenticated together with the agent ID, purpose and version, so a wrapped key can't be moved to another agent.
- Only the key service sees the root key. A brain process gets just its own agent's key.
- Keys are wiped from memory after use, kept out of swap and core dumps where the OS allows it, and never printed or logged.

| Platform | Store | Note |
|---|---|---|
| macOS | Keychain | Hardware-backed only for certain key types; report which |
| Windows | DPAPI | Software protection tied to your login, unless TPM-backed |
| Linux desktop | Secret Service | Software protection, unlocked for your whole session |
| Linux with a TPM | TPM-sealed | Hardware-backed |
| **WSL2, servers, containers** | **Passphrase**, stretched with Argon2id | The development machine has neither a Secret Service nor a TPM, so this is needed from day one |

If no store is available, microd asks for a passphrase. It never falls back to a key file beside the data. `microd crypto status` says plainly whether protection is by hardware, software or passphrase.

**Losing the root key loses the data.** Setup therefore creates a recovery code and checks that you saved it.

## Formats

| Data | Method | Why |
|---|---|---|
| Brain | SQLCipher, one file per agent | Encrypts everything, including indexes, embeddings and the write-ahead log. Encrypting rows ourselves would leave the search index readable, or make search impossible |
| Home, backups, exports, wrapped keys | XChaCha20-Poly1305 in authenticated chunks | Its long random nonces are safe without counters. Detects changes, reordering and truncation |

Every file starts with a format version. We use established libraries and write no cryptography of our own. The choice of crates and their audit history gets its own review before M3 begins.

File names, sizes and times stay visible to someone holding the disk. Files are named by random ID.

## The home folder problem

Claude Code and Codex need ordinary files while running, but those files hold conversations and logins.

| Option | Verdict |
|---|---|
| Encrypted folder through FUSE | Works at any size. Needs FUSE, and exposes a readable mount to your other programs |
| Filesystem encryption (fscrypt) | Needs administrator setup; not everywhere |
| **In memory, sealed to an encrypted file** | **Recommended.** Readable data never reaches the disk: M1 already keeps homes in memory with swap off |

The home is sealed on exit and at intervals. A crash loses changes since the last seal, and the home counts against the memory limit, so caches are left out.

## Rotation, backup, deletion

- **Rotating** a root or agent key re-wraps the keys below it and is quick. Rotating a brain's own key rewrites the file. Both write a new copy, verify it, then switch, so a crash leaves one valid version.
- **If a key leaked**, rotation protects new data only. Old copies stay readable to whoever has them.
- **Backups** are encrypted, and one isn't reported as good until it has been opened and checked. Restoring needs authorization and never overwrites silently.
- **Deleting** an agent destroys its wrapped keys, which makes its data unreadable everywhere microd controls. A backup you copied elsewhere, with its own recovery key, is beyond our reach, and the command says so.
