# recsecret

Password store implementing the freedesktop Secret Service
(`org.freedesktop.secrets`, draft 0.2) for
[LevitateOS](https://github.com/LevitateOS/LevitateOS) and AcornOS. It replaces
GNOME Keyring on AcornOS and KDE Wallet's store on LevitateOS with one program,
one encrypted file format, and an explicit state table that people and AI
agents can read and repair.

- Logging in opens it automatically with no second password.
- No GTK, no GNOME, and no KDE inside. The only window is `recsecret-ask`, a
  small Qt 6 helper that starts only when a password is really needed.
- Works with systemd and OpenRC, on both glibc and musl.

## Commands

```sh
recsecret status [--json]
recsecret list [--collection NAME] [--attr K=V]... [--json]
recsecret get NAME [--attr K=V]... [--show] [--json]
recsecret set LABEL [--collection NAME] [--attr K=V]... [--replace] [--account-lock] [--json]
recsecret remove NAME [--attr K=V]... [--json]
recsecret unlock [--account] [--json]
recsecret lock [--json]
recsecret import FILE [--format auto|recsecret|gnome|kde] [--json]
recsecret start-new [--json]
recsecret serve [--ephemeral]
recsecret --version
```

- `get` prints the secret only when stdout is piped or `--show` is passed.
- `set` and `unlock` read secrets from standard input or ask without echoing;
  a secret is never passed as a command-line argument.
- Every command supports `--json` and routes through the running `recsecret serve`
  control socket when one is active.

## Explicit states

Two states are computed from real facts each time and never persisted. Full
tables with person text, agent text, and allowed next actions live in
[docs/states.md](docs/states.md):

- **Store (`K0`–`K7`):** `none_yet`, `open`, `locked`, `other_password`,
  `damaged` (auto-recovers from `store.old` while keeping the broken file),
  `lost` (keeps both files untouched), `newer` (never writes), `cannot_save`
  (reads still work).
- **Question (`Q0`–`Q4`):** `none`, `asking` (one shared window for all
  waiting callers), `wrong_password` (window stays open), `cancelled`
  (60-second cooldown per caller), `nobody_can_answer` (refused immediately
  with no display).

## Login, PAM, automatic login and guest sessions

`pam_recsecret.so` (`pam/`) hands the login password to `recsecret serve` on
login and password changes. It links `libpam.so.0`, isolates caller
`DBUS_SESSION_BUS_ADDRESS`/`XDG_*` variables, waits at most 2 seconds, and
returns `PAM_IGNORE` on every path so it never blocks a login.

- **Normal password login:** opens the store (`K1`) with Argon2id running in
  the background while the desktop starts.
- **A desktop whose bus starts after the login** (OpenRC): the bus starts a second
  `recsecret serve` when a program asks for a password. That one hands its bus to
  the running one and ends.
- **Password change:** renews the `password` lock when the user changes their
  own password. If root changed the password, the next login enters `K3`
  (`other_password`) and asks once for the old password.
- **Automatic login:** opens with an `account` lock (key beside the store,
  mode `0600`, protected by disk encryption) with no prompt. Recognizes
  `reclogin-autologin` automatically.
- **Guest session:** runs an ephemeral memory-only store (`--ephemeral`);
  nothing asks and nothing is written to disk.
- **Excluded services:** never runs for `sudo`, `sudo-i`, `su`, `su-l`,
  `polkit-1`, `doas`, `xscreensaver`, `kde`, `kde-fingerprint`,
  `kde-smartcard`, or uid 0.

## Moving over existing stores

On the first login with a password while no `recsecret` store exists (`K0`),
and via `recsecret import`, read-only parsers migrate:

- **GNOME Keyring:** `~/.local/share/keyrings/login.keyring` (plaintext INI and
  binary v0 AES-128-CBC + SHA-256 KDF + MD5 digest).
- **KDE Wallet:** `~/.local/share/kwalletd/kdewallet.kwl` with sibling `.salt`
  (`KWALLET\n\r\0\r\n`, big-endian Blowfish-CBC/ECB, PBKDF2-SHA512 or legacy
  SHA-1, and KDE's `sha1.cc` digest layout). GPG-encrypted wallets are skipped
  gracefully with a notice in `status`.

Source files are opened read-only and never modified or deleted. Unreadable
items are reported in `status` notices.

## Files and safety

- **Store:** `~/.local/share/recsecret/store` (folder `0700`, file `0600`,
  previous copy kept as `store.old`). Encrypted with XChaCha20-Poly1305 and a
  256-bit random master key wrapped by `password` (Argon2id 64 MiB, 3 passes)
  and/or `account` locks; header, counter, and locks are bound as AAD.
- **Control socket:** `$XDG_RUNTIME_DIR/recsecret/control` (`0600`), verified
  with `SO_PEERCRED`.
- **Prompt helper:** `recsecret-ask` (Qt 6, in `LevitateOS/desktop-apps`)
  receives only plain-text caller name and store label, never a secret.
- **Process hardening:** `PR_SET_DUMPABLE` 0, `mlock`, page-aligned
  `MADV_DONTDUMP`, `SECCOMP_FILTER_FLAG_TSYNC` before spawning threads, and
  systemd unit sandboxing including `MemoryDenyWriteExecute=yes` (verified
  with Qt 6 Wayland `recsecret-ask`).
- **Threat model:** protects against a stolen disk or copied home folder
  without the login password, other local accounts, and crashes. A program
  running as the same account can read an open store (same as GNOME Keyring
  and KDE Wallet).

## Get and build it

`recsecret` is built inside the LevitateOS repository with its shared crates.
It needs Rust 1.93 or newer and `libpam` runtime/development files.

```sh
git clone --recurse-submodules https://github.com/LevitateOS/LevitateOS.git
cd LevitateOS
cargo build --release -p recsecret -p pam_recsecret
```

On musl (AcornOS), compile `pam_recsecret.so` as a shared library with
`RUSTFLAGS="-C target-feature=-crt-static"`. The OS builder recipe is
`distro/builder/os-recipes/recsecret.rhai` and the Recipe package is
`recipes/recsecret.rhai`.

## Limits

- Secret size limit: 1 MiB. Store limit: 64 MiB. Item limit: 10,000.
- GPG-encrypted KDE wallets cannot be migrated without `gpg` (reported in
  `status`).
- AcornOS (OpenRC/musl) runtime behavior is compile-checked only until an
  AcornOS image is built.
- Verified on LevitateOS 1.3 with `secret-tool`, `git-credential-libsecret`,
  `kwalletd6`, `kwallet-query`, and `recsecret-ask`.

Design and adjustments:
[docs/recsecret.md](https://github.com/LevitateOS/LevitateOS/blob/master/docs/recsecret.md).

## Licence

MIT or Apache-2.0, as you choose ([LICENSE-MIT](LICENSE-MIT),
[LICENSE-APACHE](LICENSE-APACHE)).
