# The states of recsecret

Two computed words for the password store: one for the store itself (`store_state`),
and one for any open password question (`question_state`). `recsecret status --json`
reports both; `src/states.rs` works them out.

## Rules

1. **recsecret decides, callers read.** `recsecret status --json` exposes `store_state`
   and `question_state`, each one word from the tables below. The terminal, the prompt
   window, and an agent read the same word.
2. **Nothing is saved.** A state is worked out from the facts at every call: the
   files on disk, their format version, whether the master key is in memory, whether
   the login password opened a lock, whether the last save failed, and any prompt in
   flight. After a power cut there is no stale state on disk.
3. **The first row that fits wins.** The rows are ordered by what matters most, so
   two states never fit at once.
4. **Every state is handled.** In `recsecret`, a state without a match arm does not
   compile.
5. **Not being able to save or read is a state.** It never looks like "empty" or
   "unlocked".

## The store

| | State | When (first that fits) | For a person | For an agent | What may follow |
|---|---|---|---|---|---|
| K0 | `none_yet` | no store file exists (and no lost files are kept aside) | No password store has been made yet. The first saved secret creates it. | Store file is absent; creating the first secret initializes it. | `set` creates the store; `import` migrates an existing file |
| K6 | `newer` | the store file was written by a newer format version | This password store was written by a newer version of recsecret and cannot be changed here. | Format version exceeds supported version; refuse all writes and never modify the file. | boot the newer root |
| K5 | `lost` | neither `store` nor `store.old` can be decrypted or parsed | Both store files are unreadable. They were kept aside and never deleted. | Both `store` and `store.old` failed verification; operate on an empty memory store until recovery. | `import FILE`, or `start-new` |
| K4 | `damaged` | `store` could not be read, `store.old` could; the broken file was kept beside it | The password store was damaged and recovered from its previous copy. The last change may be gone. | Primary `store` failed and was moved aside; recovered from `store.old`. Report once. | normal reading and writing continue; inspect or discard the kept broken file |
| K7 | `cannot_save` | the last write failed (full or read-only disk) | Changes cannot be saved because the disk is full or read-only. Reading still works. | Write failed with ENOSPC/EROFS or permission error; serve reads and refuse writes with the reason. | free space or fix permissions, then retry |
| K3 | `other_password` | the login password succeeded for login, but opens no lock in the store | Your login password does not open this password store. Enter the old password once to update it. | Login password opened no lock (e.g. root changed it or file came from another computer). | unlock with the old password to renew the lock, or `start-new` |
| K1 | `open` | the master key is in memory | Your password store is open. | Master key is loaded in memory; read and write requests are served. | `lock`, or last session closes |
| K2 | `locked` | a readable store file exists, and the master key is not in memory | Your password store is locked. | Valid store file exists on disk without an open key in memory. | `unlock`, or a program requests access and triggers a prompt |

K4 must be reported once so the person knows the last change may be missing. After it
is reported, subsequent status calls show the current operational state (`open` or
`locked`).

### Searching while locked

Attributes are encrypted on disk, so while the store is locked (`K2`, `K3`, or a locked
`K4`/`K7`) `SearchItems` cannot know in advance which items match. To keep clients like
`secret-tool search --unlock` and `git-credential-libsecret` working, `SearchItems`
returns a temporary locked placeholder item inside the `locked` list. When the caller
passes that placeholder to `Unlock` and answers the single password prompt, `recsecret`
evaluates the caller's original search attributes against the unlocked store and returns
the real matching item paths in the prompt's `Completed` signal. Placeholder items are
removed when unlocked or when the caller leaves the bus.

Locked and Unlock checks always follow whether the master key is currently in memory (not
the state word alone), so a locked `K4` or `K7` store still reports `Locked = true` and
still asks for the password when needed.

## The question

| | State | When | For a person | For an agent | What may follow |
|---|---|---|---|---|---|
| Q0 | `none` | no password prompt is active | No password is being asked for. | No active prompt. | a locked-store request may start Q1 or Q4 |
| Q1 | `asking` | a password window is open for one or more waiting programs | Waiting for your password in one shared window. | One prompt is open; all waiting clients receive the same outcome. | Q0 on unlock, Q2 on wrong password, Q3 on cancel |
| Q2 | `wrong_password` | the last submitted password did not open the store; the window stays open | That password did not open the store. Try again. | Wrong password entered; window remains open with no lockout (Argon2 slows guessing). | retry until Q0 or Q3 |
| Q3 | `cancelled` | the person closed or cancelled the window | Password entry was cancelled. | Waiting clients received cancelled; next prompt for that program is rate-limited to once per minute. | a new request after the cooldown |
| Q4 | `nobody_can_answer` | a locked store was requested with no display available (SSH, service) | No screen is available to ask for your password. | No DISPLAY or WAYLAND_DISPLAY; refuse immediately without waiting. | run `recsecret unlock` interactively or log in graphically |
