# recsecret

Password store implementing the freedesktop Secret Service (`org.freedesktop.secrets`, draft 0.2) for LevitateOS and AcornOS.

- `src/` — the `recsecret` library and command-line tool (`status`, `list`, `get`, `set`, `remove`, `unlock`, `lock`, `import`, `start-new`, and `serve`).
- `pam/` — `pam_recsecret.so`, handing the login password over at login and password changes.
- `docs/states.md` — explicit store (`K0`–`K7`) and question (`Q0`–`Q4`) state tables.
