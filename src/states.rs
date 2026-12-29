use serde::{Deserialize, Serialize};

/// Explicit state of the password store (`tools/recsecret/docs/states.md`).
/// Computed from current facts, never persisted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StoreState {
    NoneYet,
    Open,
    Locked,
    OtherPassword,
    Damaged,
    Lost,
    Newer,
    CannotSave,
}

/// Explicit state of the password question (`tools/recsecret/docs/states.md`).
/// Computed from current facts, never persisted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuestionState {
    None,
    Asking,
    WrongPassword,
    Cancelled,
    NobodyCanAnswer,
}

/// Current observable facts used to compute [`StoreState`].
#[derive(Debug, Clone, Copy, Default)]
pub struct StoreFacts {
    pub has_store_file: bool,
    pub newer_version: bool,
    pub both_unreadable: bool,
    pub recovered_from_old: bool,
    pub save_failed: bool,
    pub login_password_mismatch: bool,
    pub key_in_memory: bool,
}

/// First row that fits wins (`docs/states.md`).
pub fn compute_store_state(f: StoreFacts) -> StoreState {
    if f.newer_version {
        return StoreState::Newer;
    }
    if f.both_unreadable {
        return StoreState::Lost;
    }
    if f.recovered_from_old {
        return StoreState::Damaged;
    }
    if f.save_failed {
        return StoreState::CannotSave;
    }
    if f.login_password_mismatch {
        return StoreState::OtherPassword;
    }
    if !f.has_store_file {
        return if f.key_in_memory {
            StoreState::Open
        } else {
            StoreState::NoneYet
        };
    }
    if f.key_in_memory {
        StoreState::Open
    } else {
        StoreState::Locked
    }
}

impl StoreState {
    pub const fn code(self) -> &'static str {
        match self {
            Self::NoneYet => "K0",
            Self::Open => "K1",
            Self::Locked => "K2",
            Self::OtherPassword => "K3",
            Self::Damaged => "K4",
            Self::Lost => "K5",
            Self::Newer => "K6",
            Self::CannotSave => "K7",
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NoneYet => "none_yet",
            Self::Open => "open",
            Self::Locked => "locked",
            Self::OtherPassword => "other_password",
            Self::Damaged => "damaged",
            Self::Lost => "lost",
            Self::Newer => "newer",
            Self::CannotSave => "cannot_save",
        }
    }

    pub const fn person_text(self) -> &'static str {
        match self {
            Self::NoneYet => "No password store has been made yet. The first saved secret creates it.",
            Self::Open => "Your password store is open.",
            Self::Locked => "Your password store is locked.",
            Self::OtherPassword => "Your login password does not open this password store. Enter the old password once to update it.",
            Self::Damaged => "The password store was damaged and recovered from its previous copy. The last change may be gone.",
            Self::Lost => "Both store files are unreadable. They were kept aside and never deleted.",
            Self::Newer => "This password store was written by a newer version of recsecret and cannot be changed here.",
            Self::CannotSave => "Changes cannot be saved because the disk is full or read-only. Reading still works.",
        }
    }

    pub const fn agent_text(self) -> &'static str {
        match self {
            Self::NoneYet => "Store file is absent; creating the first secret initializes it.",
            Self::Open => "Master key is loaded in memory; read and write requests are served.",
            Self::Locked => "Valid store file exists on disk without an open key in memory.",
            Self::OtherPassword => "Login password opened no lock; unlock with the old password to renew the lock, or run start-new.",
            Self::Damaged => "Primary store failed verification and was moved aside; recovered from store.old. Report once.",
            Self::Lost => "Both store and store.old failed verification; operate on an empty memory store until import or start-new.",
            Self::Newer => "Format version exceeds supported version; refuse all writes and never modify the file.",
            Self::CannotSave => "Write failed with disk full or read-only error; serve reads and refuse writes with the reason.",
        }
    }

    pub const fn next_actions(self) -> &'static [&'static str] {
        match self {
            Self::NoneYet => &["set", "import"],
            Self::Open => &["list", "get", "set", "remove", "lock"],
            Self::Locked => &["unlock"],
            Self::OtherPassword => &["unlock", "start-new"],
            Self::Damaged => &["status", "list", "get", "set"],
            Self::Lost => &["import", "start-new"],
            Self::Newer => &[],
            Self::CannotSave => &["list", "get"],
        }
    }
}

impl QuestionState {
    pub const fn code(self) -> &'static str {
        match self {
            Self::None => "Q0",
            Self::Asking => "Q1",
            Self::WrongPassword => "Q2",
            Self::Cancelled => "Q3",
            Self::NobodyCanAnswer => "Q4",
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Asking => "asking",
            Self::WrongPassword => "wrong_password",
            Self::Cancelled => "cancelled",
            Self::NobodyCanAnswer => "nobody_can_answer",
        }
    }

    pub const fn person_text(self) -> &'static str {
        match self {
            Self::None => "No password is being asked for.",
            Self::Asking => "Waiting for your password in one shared window.",
            Self::WrongPassword => "That password did not open the store. Try again.",
            Self::Cancelled => "Password entry was cancelled.",
            Self::NobodyCanAnswer => "No screen is available to ask for your password.",
        }
    }

    pub const fn agent_text(self) -> &'static str {
        match self {
            Self::None => "No active prompt.",
            Self::Asking => "One prompt is open; all waiting clients receive the same outcome.",
            Self::WrongPassword => "Wrong password entered; window remains open with no lockout.",
            Self::Cancelled => "Waiting clients received cancelled; next prompt for that program is rate-limited to once per minute.",
            Self::NobodyCanAnswer => "No DISPLAY or WAYLAND_DISPLAY; refuse immediately without waiting.",
        }
    }
}
