//! `pam_recsecret.so`: hands the login password over to `recsecret serve` at
//! login and password changes. Zero C-header build dependencies: declares the
//! Linux-PAM C ABI directly so it builds cleanly on both glibc and musl
//! (`-C target-feature=-crt-static`).
//!
//! Never runs for `sudo`, `sudo-i`, `su`, `su-l`, `polkit-1`, `doas`,
//! `xscreensaver`, or uid 0. Never waits longer than 2 seconds and never
//! refuses a login (`PAM_IGNORE` on every path).

#![allow(clippy::not_unsafe_ptr_arg_deref)]

use std::ffi::{CStr, CString};
use std::io::Write;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use zeroize::{Zeroize, Zeroizing};

#[repr(C)]
pub struct PamHandle {
    _private: [u8; 0],
}

const PAM_IGNORE: libc::c_int = 25;
const PAM_SERVICE: libc::c_int = 1;
const PAM_AUTHTOK: libc::c_int = 6;
const PAM_OLDAUTHTOK: libc::c_int = 7;
const PAM_PRELIM_CHECK: libc::c_int = 0x4000;
const PAM_UPDATE_AUTHTOK: libc::c_int = 0x2000;

const DATA_AUTHTOK: &[u8] = b"recsecret_authtok\0";
const GUEST_UID: u32 = 60600;
const MAX_WAIT: Duration = Duration::from_secs(2);

unsafe extern "C" {
    fn pam_get_user(
        pamh: *mut PamHandle,
        user: *mut *const libc::c_char,
        prompt: *const libc::c_char,
    ) -> libc::c_int;
    fn pam_get_item(
        pamh: *const PamHandle,
        item_type: libc::c_int,
        item: *mut *const libc::c_void,
    ) -> libc::c_int;
    fn pam_set_data(
        pamh: *mut PamHandle,
        module_data_name: *const libc::c_char,
        data: *mut libc::c_void,
        cleanup: Option<
            unsafe extern "C" fn(
                pamh: *mut PamHandle,
                data: *mut libc::c_void,
                error_status: libc::c_int,
            ),
        >,
    ) -> libc::c_int;
    fn pam_get_data(
        pamh: *const PamHandle,
        module_data_name: *const libc::c_char,
        data: *mut *const libc::c_void,
    ) -> libc::c_int;
    fn pam_getenv(pamh: *mut PamHandle, name: *const libc::c_char) -> *const libc::c_char;
}

struct StoredSecret {
    bytes: Zeroizing<Vec<u8>>,
}

unsafe extern "C" fn cleanup_secret(
    _pamh: *mut PamHandle,
    data: *mut libc::c_void,
    _error_status: libc::c_int,
) {
    if !data.is_null() {
        let mut boxed = unsafe { Box::from_raw(data as *mut StoredSecret) };
        boxed.bytes.zeroize();
    }
}

fn get_item_bytes(pamh: *const PamHandle, item_type: libc::c_int) -> Option<Zeroizing<Vec<u8>>> {
    let mut ptr: *const libc::c_void = std::ptr::null();
    // SAFETY: pamh is provided by PAM; ptr receives a borrowed C string owned by PAM.
    let rc = unsafe { pam_get_item(pamh, item_type, &mut ptr) };
    if rc != 0 || ptr.is_null() {
        return None;
    }
    let cstr = unsafe { CStr::from_ptr(ptr as *const libc::c_char) };
    let bytes = cstr.to_bytes();
    if bytes.is_empty() {
        return None;
    }
    Some(Zeroizing::new(bytes.to_vec()))
}

fn is_excluded_service(pamh: *const PamHandle) -> bool {
    let Some(svc) = get_item_bytes(pamh, PAM_SERVICE) else {
        return false;
    };
    matches!(
        svc.as_slice(),
        b"sudo"
            | b"sudo-i"
            | b"su"
            | b"su-l"
            | b"polkit-1"
            | b"doas"
            | b"xscreensaver"
            | b"kde"
            | b"kde-fingerprint"
            | b"kde-smartcard"
    )
}

fn has_arg(argc: libc::c_int, argv: *const *const libc::c_char, want: &str) -> bool {
    if argc <= 0 || argv.is_null() {
        return false;
    }
    for i in 0..(argc as isize) {
        let ptr = unsafe { *argv.offset(i) };
        if ptr.is_null() {
            continue;
        }
        if let Ok(s) = unsafe { CStr::from_ptr(ptr) }.to_str() {
            if s == want {
                return true;
            }
        }
    }
    false
}

struct UserInfo {
    name: String,
    uid: u32,
    gid: u32,
    home: String,
}

fn lookup_user(pamh: *mut PamHandle) -> Option<UserInfo> {
    let mut user_ptr: *const libc::c_char = std::ptr::null();
    let rc = unsafe { pam_get_user(pamh, &mut user_ptr, std::ptr::null()) };
    if rc != 0 || user_ptr.is_null() {
        return None;
    }
    let name = unsafe { CStr::from_ptr(user_ptr) }.to_str().ok()?.to_string();
    let cname = CString::new(name.as_bytes()).ok()?;

    let mut pwd = unsafe { std::mem::zeroed::<libc::passwd>() };
    let mut buf = vec![0u8; 4096];
    let mut result: *mut libc::passwd = std::ptr::null_mut();
    let grc = unsafe {
        libc::getpwnam_r(
            cname.as_ptr(),
            &mut pwd,
            buf.as_mut_ptr() as *mut libc::c_char,
            buf.len(),
            &mut result,
        )
    };
    if grc != 0 || result.is_null() {
        return None;
    }
    let home = if pwd.pw_dir.is_null() {
        "/".to_string()
    } else {
        unsafe { CStr::from_ptr(pwd.pw_dir) }
            .to_str()
            .unwrap_or("/")
            .to_string()
    };
    Some(UserInfo {
        name,
        uid: pwd.pw_uid,
        gid: pwd.pw_gid,
        home,
    })
}

fn pam_env_value(pamh: *mut PamHandle, key: &[u8]) -> Option<String> {
    let ptr = unsafe { pam_getenv(pamh, key.as_ptr() as *const libc::c_char) };
    if ptr.is_null() {
        return None;
    }
    unsafe { CStr::from_ptr(ptr) }
        .to_str()
        .ok()
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn recsecret_bin() -> &'static str {
    "/usr/bin/recsecret"
}

fn escape_json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Forks a short-lived child that drops privileges to `user`, connects to
/// `$XDG_RUNTIME_DIR/recsecret/control` (spawning `recsecret serve` if needed),
/// sends the single JSON-line command, and exits. Parent waits at most 2 seconds.
fn send_as_user(
    user: &UserInfo,
    runtime_dir: &str,
    dbus_addr: Option<&str>,
    ephemeral: bool,
    spawn_if_missing: bool,
    json_line: Zeroizing<String>,
) {
    let sock_path = PathBuf::from(runtime_dir).join("recsecret/control");
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return;
    }
    if pid == 0 {
        // Child process: drop privileges completely before touching user runtime dir or socket.
        let rc = drop_privileges(user);
        if rc != 0 {
            unsafe { libc::_exit(1) };
        }
        unsafe {
            let _ = libc::prctl(libc::PR_SET_DUMPABLE, 0 as libc::c_ulong, 0, 0, 0);
        }
        let deadline = Instant::now() + Duration::from_millis(1600);
        let mut stream = UnixStream::connect(&sock_path).ok();
        if stream.is_none() && spawn_if_missing {
            let mut cmd = Command::new(recsecret_bin());
            cmd.arg("serve");
            if ephemeral {
                cmd.arg("--ephemeral");
            }
            cmd.env("HOME", &user.home)
                .env("USER", &user.name)
                .env("LOGNAME", &user.name)
                .env("XDG_RUNTIME_DIR", runtime_dir)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            if let Some(addr) = dbus_addr {
                cmd.env("DBUS_SESSION_BUS_ADDRESS", addr);
            } else {
                cmd.env_remove("DBUS_SESSION_BUS_ADDRESS");
            }
            cmd.env_remove("XDG_DATA_HOME")
                .env_remove("XDG_CONFIG_HOME")
                .env_remove("XDG_CACHE_HOME");
            // Start in a new session so it survives login worker exit.
            let _ = unsafe {
                use std::os::unix::process::CommandExt;
                cmd.pre_exec(|| {
                    let _ = libc::setsid();
                    Ok(())
                })
            }
            .spawn();

            while Instant::now() < deadline {
                if let Ok(s) = UnixStream::connect(&sock_path) {
                    stream = Some(s);
                    break;
                }
                std::thread::sleep(Duration::from_millis(40));
            }
        }
        if let Some(mut s) = stream {
            let _ = s.set_write_timeout(Some(Duration::from_millis(500)));
            let _ = s.set_read_timeout(Some(Duration::from_millis(500)));
            let _ = s.write_all(json_line.as_bytes());
            let _ = s.write_all(b"\n");
            let _ = s.flush();
            let mut drain = [0u8; 256];
            let _ = std::io::Read::read(&mut s, &mut drain);
        }
        unsafe { libc::_exit(0) };
    }

    // Parent: wait up to 2 seconds; kill child if still stuck so login is never delayed.
    let deadline = Instant::now() + MAX_WAIT;
    loop {
        let mut status: libc::c_int = 0;
        let w = unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) };
        if w == pid || w < 0 {
            return;
        }
        if Instant::now() >= deadline {
            unsafe {
                libc::kill(pid, libc::SIGKILL);
                libc::waitpid(pid, &mut status, 0);
            }
            return;
        }
        std::thread::sleep(Duration::from_millis(15));
    }
}

fn drop_privileges(user: &UserInfo) -> libc::c_int {
    let Ok(cname) = CString::new(user.name.as_bytes()) else {
        return -1;
    };
    if unsafe { libc::geteuid() } == 0 {
        if unsafe { libc::initgroups(cname.as_ptr(), user.gid) } != 0 {
            return -1;
        }
        if unsafe { libc::setgid(user.gid) } != 0 {
            return -1;
        }
        if unsafe { libc::setuid(user.uid) } != 0 {
            return -1;
        }
    }
    0
}

fn runtime_and_bus(pamh: *mut PamHandle, user: &UserInfo) -> (String, Option<String>) {
    // Never inherit XDG_RUNTIME_DIR or DBUS_SESSION_BUS_ADDRESS from the caller
    // (which is typically root or another session); read PAM env or derive from user.uid.
    let rdir = pam_env_value(pamh, b"XDG_RUNTIME_DIR\0")
        .unwrap_or_else(|| format!("/run/user/{}", user.uid));
    let dbus = pam_env_value(pamh, b"DBUS_SESSION_BUS_ADDRESS\0").or_else(|| {
        let p = format!("{rdir}/bus");
        if std::path::Path::new(&p).exists() {
            Some(format!("unix:path={p}"))
        } else {
            None
        }
    });
    (rdir, dbus)
}

#[no_mangle]
pub extern "C" fn pam_sm_authenticate(
    pamh: *mut PamHandle,
    _flags: libc::c_int,
    _argc: libc::c_int,
    _argv: *const *const libc::c_char,
) -> libc::c_int {
    let _ = std::panic::catch_unwind(|| {
        if pamh.is_null() || is_excluded_service(pamh) {
            return;
        }
        let Some(pw) = get_item_bytes(pamh, PAM_AUTHTOK) else {
            return;
        };
        let boxed = Box::new(StoredSecret { bytes: pw });
        let raw = Box::into_raw(boxed) as *mut libc::c_void;
        let rc = unsafe {
            pam_set_data(
                pamh,
                DATA_AUTHTOK.as_ptr() as *const libc::c_char,
                raw,
                Some(cleanup_secret),
            )
        };
        if rc != 0 {
            let mut back = unsafe { Box::from_raw(raw as *mut StoredSecret) };
            back.bytes.zeroize();
        }
    });
    PAM_IGNORE
}

#[no_mangle]
pub extern "C" fn pam_sm_setcred(
    _pamh: *mut PamHandle,
    _flags: libc::c_int,
    _argc: libc::c_int,
    _argv: *const *const libc::c_char,
) -> libc::c_int {
    PAM_IGNORE
}

#[no_mangle]
pub extern "C" fn pam_sm_open_session(
    pamh: *mut PamHandle,
    _flags: libc::c_int,
    argc: libc::c_int,
    argv: *const *const libc::c_char,
) -> libc::c_int {
    let _ = std::panic::catch_unwind(|| {
        if pamh.is_null() || is_excluded_service(pamh) {
            return;
        }
        let Some(user) = lookup_user(pamh) else {
            return;
        };
        // root never runs recsecret (§3).
        if user.uid == 0 {
            return;
        }
        let is_guest = has_arg(argc, argv, "guest") || user.uid == GUEST_UID || user.name == "guest";
        let is_autologin = has_arg(argc, argv, "autologin")
            || get_item_bytes(pamh, PAM_SERVICE)
                .is_some_and(|s| s.as_slice() == b"reclogin-autologin");
        let (rdir, dbus) = runtime_and_bus(pamh, &user);

        if is_guest {
            let msg = Zeroizing::new(r#"{"cmd":"pam-session-open"}"#.to_string());
            send_as_user(&user, &rdir, dbus.as_deref(), true, true, msg);
            return;
        }

        // Pull captured login password (if any) and clear it immediately from PAM data.
        let mut captured: Option<Zeroizing<Vec<u8>>> = None;
        let mut ptr: *const libc::c_void = std::ptr::null();
        let rc = unsafe { pam_get_data(pamh, DATA_AUTHTOK.as_ptr() as *const libc::c_char, &mut ptr) };
        if rc == 0 && !ptr.is_null() {
            let stored = unsafe { &*(ptr as *const StoredSecret) };
            captured = Some(stored.bytes.clone());
            // Clear PAM data entry (triggers cleanup_secret which zeroizes and frees).
            unsafe {
                let _ = pam_set_data(
                    pamh,
                    DATA_AUTHTOK.as_ptr() as *const libc::c_char,
                    std::ptr::null_mut(),
                    None,
                );
            }
        }

        if let Some(pw) = captured {
            if let Ok(pw_str) = std::str::from_utf8(&pw) {
                let msg = Zeroizing::new(format!(
                    r#"{{"cmd":"pam-unlock-password","password":{},"track_session":true}}"#,
                    escape_json_str(pw_str)
                ));
                send_as_user(&user, &rdir, dbus.as_deref(), false, true, msg);
                return;
            }
        }

        if is_autologin {
            let msg = Zeroizing::new(
                r#"{"cmd":"pam-unlock-account","track_session":true}"#.to_string(),
            );
            send_as_user(&user, &rdir, dbus.as_deref(), false, true, msg);
        } else {
            let msg = Zeroizing::new(r#"{"cmd":"pam-session-open"}"#.to_string());
            send_as_user(&user, &rdir, dbus.as_deref(), false, false, msg);
        }
    });
    PAM_IGNORE
}

#[no_mangle]
pub extern "C" fn pam_sm_close_session(
    pamh: *mut PamHandle,
    _flags: libc::c_int,
    _argc: libc::c_int,
    _argv: *const *const libc::c_char,
) -> libc::c_int {
    let _ = std::panic::catch_unwind(|| {
        if pamh.is_null() || is_excluded_service(pamh) {
            return;
        }
        let Some(user) = lookup_user(pamh) else {
            return;
        };
        if user.uid == 0 {
            return;
        }
        let (rdir, dbus) = runtime_and_bus(pamh, &user);
        let msg = Zeroizing::new(r#"{"cmd":"pam-session-close"}"#.to_string());
        send_as_user(&user, &rdir, dbus.as_deref(), false, false, msg);
    });
    PAM_IGNORE
}

#[no_mangle]
pub extern "C" fn pam_sm_chauthtok(
    pamh: *mut PamHandle,
    flags: libc::c_int,
    _argc: libc::c_int,
    _argv: *const *const libc::c_char,
) -> libc::c_int {
    let _ = std::panic::catch_unwind(|| {
        if pamh.is_null() || is_excluded_service(pamh) {
            return;
        }
        if (flags & PAM_PRELIM_CHECK) != 0 || (flags & PAM_UPDATE_AUTHTOK) == 0 {
            return;
        }
        let Some(user) = lookup_user(pamh) else {
            return;
        };
        if user.uid == 0 {
            return;
        }
        // Only renew when the old password is known (user changed own password).
        // If root ran `passwd <user>`, PAM_OLDAUTHTOK is empty and the next login
        // cleanly enters K3 (other_password).
        let (Some(old_pw), Some(new_pw)) = (
            get_item_bytes(pamh, PAM_OLDAUTHTOK),
            get_item_bytes(pamh, PAM_AUTHTOK),
        ) else {
            return;
        };
        let (Ok(old_s), Ok(new_s)) = (
            std::str::from_utf8(&old_pw),
            std::str::from_utf8(&new_pw),
        ) else {
            return;
        };
        let (rdir, dbus) = runtime_and_bus(pamh, &user);
        let msg = Zeroizing::new(format!(
            r#"{{"cmd":"pam-change-password","old_password":{},"new_password":{}}}"#,
            escape_json_str(old_s),
            escape_json_str(new_s)
        ));
        send_as_user(&user, &rdir, dbus.as_deref(), false, true, msg);
    });
    PAM_IGNORE
}
