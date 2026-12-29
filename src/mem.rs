use anyhow::{bail, Context, Result};
use std::io::{self, BufRead, IsTerminal, Write};
use std::os::fd::AsRawFd;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Hardens the process against core dumps and ptrace inspection of secret memory.
pub fn harden_process() {
    // SAFETY: prctl(PR_SET_DUMPABLE, 0) touches no user memory.
    unsafe {
        let _ = libc::prctl(libc::PR_SET_DUMPABLE, 0 as libc::c_ulong, 0, 0, 0);
        let zero = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        let _ = libc::setrlimit(libc::RLIMIT_CORE, &zero);
    }
}

/// Sensitive byte buffer kept out of swap and crash dumps where the kernel allows it,
/// and wiped on drop.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SensitiveBytes {
    bytes: Vec<u8>,
}

impl SensitiveBytes {
    pub fn new(bytes: Vec<u8>) -> Self {
        let me = Self { bytes };
        me.protect();
        me
    }

    pub fn from_slice(slice: &[u8]) -> Self {
        Self::new(slice.to_vec())
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.bytes
    }

    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    fn protect(&self) {
        if self.bytes.is_empty() {
            return;
        }
        let ptr = self.bytes.as_ptr() as *mut libc::c_void;
        let len = self.bytes.len();
        // SAFETY: ptr..ptr+len is a valid live heap allocation owned by self.bytes.
        // mlock/madvise failures (e.g. tight RLIMIT_MEMLOCK) are best-effort.
        unsafe {
            let _ = libc::madvise(ptr, len, libc::MADV_DONTDUMP);
            let _ = libc::mlock(ptr, len);
        }
    }
}

/// Fixed 256-bit master encryption key, wiped on drop and best-effort locked in RAM.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct MasterKey {
    bytes: Box<[u8; 32]>,
}

impl MasterKey {
    pub fn new(raw: [u8; 32]) -> Self {
        let me = Self {
            bytes: Box::new(raw),
        };
        me.protect();
        me
    }

    pub fn random() -> Self {
        let mut raw = [0u8; 32];
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut raw);
        let key = Self::new(raw);
        raw.zeroize();
        key
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.bytes
    }

    fn protect(&self) {
        let ptr = self.bytes.as_ptr() as *mut libc::c_void;
        // SAFETY: heap-allocated 32-byte box remains valid while MasterKey lives.
        unsafe {
            let _ = libc::madvise(ptr, 32, libc::MADV_DONTDUMP);
            let _ = libc::mlock(ptr, 32);
        }
    }
}

impl Clone for MasterKey {
    fn clone(&self) -> Self {
        Self::new(*self.bytes)
    }
}

/// Restores terminal flags when dropped (even on error or early return).
struct TermiosGuard {
    fd: libc::c_int,
    orig: libc::termios,
}

impl Drop for TermiosGuard {
    fn drop(&mut self) {
        // SAFETY: fd and orig came from a successful tcgetattr on stdin.
        unsafe {
            let _ = libc::tcsetattr(self.fd, libc::TCSADRAIN, &self.orig);
        }
    }
}

/// Reads a password from stdin if piped, or prompts on the terminal with echo turned off.
/// Never accepts secrets as command-line arguments.
pub fn read_password(prompt: &str) -> Result<Zeroizing<String>> {
    let stdin = io::stdin();
    if stdin.is_terminal() {
        let mut stderr = io::stderr();
        write!(stderr, "{prompt}")?;
        stderr.flush()?;

        let fd = stdin.as_raw_fd();
        let mut orig = unsafe { std::mem::zeroed::<libc::termios>() };
        // SAFETY: valid stdin fd and initialized termios struct.
        if unsafe { libc::tcgetattr(fd, &mut orig) } != 0 {
            bail!("failed to read terminal settings");
        }
        let mut noecho = orig;
        noecho.c_lflag &= !libc::ECHO;
        // SAFETY: modifies only ECHO while guarded by TermiosGuard.
        if unsafe { libc::tcsetattr(fd, libc::TCSADRAIN, &noecho) } != 0 {
            bail!("failed to disable terminal echo");
        }
        let _guard = TermiosGuard { fd, orig };

        let mut line = Zeroizing::new(String::new());
        stdin
            .lock()
            .read_line(&mut line)
            .context("reading password from terminal")?;
        writeln!(stderr)?;
        trim_trailing_newline(&mut line);
        Ok(line)
    } else {
        let mut line = Zeroizing::new(String::new());
        stdin
            .lock()
            .read_line(&mut line)
            .context("reading password from standard input")?;
        trim_trailing_newline(&mut line);
        Ok(line)
    }
}

/// Reads raw secret bytes from stdin (or hidden terminal prompt if interactive).
pub fn read_secret_bytes(prompt: &str, max_bytes: usize) -> Result<SensitiveBytes> {
    let stdin = io::stdin();
    if stdin.is_terminal() {
        let pw = read_password(prompt)?;
        if pw.len() > max_bytes {
            bail!("secret exceeds limit of {max_bytes} bytes");
        }
        Ok(SensitiveBytes::from_slice(pw.as_bytes()))
    } else {
        use std::io::Read;
        let mut buf = Vec::new();
        let mut handle = stdin.lock().take((max_bytes as u64).saturating_add(1));
        handle
            .read_to_end(&mut buf)
            .context("reading secret from standard input")?;
        if buf.len() > max_bytes {
            buf.zeroize();
            bail!("secret exceeds limit of {max_bytes} bytes");
        }
        // Preserve binary payloads; only strip a single trailing newline when valid UTF-8 line.
        if buf.ends_with(b"\n") && std::str::from_utf8(&buf).is_ok() {
            buf.pop();
            if buf.ends_with(b"\r") {
                buf.pop();
            }
        }
        let res = SensitiveBytes::new(buf);
        Ok(res)
    }
}

fn trim_trailing_newline(s: &mut Zeroizing<String>) {
    while s.ends_with('\n') || s.ends_with('\r') {
        s.pop();
    }
}
