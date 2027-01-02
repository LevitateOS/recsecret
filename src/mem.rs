use anyhow::{bail, Context, Result};
use std::fs::OpenOptions;
use std::io::{self, BufRead, BufReader, IsTerminal, Read, Write};
use std::os::fd::AsRawFd;
use std::ptr;
use zeroize::{Zeroize, Zeroizing};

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

fn page_size() -> usize {
    // SAFETY: sysconf query has no side effects.
    let ps = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    if ps > 0 { ps as usize } else { 4096 }
}

fn round_up_page(len: usize) -> usize {
    let ps = page_size();
    let base = len.max(1);
    (base + (ps - 1)) & !(ps - 1)
}

/// Page-aligned anonymous mapping protected with `MADV_DONTDUMP` and `mlock`.
/// Because `mmap` returns whole pages, `madvise(MADV_DONTDUMP)` succeeds without `EINVAL`.
struct LockedPage {
    ptr: *mut u8,
    mapped_len: usize,
    data_len: usize,
}

// SAFETY: `LockedPage` uniquely owns its private anonymous mapping.
unsafe impl Send for LockedPage {}
unsafe impl Sync for LockedPage {}

impl LockedPage {
    fn alloc(bytes: &[u8]) -> Result<Self> {
        let mapped_len = round_up_page(bytes.len());
        // SAFETY: anonymous private mapping, read/write, checked against MAP_FAILED.
        let raw = unsafe {
            libc::mmap(
                ptr::null_mut(),
                mapped_len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if raw == libc::MAP_FAILED {
            bail!(
                "failed to allocate locked secret page: {}",
                io::Error::last_os_error()
            );
        }
        let ptr = raw as *mut u8;
        unsafe {
            let _ = libc::madvise(raw, mapped_len, libc::MADV_DONTDUMP);
            let _ = libc::mlock(raw, mapped_len);
            if !bytes.is_empty() {
                ptr::copy_nonoverlapping(bytes.as_ptr(), ptr, bytes.len());
            }
        }
        Ok(Self {
            ptr,
            mapped_len,
            data_len: bytes.len(),
        })
    }

    fn as_slice(&self) -> &[u8] {
        // SAFETY: ptr is valid for at least data_len bytes for the lifetime of self.
        unsafe { std::slice::from_raw_parts(self.ptr, self.data_len) }
    }

    fn wipe(&mut self) {
        // SAFETY: volatile writes prevent the optimizer from eliding zeroing.
        unsafe {
            for i in 0..self.mapped_len {
                ptr::write_volatile(self.ptr.add(i), 0);
            }
            std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
        }
    }
}

impl Drop for LockedPage {
    fn drop(&mut self) {
        self.wipe();
        // SAFETY: ptr/mapped_len came from our mmap call.
        unsafe {
            let _ = libc::munlock(self.ptr as *const libc::c_void, self.mapped_len);
            let _ = libc::munmap(self.ptr as *mut libc::c_void, self.mapped_len);
        }
    }
}

impl Clone for LockedPage {
    fn clone(&self) -> Self {
        Self::alloc(self.as_slice()).expect("failed to clone locked secret page")
    }
}

/// Sensitive byte buffer backed by page-aligned `mmap` (`MADV_DONTDUMP` + `mlock`),
/// volatile-zeroized and unmapped on drop.
#[derive(Clone)]
pub struct SensitiveBytes {
    page: LockedPage,
}

impl SensitiveBytes {
    pub fn try_new(mut bytes: Vec<u8>) -> Result<Self> {
        let res = LockedPage::alloc(&bytes);
        bytes.zeroize();
        Ok(Self { page: res? })
    }

    pub fn new(bytes: Vec<u8>) -> Self {
        Self::try_new(bytes).expect("failed to allocate locked secret buffer")
    }

    pub fn try_from_slice(slice: &[u8]) -> Result<Self> {
        Ok(Self {
            page: LockedPage::alloc(slice)?,
        })
    }

    pub fn from_slice(slice: &[u8]) -> Self {
        Self::try_from_slice(slice).expect("failed to allocate locked secret buffer")
    }

    pub fn as_slice(&self) -> &[u8] {
        self.page.as_slice()
    }

    pub fn len(&self) -> usize {
        self.page.data_len
    }

    pub fn is_empty(&self) -> bool {
        self.page.data_len == 0
    }
}

impl std::fmt::Debug for SensitiveBytes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("<redacted>")
    }
}

/// Fixed 256-bit master encryption key backed by a page-aligned `MADV_DONTDUMP` + `mlock` mapping.
#[derive(Clone)]
pub struct MasterKey {
    page: LockedPage,
}

impl MasterKey {
    pub fn try_new(mut raw: [u8; 32]) -> Result<Self> {
        let res = LockedPage::alloc(&raw);
        raw.zeroize();
        Ok(Self { page: res? })
    }

    pub fn new(raw: [u8; 32]) -> Self {
        Self::try_new(raw).expect("failed to allocate locked master key")
    }

    pub fn random() -> Self {
        let mut raw = [0u8; 32];
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut raw);
        Self::new(raw)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        self.page
            .as_slice()
            .try_into()
            .expect("master key page holds 32 bytes")
    }
}

/// Restores terminal flags when dropped (even on error or early return).
struct TermiosGuard {
    fd: libc::c_int,
    orig: libc::termios,
}

impl Drop for TermiosGuard {
    fn drop(&mut self) {
        // SAFETY: fd and orig came from a successful tcgetattr.
        unsafe {
            let _ = libc::tcsetattr(self.fd, libc::TCSADRAIN, &self.orig);
        }
    }
}

fn read_line_no_echo(file: &std::fs::File, prompt: &str) -> Result<Zeroizing<String>> {
    let mut stderr = io::stderr();
    write!(stderr, "{prompt}")?;
    stderr.flush()?;

    let fd = file.as_raw_fd();
    let mut orig = unsafe { std::mem::zeroed::<libc::termios>() };
    // SAFETY: valid tty fd and initialized termios struct.
    if unsafe { libc::tcgetattr(fd, &mut orig) } != 0 {
        bail!("failed to read terminal settings");
    }
    let mut noecho = orig;
    noecho.c_lflag &= !libc::ECHO;
    if unsafe { libc::tcsetattr(fd, libc::TCSADRAIN, &noecho) } != 0 {
        bail!("failed to disable terminal echo");
    }
    let _guard = TermiosGuard { fd, orig };

    let mut line = Zeroizing::new(String::new());
    let mut reader = BufReader::new(file);
    reader
        .read_line(&mut line)
        .context("reading password from terminal")?;
    writeln!(stderr)?;
    trim_trailing_newline(&mut line);
    Ok(line)
}

/// Reads a non-empty password from `/dev/tty` when available (even if stdin was piped
/// for a secret), or from stdin if `allow_stdin` is true and stdin is not a terminal.
/// Always refuses empty passwords.
pub fn read_password(prompt: &str) -> Result<Zeroizing<String>> {
    read_password_mode(prompt, true)
}

/// Reads a non-empty password strictly from the terminal (`/dev/tty`), for commands
/// like `echo secret | recsecret set NAME` where stdin already carries the secret.
pub fn read_password_tty(prompt: &str) -> Result<Zeroizing<String>> {
    read_password_mode(prompt, false)
}

fn read_password_mode(prompt: &str, allow_stdin: bool) -> Result<Zeroizing<String>> {
    let stdin = io::stdin();
    let pw = if stdin.is_terminal() {
        let f = OpenOptions::new()
            .read(true)
            .open("/dev/tty")
            .context("opening /dev/tty for password prompt")?;
        read_line_no_echo(&f, prompt)?
    } else if !allow_stdin {
        let f = OpenOptions::new()
            .read(true)
            .open("/dev/tty")
            .context("stdin was used for the secret and no terminal (/dev/tty) is available for the password")?;
        read_line_no_echo(&f, prompt)?
    } else {
        let mut line = Zeroizing::new(String::new());
        stdin
            .lock()
            .read_line(&mut line)
            .context("reading password from standard input")?;
        trim_trailing_newline(&mut line);
        line
    };
    if pw.is_empty() {
        bail!("password cannot be empty");
    }
    Ok(pw)
}

/// Reads raw secret bytes from stdin (or hidden terminal prompt if interactive).
pub fn read_secret_bytes(prompt: &str, max_bytes: usize) -> Result<SensitiveBytes> {
    let stdin = io::stdin();
    if stdin.is_terminal() {
        let pw = read_password(prompt)?;
        if pw.len() > max_bytes {
            bail!("secret exceeds limit of {max_bytes} bytes");
        }
        Ok(SensitiveBytes::try_from_slice(pw.as_bytes())?)
    } else {
        let mut buf = Zeroizing::new(Vec::new());
        let mut handle = stdin.lock().take((max_bytes as u64).saturating_add(1));
        handle
            .read_to_end(&mut buf)
            .context("reading secret from standard input")?;
        if buf.len() > max_bytes {
            bail!("secret exceeds limit of {max_bytes} bytes");
        }
        // Preserve binary payloads; only strip a single trailing newline when valid UTF-8 line.
        if buf.ends_with(b"\n") && std::str::from_utf8(&buf).is_ok() {
            buf.pop();
            if buf.ends_with(b"\r") {
                buf.pop();
            }
        }
        Ok(SensitiveBytes::try_from_slice(&buf)?)
    }
}

fn trim_trailing_newline(s: &mut Zeroizing<String>) {
    while s.ends_with('\n') || s.ends_with('\r') {
        s.pop();
    }
}
