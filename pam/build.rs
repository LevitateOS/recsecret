use std::path::Path;

fn main() {
    let target = std::env::var("TARGET").unwrap_or_default();
    if !target.contains("linux") {
        return;
    }

    // For musl cross-checks on a host without musl libpam.so, allow unresolved symbols.
    // On native builds and in Alpine/Fedora apps-build roots, link libpam so DT_NEEDED
    // carries libpam.so.0 and RTLD_LOCAL callers (e.g. Python ctypes / PAM wrappers) succeed.
    if target.contains("musl") {
        if Path::new("/usr/x86_64-linux-musl/lib/libpam.so").exists()
            || Path::new("/usr/lib/libpam.so").exists() && cfg!(target_env = "musl")
        {
            println!("cargo:rustc-link-lib=pam");
        } else {
            println!("cargo:rustc-link-arg=-Wl,--allow-shlib-undefined");
        }
        return;
    }

    if Path::new("/usr/lib64/libpam.so").exists() || Path::new("/usr/lib/libpam.so").exists() {
        println!("cargo:rustc-link-lib=pam");
    } else if Path::new("/usr/lib64/libpam.so.0").exists() {
        println!("cargo:rustc-link-search=native=/usr/lib64");
        println!("cargo:rustc-link-arg=-l:libpam.so.0");
    } else if Path::new("/usr/lib/libpam.so.0").exists() {
        println!("cargo:rustc-link-search=native=/usr/lib");
        println!("cargo:rustc-link-arg=-l:libpam.so.0");
    } else {
        println!("cargo:rustc-link-arg=-Wl,--allow-shlib-undefined");
    }
}
