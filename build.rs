// Embeds the application icon (and version info) into Windows executables.
// Requires `windres` (part of MinGW binutils, present in PATH on the build machine).
use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=assets/prosvet.ico");
    println!("cargo:rerun-if-changed=assets/icon-128.png");
    println!("cargo:rerun-if-changed=prosvet.rc");
    println!("cargo:rerun-if-env-changed=WINDRES");

    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }

    let out_dir = PathBuf::from(std::env::var("OUT_DIR").expect("OUT_DIR"));
    let obj = out_dir.join("prosvet_resource.o");
    let windres = std::env::var("WINDRES").unwrap_or_else(|_| "windres".to_string());
    let status = Command::new(&windres)
        .arg("--input")
        .arg("prosvet.rc")
        .arg("--output")
        .arg(&obj)
        .arg("--output-format=coff")
        .status();

    match status {
        Ok(s) if s.success() => {
            // Link the resource object into both binaries (GUI + CLI).
            println!("cargo:rustc-link-arg-bins={}", obj.display());
        }
        _ => {
            println!("cargo:warning=windres not found or failed: exe icon resource was not embedded");
        }
    }
}
