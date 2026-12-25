//! Build script: embeds the application icon and version into the Windows binary.

use std::env;
use std::path::PathBuf;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=assets/icons/obscura-local.ico");
    println!("cargo:rerun-if-changed=packaging/windows/obscura.rc");
    println!("cargo:rerun-if-changed=packaging/windows/obscura.manifest");
    println!("cargo:rerun-if-env-changed=PROFILE");

    let version = env::var("CARGO_PKG_VERSION").unwrap_or_else(|_| "0.0.0".to_string());
    println!("cargo:rustc-env=OBSCURA_VERSION={version}");

    // The Windows resource compiler is only available on MSVC targets.
    if env::var("CARGO_CFG_WINDOWS").is_ok() {
        match find_rc() {
            Some(rc) => compile_resource(&rc),
            None => println!("cargo:warning=rc.exe not found, skipping the embedded icon"),
        }
    }
}

/// Locate the Windows resource compiler shipped with the SDK.
fn find_rc() -> Option<PathBuf> {
    if let Ok(custom) = env::var("RC") {
        let path = PathBuf::from(custom);
        if path.is_file() {
            return Some(path);
        }
    }

    let roots = sdk_roots();
    for root in &roots {
        if let Some(found) = newest_rc(root) {
            return Some(found);
        }
    }
    None
}

/// Candidate SDK roots: the environment variable first, then the usual install path.
fn sdk_roots() -> Vec<PathBuf> {
    let mut roots = Vec::new();
    if let Some(dir) = env::var_os("WindowsSdkDir") {
        roots.push(PathBuf::from(dir));
    }
    let program_files_x86 = env::var_os("ProgramFiles(x86)")
        .or_else(|| env::var_os("ProgramFiles"))
        .unwrap_or_default();
    if !program_files_x86.is_empty() {
        roots.push(
            PathBuf::from(&program_files_x86)
                .join("Windows Kits")
                .join("10"),
        );
    }
    roots
}

/// Highest SDK version directory that ships an x64 resource compiler.
fn newest_rc(root: &PathBuf) -> Option<PathBuf> {
    let mut versions: Vec<String> = std::fs::read_dir(root.join("bin"))
        .ok()?
        .filter_map(|entry| entry.ok())
        .filter_map(|entry| {
            let name = entry.file_name().to_string_lossy().to_string();
            (name.starts_with("10.0.") && entry.path().is_dir()).then_some(name)
        })
        .collect();
    versions.sort();

    versions
        .into_iter()
        .rev()
        .map(|version| root.join("bin").join(version).join("x64").join("rc.exe"))
        .find(|candidate| candidate.is_file())
}

fn compile_resource(rc: &PathBuf) {
    let manifest_dir = env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR");
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let script = PathBuf::from(&manifest_dir)
        .join("packaging")
        .join("windows")
        .join("obscura.rc");
    let resource = out_dir.join("obscura.res");

    // rc.exe resolves relative include paths against the current directory, so
    // pass absolute paths and add the SDK include directories that hold
    // winres.h and the headers it pulls in.
    let mut command = std::process::Command::new(rc);
    command.current_dir(&manifest_dir).arg("/nologo");
    // Release builds always require administrator rights: the DPI bypass opens
    // a WinDivert handle, which needs elevation. Debug and test builds keep
    // running without UAC so `cargo test` works from a normal terminal.
    if env::var("PROFILE").unwrap_or_default() == "release" {
        command.arg("/d").arg("OBSCURA_REQUIRE_ADMIN");
    }
    if let Some(dir) = sdk_include_dir() {
        for relative in ["um", "shared", "winrt"] {
            let candidate = dir.parent().unwrap_or(&dir).join(relative);
            // rc.exe expects the include path as a separate argument: passing
            // "/i <path>" as a single string makes it ignore the path.
            command.arg("/i").arg(candidate);
        }
    }
    command.arg("/fo").arg(&resource).arg(&script);

    let status = command.status();

    match status {
        Ok(status) if status.success() && resource.is_file() => {
            // Link the compiled resource into the executable. It is passed as a
            // plain object file, so /INCLUDE must not name it as a symbol.
            println!("cargo:rustc-link-arg={}", resource.display());
        }
        Ok(status) => println!("cargo:warning=resource compiler failed with {status}"),
        Err(error) => println!("cargo:warning=cannot run {rc:?}: {error}"),
    }
}

/// Include directory of the newest SDK, used to find `winres.h`.
fn sdk_include_dir() -> Option<PathBuf> {
    sdk_roots().into_iter().find_map(|root| {
        let mut versions: Vec<String> = std::fs::read_dir(root.join("Include"))
            .ok()?
            .filter_map(|entry| entry.ok())
            .filter_map(|entry| {
                let name = entry.file_name().to_string_lossy().to_string();
                (name.starts_with("10.0.") && entry.path().is_dir()).then_some(name)
            })
            .collect();
        versions.sort();
        versions
            .into_iter()
            .rev()
            .map(|version| root.join("Include").join(version).join("um"))
            .find(|candidate| candidate.join("winres.h").is_file())
    })
}
