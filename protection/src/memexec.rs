#[cfg(target_os = "linux")]
pub fn exec_elf_from_memory(
    elf_bytes: &[u8],
    args: &[String],
    workdir: Option<&std::path::Path>,
) -> Result<std::process::ExitStatus, &'static str> {
    use std::{
        fs::File,
        io::Write,
        os::fd::{FromRawFd, RawFd},
        process::{Command, Stdio},
    };

    const MFD_ALLOW_SEALING: u32 = 0x0002;
    const F_ADD_SEALS: i32 = 1033;
    const F_SEAL_SEAL: i32 = 0x0001;
    const F_SEAL_SHRINK: i32 = 0x0002;
    const F_SEAL_GROW: i32 = 0x0004;
    const F_SEAL_WRITE: i32 = 0x0008;

    unsafe extern "C" {
        fn memfd_create(name: *const i8, flags: u32) -> i32;
        fn fcntl(fd: i32, cmd: i32, ...) -> i32;
    }

    if elf_bytes.len() < 4 || &elf_bytes[..4] != b"\x7fELF" {
        return Err("Not an ELF binary");
    }

    let name = c"";
    // SAFETY: valid NUL-terminated C string and standard Linux memfd_create flags.
    let raw_fd: RawFd = unsafe { memfd_create(name.as_ptr(), MFD_ALLOW_SEALING) };
    if raw_fd < 0 {
        return Err("Memory workspace failed");
    }

    // SAFETY: `raw_fd` is a newly created valid file descriptor owned by this function.
    let mut mem_file = unsafe { File::from_raw_fd(raw_fd) };
    mem_file
        .write_all(elf_bytes)
        .map_err(|_| "Memory write failed")?;

    // Seal the memfd so its contents cannot be modified after creation.
    // SAFETY: `raw_fd` is open and valid while `mem_file` is alive.
    let _ = unsafe {
        fcntl(
            raw_fd,
            F_ADD_SEALS,
            F_SEAL_WRITE | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL,
        )
    };

    let fd_path = format!("{}{raw_fd}", crate::obf!("/proc/self/fd/"));
    let mut cmd = Command::new(&fd_path);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    if let Some(dir) = workdir {
        cmd.current_dir(dir);
    }
    crate::process::harden_child(&mut cmd);

    let mut child = cmd.spawn().map_err(|_| "Launch failed")?;
    // Close our reference to the memfd immediately after spawn.
    drop(mem_file);

    child.wait().map_err(|_| "Launch failed")
}
