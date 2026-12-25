use std::process::Command;

#[cfg(all(target_os = "linux", not(debug_assertions)))]
mod linux {
    const PR_SET_DUMPABLE: i32 = 4;
    const RLIMIT_CORE: i32 = 4;

    #[repr(C)]
    struct RLimit {
        rlim_cur: u64,
        rlim_max: u64,
    }

    unsafe extern "C" {
        fn prctl(option: i32, ...) -> i32;
        fn setrlimit(resource: i32, rlim: *const RLimit) -> i32;
    }

    pub fn disable_dumpable_and_core() {
        // SAFETY: PR_SET_DUMPABLE with arg 0 is a standard Linux prctl call.
        unsafe {
            let _ = prctl(PR_SET_DUMPABLE, 0usize, 0usize, 0usize, 0usize);
            let zero = RLimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            let _ = setrlimit(RLIMIT_CORE, &raw const zero);
        }
    }

    pub fn detect_debugger() -> bool {
        for var in [
            crate::obf!("LD_PRELOAD"),
            crate::obf!("LD_AUDIT"),
            crate::obf!("LD_DEBUG"),
        ] {
            if std::env::var_os(&var).is_some() {
                return true;
            }
        }
        let status_path = crate::obf!("/proc/self/status");
        let tracer_key = crate::obf!("TracerPid:");
        if std::fs::read_to_string(status_path)
            .ok()
            .and_then(|txt| {
                txt.lines()
                    .find_map(|l| l.strip_prefix(&tracer_key))
                    .and_then(|v| v.trim().parse::<u32>().ok())
            })
            .is_some_and(|pid| pid != 0)
        {
            return true;
        }
        // Check loaded mappings for common dynamic instrumentation agents.
        let maps_path = crate::obf!("/proc/self/maps");
        let needle_frida = crate::obf!("frida-agent");
        let needle_gdb = crate::obf!("libinproctrace");
        if let Ok(maps) = std::fs::read_to_string(maps_path)
            && (maps.contains(&needle_frida) || maps.contains(&needle_gdb))
        {
            return true;
        }
        false
    }
}

#[cfg(all(target_os = "windows", not(debug_assertions)))]
mod windows {
    use std::ffi::c_void;

    const SEM_FAILCRITICALERRORS: u32 = 0x0001;
    const SEM_NOGPFAULTERRORBOX: u32 = 0x0002;
    const THREAD_HIDE_FROM_DEBUGGER: u32 = 0x11;
    const PROCESS_DEBUG_PORT: u32 = 7;
    const PROCESS_DEBUG_FLAGS: u32 = 31;
    const CONTEXT_DEBUG_REGISTERS_AMD64: u32 = 0x0010_0010;

    #[repr(C, align(16))]
    struct Context64 {
        p1_home: u64,
        p2_home: u64,
        p3_home: u64,
        p4_home: u64,
        p5_home: u64,
        p6_home: u64,
        context_flags: u32,
        mx_csr: u32,
        seg_cs: u16,
        seg_ds: u16,
        seg_es: u16,
        seg_fs: u16,
        seg_gs: u16,
        seg_ss: u16,
        eflags: u32,
        dr0: u64,
        dr1: u64,
        dr2: u64,
        dr3: u64,
        dr6: u64,
        dr7: u64,
        _rest: [u8; 1120],
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn IsDebuggerPresent() -> i32;
        fn CheckRemoteDebuggerPresent(h_process: *mut c_void, present: *mut i32) -> i32;
        fn GetCurrentProcess() -> *mut c_void;
        fn GetCurrentThread() -> *mut c_void;
        fn GetThreadContext(h_thread: *mut c_void, ctx: *mut Context64) -> i32;
        fn SetErrorMode(mode: u32) -> u32;
        fn QueryPerformanceCounter(counter: *mut i64) -> i32;
        fn QueryPerformanceFrequency(freq: *mut i64) -> i32;
    }

    #[link(name = "ntdll")]
    unsafe extern "system" {
        fn NtSetInformationThread(
            thread_handle: *mut c_void,
            thread_info_class: u32,
            thread_info: *const c_void,
            thread_info_length: u32,
        ) -> i32;
        fn NtQueryInformationProcess(
            process_handle: *mut c_void,
            process_info_class: u32,
            process_info: *mut c_void,
            process_info_length: u32,
            return_length: *mut u32,
        ) -> i32;
    }

    pub fn harden() {
        // SAFETY: Standard Win32/NT hardening calls for current process/thread.
        unsafe {
            let _ = SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX);
            let _ = NtSetInformationThread(
                GetCurrentThread(),
                THREAD_HIDE_FROM_DEBUGGER,
                std::ptr::null(),
                0,
            );
        }
    }

    pub fn detect_debugger() -> bool {
        // SAFETY: All pointers are valid stack locals with exact sizes expected by Win32/NT APIs.
        unsafe {
            if IsDebuggerPresent() != 0 {
                return true;
            }
            let proc = GetCurrentProcess();
            let mut remote: i32 = 0;
            if CheckRemoteDebuggerPresent(proc, &raw mut remote) != 0 && remote != 0 {
                return true;
            }
            let mut debug_port: usize = 0;
            let mut ret_len: u32 = 0;
            if NtQueryInformationProcess(
                proc,
                PROCESS_DEBUG_PORT,
                (&raw mut debug_port).cast::<c_void>(),
                std::mem::size_of::<usize>() as u32,
                &raw mut ret_len,
            ) == 0
                && debug_port != 0
            {
                return true;
            }
            let mut debug_flags: u32 = 1;
            if NtQueryInformationProcess(
                proc,
                PROCESS_DEBUG_FLAGS,
                (&raw mut debug_flags).cast::<c_void>(),
                std::mem::size_of::<u32>() as u32,
                &raw mut ret_len,
            ) == 0
                && debug_flags == 0
            {
                return true;
            }
            #[cfg(target_arch = "x86_64")]
            {
                let mut ctx: Context64 = std::mem::zeroed();
                ctx.context_flags = CONTEXT_DEBUG_REGISTERS_AMD64;
                if GetThreadContext(GetCurrentThread(), &raw mut ctx) != 0
                    && (ctx.dr0 != 0 || ctx.dr1 != 0 || ctx.dr2 != 0 || ctx.dr3 != 0)
                {
                    return true;
                }
            }
            // Coarse single-stepping timing check (> 500ms for a tiny arithmetic loop).
            let (mut freq, mut t0, mut t1) = (0i64, 0i64, 0i64);
            if QueryPerformanceFrequency(&raw mut freq) != 0
                && freq > 0
                && QueryPerformanceCounter(&raw mut t0) != 0
            {
                let mut acc = 0u64;
                for i in 0u64..1024 {
                    acc = acc.wrapping_add(std::hint::black_box(i));
                }
                std::hint::black_box(acc);
                if QueryPerformanceCounter(&raw mut t1) != 0 && t1 > t0 {
                    let elapsed_ms = ((t1 - t0) as i128 * 1000) / (freq as i128);
                    if elapsed_ms > 500 {
                        return true;
                    }
                }
            }
            false
        }
    }
}

/// Apply OS-level anti-dump and anti-debug hardening to the current process.
pub fn harden_process() {
    #[cfg(all(target_os = "linux", not(debug_assertions)))]
    linux::disable_dumpable_and_core();

    #[cfg(all(target_os = "windows", not(debug_assertions)))]
    windows::harden();
}

/// Configure a child `Command` with platform hardening flags.
pub fn harden_child(cmd: &mut Command) {
    #[cfg(all(target_os = "linux", not(debug_assertions)))]
    {
        use std::os::unix::process::CommandExt;
        // SAFETY: `prctl` and `setrlimit` are async-signal-safe syscalls.
        unsafe {
            cmd.pre_exec(|| {
                linux::disable_dumpable_and_core();
                Ok(())
            });
        }
    }
    #[cfg(all(target_os = "windows", not(debug_assertions)))]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    #[cfg(debug_assertions)]
    let _ = cmd;
}

pub fn debugger_present() -> bool {
    #[cfg(all(target_os = "linux", not(debug_assertions)))]
    {
        linux::detect_debugger()
    }
    #[cfg(all(target_os = "windows", not(debug_assertions)))]
    {
        windows::detect_debugger()
    }
    #[cfg(debug_assertions)]
    {
        false
    }
}
