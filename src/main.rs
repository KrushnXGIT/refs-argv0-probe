//! Prints the name this process was started as, by every Windows API that reports it.
//!
//! Hardlinked multicall binaries (clang, lld, busybox, uutils coreutils) pick what
//! to do from that name. On ReFS, a hardlinked program was reported to see the
//! alphabetically first link name instead of the one it was started as
//! (msys2/MINGW-packages#34098). Run this program through hardlinks with
//! different names to see which of these sources change.

#[cfg(windows)]
mod win {
    use std::ffi::c_void;

    #[link(name = "kernel32")]
    extern "system" {
        fn GetCommandLineW() -> *const u16;
        fn GetModuleFileNameW(module: *mut c_void, buf: *mut u16, len: u32) -> u32;
        fn GetCurrentProcess() -> *mut c_void;
        fn QueryFullProcessImageNameW(process: *mut c_void, flags: u32, buf: *mut u16, len: *mut u32) -> i32;
    }

    #[link(name = "ntdll")]
    extern "system" {
        fn NtQueryInformationProcess(process: *mut c_void, class: u32, buf: *mut c_void, len: u32, ret: *mut u32) -> i32;
    }

    #[repr(C)]
    struct UnicodeString {
        length: u16,
        maximum_length: u16,
        buffer: *const u16,
    }

    fn from_wide(ptr: *const u16, len: usize) -> String {
        if ptr.is_null() {
            return "(null)".into();
        }
        String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(ptr, len) })
    }

    fn unicode_string(s: &UnicodeString) -> String {
        from_wide(s.buffer, s.length as usize / 2)
    }

    pub fn command_line() -> String {
        let p = unsafe { GetCommandLineW() };
        let mut n = 0;
        while unsafe { *p.add(n) } != 0 {
            n += 1;
        }
        from_wide(p, n)
    }

    pub fn module_file_name() -> String {
        let mut buf = vec![0u16; 32768];
        let n = unsafe { GetModuleFileNameW(std::ptr::null_mut(), buf.as_mut_ptr(), buf.len() as u32) };
        from_wide(buf.as_ptr(), n as usize)
    }

    pub fn full_process_image_name(native: bool) -> String {
        let mut buf = vec![0u16; 32768];
        let mut len = buf.len() as u32;
        let flags = if native { 1 } else { 0 }; // PROCESS_NAME_NATIVE
        if unsafe { QueryFullProcessImageNameW(GetCurrentProcess(), flags, buf.as_mut_ptr(), &mut len) } == 0 {
            return "(failed)".into();
        }
        from_wide(buf.as_ptr(), len as usize)
    }

    /// ProcessImageFileName (27, NT path) or ProcessImageFileNameWin32 (43).
    pub fn image_file_name(class: u32) -> String {
        let mut buf = vec![0u8; 65536];
        let mut ret = 0u32;
        let status = unsafe {
            NtQueryInformationProcess(GetCurrentProcess(), class, buf.as_mut_ptr().cast(), buf.len() as u32, &mut ret)
        };
        if status != 0 {
            return format!("(NTSTATUS {status:#x})");
        }
        unicode_string(unsafe { &*(buf.as_ptr() as *const UnicodeString) })
    }

    /// ImagePathName and CommandLine from this process's RTL_USER_PROCESS_PARAMETERS,
    /// set by whoever created the process.
    #[cfg(target_arch = "x86_64")]
    pub fn peb_parameters() -> (String, String) {
        let peb: *const u8;
        unsafe { std::arch::asm!("mov {}, gs:[0x60]", out(reg) peb) };
        let params = unsafe { *(peb.add(0x20) as *const *const u8) };
        let image = unsafe { &*(params.add(0x60) as *const UnicodeString) };
        let command = unsafe { &*(params.add(0x70) as *const UnicodeString) };
        (unicode_string(image), unicode_string(command))
    }
}

fn main() {
    let argv0 = std::env::args_os().next().map(|a| a.to_string_lossy().into_owned()).unwrap_or_default();
    println!("argv[0]                      : {argv0}");
    #[cfg(windows)]
    {
        println!("GetCommandLineW              : {}", win::command_line());
        println!("GetModuleFileNameW           : {}", win::module_file_name());
        println!("QueryFullProcessImageNameW   : {}", win::full_process_image_name(false));
        println!("QueryFullProcessImageNameW nt: {}", win::full_process_image_name(true));
        println!("ProcessImageFileName (27)    : {}", win::image_file_name(27));
        println!("ProcessImageFileNameWin32(43): {}", win::image_file_name(43));
        #[cfg(target_arch = "x86_64")]
        {
            let (image, command) = win::peb_parameters();
            println!("PEB ImagePathName            : {image}");
            println!("PEB CommandLine              : {command}");
        }
    }
    match std::env::current_exe().and_then(std::fs::canonicalize) {
        Ok(p) => println!("GetFinalPathNameByHandleW    : {}", p.display()),
        Err(e) => println!("GetFinalPathNameByHandleW    : ({e})"),
    }
}
