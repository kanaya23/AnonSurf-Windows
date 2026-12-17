use std::ffi::c_void;
use std::io::{BufRead, BufReader, Write};
use std::os::windows::io::FromRawHandle;
use std::sync::Arc;
use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE, LocalFree};
use windows_sys::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;
use windows_sys::Win32::Security::{
    GetTokenInformation, TokenUser, SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER,
};
use windows_sys::Win32::Storage::FileSystem::PIPE_ACCESS_DUPLEX;
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, PIPE_READMODE_BYTE, PIPE_TYPE_BYTE, PIPE_WAIT,
};

#[link(name = "kernel32")]
extern "system" {
    fn CreateNamedPipeW(
        lpName: *const u16,
        dwOpenMode: u32,
        dwPipeMode: u32,
        nMaxInstances: u32,
        nOutBufferSize: u32,
        nInBufferSize: u32,
        nDefaultTimeOut: u32,
        lpSecurityAttributes: *const SECURITY_ATTRIBUTES,
    ) -> windows_sys::Win32::Foundation::HANDLE;
}
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

const SDDL_REVISION_1: u32 = 1;

fn current_user_sid_string() -> Option<String> {
    let mut token = std::ptr::null_mut();
    let ok = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) };
    if ok == 0 || token.is_null() {
        return None;
    }
    let mut len: u32 = 0;
    unsafe {
        GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut len);
    }
    let mut buf = vec![0u8; len as usize + 64];
    let ok2 = unsafe {
        GetTokenInformation(token, TokenUser, buf.as_mut_ptr() as *mut _, len, &mut len)
    };
    unsafe { CloseHandle(token) };
    if ok2 == 0 {
        return None;
    }
    let user = unsafe { &*(buf.as_ptr() as *const TOKEN_USER) };
    let mut str_ptr: *mut u16 = std::ptr::null_mut();
    let conv = unsafe {
        windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW(
            user.User.Sid,
            &mut str_ptr,
        )
    };
    if conv == 0 || str_ptr.is_null() {
        return None;
    }
    let mut n = 0usize;
    unsafe {
        while *str_ptr.add(n) != 0 {
            n += 1;
        }
        let s = String::from_utf16_lossy(std::slice::from_raw_parts(str_ptr, n));
        LocalFree(str_ptr as *mut c_void);
        Some(s)
    }
}

pub fn create_secured_pipe(pipe_name: &str) -> Result<std::fs::File, String> {
    let sid = current_user_sid_string().unwrap_or_else(|| "IU".to_string());
    // Grant Full Access to SYSTEM and Built-in Admins, Read/Write to current user SID
    let sddl = format!("D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;{sid})");
    let sddl_w: Vec<u16> = sddl.encode_utf16().chain(std::iter::once(0)).collect();
    let mut sd: *mut c_void = std::ptr::null_mut();
    let sd_ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl_w.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            std::ptr::null_mut(),
        )
    };
    if sd_ok == 0 || sd.is_null() {
        return Err("Failed to build pipe security descriptor".into());
    }

    let mut sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd,
        bInheritHandle: 0,
    };

    let pipe_w: Vec<u16> = pipe_name.encode_utf16().chain(std::iter::once(0)).collect();
    let handle = unsafe {
        CreateNamedPipeW(
            pipe_w.as_ptr(),
            PIPE_ACCESS_DUPLEX,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
            1,
            65536,
            65536,
            0,
            &mut sa,
        )
    };
    unsafe {
        LocalFree(sd);
    }

    if handle == INVALID_HANDLE_VALUE || handle.is_null() {
        return Err(format!("CreateNamedPipeW failed for {pipe_name}"));
    }

    let connected = unsafe { ConnectNamedPipe(handle, std::ptr::null_mut()) };
    if connected == 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() != Some(535) /* ERROR_PIPE_CONNECTED */ {
            unsafe { CloseHandle(handle) };
            return Err(format!("ConnectNamedPipe failed: {err}"));
        }
    }

    Ok(unsafe { std::fs::File::from_raw_handle(handle as *mut c_void) })
}

pub fn serve_pipe_loop<F>(pipe_file: std::fs::File, mut handler: F)
where
    F: FnMut(&str) -> (String, bool),
{
    let writer = Arc::new(std::sync::Mutex::new(pipe_file.try_clone().expect("clone pipe")));
    let reader = BufReader::new(pipe_file);

    for line_res in reader.lines() {
        let Ok(line) = line_res else {
            break;
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let (reply_json, should_exit) = handler(trimmed);
        if let Ok(mut w) = writer.lock() {
            if writeln!(w, "{reply_json}").is_err() || w.flush().is_err() {
                break;
            }
        }
        if should_exit {
            break;
        }
    }
}
