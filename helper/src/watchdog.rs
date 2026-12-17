use windows_sys::Win32::Foundation::{CloseHandle, WAIT_OBJECT_0};
use windows_sys::Win32::System::Threading::{OpenProcess, WaitForSingleObject};

const SYNCHRONIZE: u32 = 0x0010_0000;

pub fn is_pid_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    let handle = unsafe { OpenProcess(SYNCHRONIZE, 0, pid) };
    if handle.is_null() {
        return false;
    }
    let status = unsafe { WaitForSingleObject(handle, 0) };
    unsafe { CloseHandle(handle) };
    status != WAIT_OBJECT_0
}

pub fn spawn_parent_watchdog<F: FnOnce() + Send + 'static>(parent_pid: u32, on_exit: F) {
    if parent_pid == 0 {
        return;
    }
    std::thread::spawn(move || {
        let handle = unsafe { OpenProcess(SYNCHRONIZE, 0, parent_pid) };
        if handle.is_null() {
            on_exit();
            return;
        }
        unsafe {
            let _ = WaitForSingleObject(handle, u32::MAX);
            CloseHandle(handle);
        }
        on_exit();
    });
}

pub fn spawn_deadman_timer<F: FnOnce() + Send + 'static>(seconds: u64, on_expire: F) {
    if seconds == 0 {
        return;
    }
    std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_secs(seconds));
        on_expire();
    });
}
