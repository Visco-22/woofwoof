#![windows_subsystem = "windows"]

use std::collections::{HashMap, HashSet};
use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;
use sysinfo::{PidExt, ProcessExt, System, SystemExt};
use winapi::shared::minwindef::FALSE;
use winapi::um::handleapi::CloseHandle;
use winapi::um::processthreadsapi::{OpenProcess, TerminateProcess};
use winapi::um::winnt::PROCESS_TERMINATE;

// --- Blocked apps ---
// Format: (exe_name_lowercase, popup_title, popup_message)

const BLOCKED: &[(&str, &str, &str)] = &[
    (
        "taskmgr.exe",
        "WOOF WOOF WOOF",
        "BORK BORK BORK BORK\n\
         ARF ARF ARF!",
    ),
    (
        "mmc.exe",
        "BORK?",
        "WOOF WOOF\n\
         BORK BORK BORK",
    ),
    (
        "regedit.exe",
        "AWOOOOOOOO",
        "GRRRR ARF ARF ARF\n\
         AWOOOOOOOOOO",
    ),
    (
        "msconfig.exe",
        "ARF ARF ARF",
        "WOOF WOOF WOOF\n\
         ARF ARF!",
    ),
    (
        "resmon.exe",
        "RUFF RUFF RUFF",
        "ARF ARF ARF ARF\n\
         RUFF RUFF RUFF",
    ),
    (
        "perfmon.exe",
        "BORK BORK BORK",
        "WOOF?\n\
         BORK BORK",
    ),
    (
        "msinfo32.exe",
        "GRRRRRR",
        "ARF ARF\n\
         GRRRRRR ARF",
    ),
    (
        "eventvwr.exe",
        "YIPE YIPE YIPE",
        "ARF!\n\
         YIPE YIPE YIPE YIPE",
    ),
    (
        "dxdiag.exe",
        "AWOOOO AWOOOO",
        "WOOF WOOF WOOF\n\
         AWOOOOOOOOOO",
    ),
    (
        "procexp.exe",
        "BORK BORK",
        "RUFF RUFF RUFF\n\
         BORK!",
    ),
    (
        "procexp64.exe",
        "ARF ARF ARF ARF",
        "WOOF WOOF\n\
         ARF ARF ARF ARF",
    ),
    (
        "procmon.exe",
        "GRRRR WOOF",
        "ARF?\n\
         GRRRR WOOF WOOF",
    ),
    (
        "procmon64.exe",
        "RUFF RUFF",
        "WOOF WOOF BORK\n\
         RUFF RUFF",
    ),
    (
        "autoruns.exe",
        "BORK BORK BORK BORK",
        "ARF ARF ARF\n\
         BORK BORK BORK BORK",
    ),
];

// --- Allowed apps ---

const WHITELIST: &[&str] = &[
    "windowsterminal.exe",
    "wt.exe",
    "powershell.exe",
    "powershell_ise.exe",
    "pwsh.exe",
    "cmd.exe",
    "explorer.exe",
    "distraction-blocker.exe",
    "woofwoof.exe",
];

fn to_wide(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(Some(0u16)).collect()
}

/// Kills a process by PID
fn kill_pid(pid: u32) {
    unsafe {
        let handle = OpenProcess(PROCESS_TERMINATE, FALSE, pid);
        if !handle.is_null() {
            TerminateProcess(handle, 1);
            CloseHandle(handle);
        }
    }
}

/// Shows a topmost `MessageBox`, then kills all processes under the name
/// Tracking by name to ensure only one popup
fn intercept(name: &'static str, title: &'static str, message: &'static str, shown: Arc<Mutex<HashSet<&'static str>>>) {
    thread::spawn(move || {
        // Kill immediately — don't wait for the popup to be dismissed.
        let mut sys = System::new();
        sys.refresh_processes();
        for (pid, process) in sys.processes() {
            if process.name().to_lowercase() == name {
                kill_pid(pid.as_u32());
            }
        }

        let wide_msg = to_wide(message);
        let wide_title = to_wide(title);

        unsafe {
            use winapi::um::winuser::{
                MessageBoxW, MB_ICONWARNING, MB_OK, MB_SETFOREGROUND, MB_TOPMOST,
            };
            MessageBoxW(
                std::ptr::null_mut(),
                wide_msg.as_ptr(),
                wide_title.as_ptr(),
                MB_OK | MB_ICONWARNING | MB_TOPMOST | MB_SETFOREGROUND,
            );
        }

        // Re-kill in case the user relaunched before clicking OK.
        let mut sys = System::new();
        sys.refresh_processes();
        for (pid, process) in sys.processes() {
            if process.name().to_lowercase() == name {
                kill_pid(pid.as_u32());
            }
        }

        // Release the name so future launches get caught again.
        shown.lock().unwrap().remove(name);
    });
}

fn main() {

    let whitelist: HashSet<&str> = WHITELIST.iter().copied().collect();

    let blocked: HashMap<&str, (&str, &str)> = BLOCKED
        .iter()
        .map(|&(name, title, msg)| (name, (title, msg)))
        .collect();

    // Track app names that currently have a popup showing.
    let shown: Arc<Mutex<HashSet<&'static str>>> = Arc::new(Mutex::new(HashSet::new()));

    // Pre-compute the set of name lengths that could ever match a blocked or whitelisted app.
    // Used to skip the to_lowercase() allocation for the ~95% of processes that can't match.
    let relevant_lengths: HashSet<usize> = whitelist.iter()
        .chain(blocked.keys())
        .map(|s| s.len())
        .collect();

    // Only loads the process list
    let mut sys = System::new();
    sys.refresh_processes();

    loop {
        for process in sys.processes().values() {
            let raw_name = process.name();

            // Fast path: if the name length doesn't match any blocked/whitelisted app,
            // skip without allocating a String for the lowercase conversion.
            if !relevant_lengths.contains(&raw_name.len()) {
                continue;
            }

            let name = raw_name.to_lowercase();

            if whitelist.contains(name.as_str()) {
                continue;
            }

            // O(1) lookup — recovers the &'static str key alongside title+message.
            let Some((&name_static, &(title, message))) = blocked.get_key_value(name.as_str()) else {
                continue;
            };

            // insert() returns false if this app is already being blocked
            if !shown.lock().unwrap().insert(name_static) {
                continue;
            }

            intercept(name_static, title, message, Arc::clone(&shown));
        }

        // Purge app names whose processes have all gone away without the blocker being clicked
        // (e.g. the user closed the app before clicking OK).
        {
            let mut seen = shown.lock().unwrap();
            seen.retain(|&name| {
                sys.processes().values().any(|p| {
                    p.name().len() == name.len() && p.name().to_lowercase() == name
                })
            });
        }

        thread::sleep(Duration::from_millis(500));

        sys.refresh_processes();
    }
}