use serde::Serialize;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use tauri::{AppHandle, Emitter};

#[derive(Clone, Serialize)]
struct PtyOutputPayload {
    id: u32,
    data: String,
}

#[cfg(unix)]
struct PtySession {
    master_fd: i32,
    child_pid: i32,
}

#[cfg(not(unix))]
struct PtySession;

pub struct PtyManager {
    next_id: AtomicU32,
    sessions: Arc<Mutex<HashMap<u32, PtySession>>>,
}

impl Default for PtyManager {
    fn default() -> Self {
        Self {
            next_id: AtomicU32::new(1),
            sessions: Arc::new(Mutex::new(HashMap::new())),
        }
    }
}

#[cfg(unix)]
impl PtyManager {
    pub fn spawn(&self, app: AppHandle, rows: u16, cols: u16) -> Result<u32, String> {
        use std::ffi::CString;
        use std::os::fd::FromRawFd;

        let mut master: libc::c_int = -1;
        let mut slave: libc::c_int = -1;
        let mut ws = libc::winsize {
            ws_row: rows.max(10),
            ws_col: cols.max(20),
            ws_xpixel: 0,
            ws_ypixel: 0,
        };

        let rc = unsafe {
            libc::openpty(
                &mut master,
                &mut slave,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut ws,
            )
        };
        if rc != 0 {
            return Err("openpty failed".into());
        }

        let pid = unsafe { libc::fork() };
        if pid < 0 {
            unsafe {
                libc::close(master);
                libc::close(slave);
            }
            return Err("fork failed".into());
        }

        if pid == 0 {
            // Child process
            unsafe {
                libc::close(master);
                libc::setsid();
                libc::ioctl(slave, libc::TIOCSCTTY as _, 0);
                libc::dup2(slave, 0);
                libc::dup2(slave, 1);
                libc::dup2(slave, 2);
                if slave > 2 {
                    libc::close(slave);
                }
                let term_key = CString::new("TERM").unwrap();
                let term_val = CString::new("xterm-256color").unwrap();
                libc::setenv(term_key.as_ptr(), term_val.as_ptr(), 1);
                let shell_path = std::env::var("SHELL").unwrap_or_else(|_| "/bin/bash".into());
                let shell_c = CString::new(shell_path.as_str())
                    .unwrap_or_else(|_| CString::new("/bin/bash").unwrap());
                let arg_i = CString::new("-i").unwrap();
                let argv = [shell_c.as_ptr(), arg_i.as_ptr(), std::ptr::null()];
                libc::execvp(shell_c.as_ptr(), argv.as_ptr());
                libc::_exit(127);
            }
        }

        unsafe {
            libc::close(slave);
        }

        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        self.sessions.lock().unwrap().insert(
            id,
            PtySession {
                master_fd: master,
                child_pid: pid,
            },
        );

        let reader_fd = unsafe { libc::dup(master) };
        let sessions_ref = Arc::clone(&self.sessions);
        std::thread::spawn(move || {
            use std::io::Read;
            let mut file = unsafe { std::fs::File::from_raw_fd(reader_fd) };
            let mut buf = [0u8; 4096];
            loop {
                match file.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        let data = String::from_utf8_lossy(&buf[..n]).to_string();
                        let _ = app.emit("pty-output", PtyOutputPayload { id, data });
                    }
                }
            }
            sessions_ref.lock().unwrap().remove(&id);
        });

        Ok(id)
    }

    pub fn write(&self, id: u32, data: &str) -> Result<(), String> {
        let fd = self
            .sessions
            .lock()
            .unwrap()
            .get(&id)
            .map(|s| s.master_fd)
            .ok_or_else(|| "Terminal session not found".to_string())?;
        let bytes = data.as_bytes();
        let written = unsafe { libc::write(fd, bytes.as_ptr().cast(), bytes.len()) };
        if written < 0 {
            return Err("Failed to write to PTY".into());
        }
        Ok(())
    }

    pub fn resize(&self, id: u32, rows: u16, cols: u16) -> Result<(), String> {
        let fd = self
            .sessions
            .lock()
            .unwrap()
            .get(&id)
            .map(|s| s.master_fd)
            .ok_or_else(|| "Terminal session not found".to_string())?;
        let ws = libc::winsize {
            ws_row: rows.max(5),
            ws_col: cols.max(10),
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        unsafe {
            libc::ioctl(fd, libc::TIOCSWINSZ as _, &ws);
        }
        Ok(())
    }

    pub fn close(&self, id: u32) {
        if let Some(session) = self.sessions.lock().unwrap().remove(&id) {
            unsafe {
                libc::kill(session.child_pid, libc::SIGHUP);
                libc::close(session.master_fd);
                let mut status: libc::c_int = 0;
                libc::waitpid(session.child_pid, &mut status, libc::WNOHANG);
            }
        }
    }
}

#[cfg(not(unix))]
impl PtyManager {
    pub fn spawn(&self, _app: AppHandle, _rows: u16, _cols: u16) -> Result<u32, String> {
        Err("PTY requires a Unix host".into())
    }
    pub fn write(&self, _id: u32, _data: &str) -> Result<(), String> {
        Ok(())
    }
    pub fn resize(&self, _id: u32, _rows: u16, _cols: u16) -> Result<(), String> {
        Ok(())
    }
    pub fn close(&self, _id: u32) {}
}
