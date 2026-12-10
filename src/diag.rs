use crate::api::{api_host, http_tls_request, TlsRequest};
use std::collections::VecDeque;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const RING_CAP_BYTES: usize = 512 * 1024;
pub const MAX_BODY_BYTES: usize = 1024 * 1024;
const MAX_LINE_BYTES: usize = 8 * 1024;
const MAX_NOTE_BYTES: usize = 4 * 1024;
const MAX_LABEL_BYTES: usize = 64;
const MAX_ERROR_ECHO: usize = 200;
const DIAGNOSTICS_PATH: &str = "/api/diagnostics";
const UPLOAD_TIMEOUT: Duration = Duration::from_secs(30);

const KEY_LABELS: [&str; 2] = ["private", "secret"];
const KEY_LABEL_WINDOW: usize = 64;
const KEY_BYTES: usize = 32;
const KEY_CHARS: std::ops::RangeInclusive<usize> = 43..=44;
const SECRET_PREFIXES: [&str; 2] = ["ngj_", "nex_"];
const MIN_SECRET_TAIL: usize = 8;
const JWT_PREFIX: &[u8] = b"eyJ";
const MIN_JWT_LEN: usize = 20;
const BEARER: &str = "Bearer";
const REDACTED: &str = "[redacted]";
const REDACTED_JWT: &str = "[redacted-jwt]";
const REDACTED_KEY: &str = "[redacted-key]";

const NO_CREDENTIAL: &str = "this device is not signed in and has not joined a project";
const REJECTED: &str = "the server did not accept this device's credentials; sign in again";
const TOO_LARGE: &str = "the logs were too large for the server";
const TOO_MANY: &str = "too many reports from this device; try again later";
const NO_REPORT_ID: &str = "the server answered without a report id";

pub struct LogRing {
    lines: VecDeque<String>,
    bytes: usize,
    cap: usize,
}

impl LogRing {
    pub fn new(cap: usize) -> Self {
        Self { lines: VecDeque::new(), bytes: 0, cap }
    }

    pub fn push(&mut self, line: &str) {
        let line = clip(line, MAX_LINE_BYTES.min(self.cap.saturating_sub(1)));
        let cost = line.len() + 1;
        while self.bytes + cost > self.cap {
            match self.lines.pop_front() {
                Some(old) => self.bytes -= old.len() + 1,
                None => return,
            }
        }
        self.lines.push_back(line.to_owned());
        self.bytes += cost;
    }

    pub fn text(&self) -> String {
        let mut out = String::with_capacity(self.bytes);
        for line in &self.lines {
            out.push_str(line);
            out.push('\n');
        }
        out
    }
}

fn ring() -> &'static Mutex<LogRing> {
    static RING: OnceLock<Mutex<LogRing>> = OnceLock::new();
    RING.get_or_init(|| Mutex::new(LogRing::new(RING_CAP_BYTES)))
}

pub fn record(line: &str) {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or_default();
    let stamped = format!("{} {}", timestamp(millis), line);
    if let Ok(mut ring) = ring().lock() {
        ring.push(&stamped);
    }
}

pub fn core_log() -> String {
    ring().lock().map(|ring| ring.text()).unwrap_or_default()
}

pub fn timestamp(unix_millis: u64) -> String {
    let secs = unix_millis / 1000;
    let days = (secs / 86_400) as i64;
    let of_day = secs % 86_400;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z",
        year,
        month,
        day,
        of_day / 3600,
        of_day % 3600 / 60,
        of_day % 60,
        unix_millis % 1000
    )
}

fn clip(text: &str, max: usize) -> &str {
    if text.len() <= max {
        return text;
    }
    let mut end = max;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

fn word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'+' | b'/')
}

fn run_end(bytes: &[u8], from: usize, keep: impl Fn(u8) -> bool) -> usize {
    bytes[from..].iter().position(|b| !keep(*b)).map_or(bytes.len(), |n| from + n)
}

fn jwt_at(bytes: &[u8], i: usize) -> Option<(usize, String)> {
    if !bytes[i..].starts_with(JWT_PREFIX) {
        return None;
    }
    let end = run_end(bytes, i, |b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'));
    (end - i >= MIN_JWT_LEN && bytes[i..end].contains(&b'.')).then(|| (end, REDACTED_JWT.to_owned()))
}

fn prefixed_at(bytes: &[u8], i: usize) -> Option<(usize, String)> {
    SECRET_PREFIXES.iter().find_map(|prefix| {
        if !bytes[i..].starts_with(prefix.as_bytes()) {
            return None;
        }
        let tail = i + prefix.len();
        let end = run_end(bytes, tail, |b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'));
        (end - tail >= MIN_SECRET_TAIL).then(|| (end, format!("{}{}", prefix, REDACTED)))
    })
}

fn bearer_at(bytes: &[u8], i: usize) -> Option<(usize, String)> {
    let word = i + BEARER.len();
    if bytes.len() <= word || !bytes[i..word].eq_ignore_ascii_case(BEARER.as_bytes()) {
        return None;
    }
    let start = run_end(bytes, word, |b| b == b' ' || b == b'\t');
    if start == word {
        return None;
    }
    let end = run_end(bytes, start, |b| !b.is_ascii_whitespace() && !matches!(b, b'"' | b'\'' | b','));
    (end > start).then(|| (end, format!("{} {}", BEARER, REDACTED)))
}

fn labelled(bytes: &[u8], i: usize) -> bool {
    let window = &bytes[i.saturating_sub(KEY_LABEL_WINDOW)..i];
    let line = window.iter().rposition(|b| *b == b'\n').map_or(window, |n| &window[n + 1..]);
    let lowered = line.to_ascii_lowercase();
    KEY_LABELS
        .iter()
        .any(|label| lowered.windows(label.len()).any(|w| w == label.as_bytes()))
}

fn key_at(bytes: &[u8], i: usize) -> Option<(usize, String)> {
    use base64::Engine;
    let body_end = run_end(bytes, i, |b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/');
    let end = (body_end..bytes.len().min(body_end + 2))
        .take_while(|n| bytes[*n] == b'=')
        .last()
        .map_or(body_end, |n| n + 1);
    if (end < bytes.len() && word_byte(bytes[end])) || !KEY_CHARS.contains(&(end - i)) {
        return None;
    }
    let decoded = base64::engine::general_purpose::STANDARD_NO_PAD.decode(&bytes[i..body_end]).ok()?;
    (decoded.len() == KEY_BYTES && labelled(bytes, i)).then(|| (end, REDACTED_KEY.to_owned()))
}

fn secret_at(bytes: &[u8], i: usize) -> Option<(usize, String)> {
    jwt_at(bytes, i)
        .or_else(|| prefixed_at(bytes, i))
        .or_else(|| bearer_at(bytes, i))
        .or_else(|| key_at(bytes, i))
}

pub fn redact(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut copied = 0;
    let mut i = 0;
    while i < bytes.len() {
        let starts_word = word_byte(bytes[i]) && (i == 0 || !word_byte(bytes[i - 1]));
        if let Some((end, replacement)) = starts_word.then(|| secret_at(bytes, i)).flatten() {
            out.push_str(&text[copied..i]);
            out.push_str(&replacement);
            copied = end;
            i = end;
        } else {
            i += 1;
        }
    }
    out.push_str(&text[copied..]);
    out
}

pub fn keep_newest(text: &str, budget: usize) -> &str {
    if text.len() <= budget {
        return text;
    }
    let bytes = text.as_bytes();
    let earliest = text.len() - budget;
    if earliest > 0 && bytes[earliest - 1] == b'\n' {
        return &text[earliest..];
    }
    match bytes[earliest..].iter().position(|b| *b == b'\n') {
        Some(n) => &text[earliest + n + 1..],
        None => "",
    }
}

fn body_json(platform: &str, app_version: &str, note: &str, core_log: &str, app_log: &str) -> String {
    serde_json::json!({
        "platform": platform,
        "app_version": app_version,
        "core_version": env!("CARGO_PKG_VERSION"),
        "note": note,
        "core_log": core_log,
        "app_log": app_log,
    })
    .to_string()
}

pub fn report_body(platform: &str, app_version: &str, note: &str, core_log: &str, app_log: &str) -> String {
    let platform = clip(platform, MAX_LABEL_BYTES);
    let app_version = clip(app_version, MAX_LABEL_BYTES);
    let note = redact(clip(note, MAX_NOTE_BYTES));
    let core = redact(core_log);
    let app = redact(app_log);
    let mut budget = MAX_BODY_BYTES.saturating_sub(body_json(platform, app_version, &note, "", "").len());
    loop {
        let app_kept = keep_newest(&app, budget.saturating_sub(core.len().min(budget / 2)));
        let core_kept = keep_newest(&core, budget - app_kept.len());
        let body = body_json(platform, app_version, &note, core_kept, app_kept);
        if body.len() < MAX_BODY_BYTES || budget == 0 {
            return body;
        }
        budget = budget.saturating_sub(body.len() + 1 - MAX_BODY_BYTES);
    }
}

pub fn report_id(status: u16, reply: &str) -> Result<String, String> {
    match status {
        200 | 201 => serde_json::from_str::<serde_json::Value>(reply)
            .ok()
            .and_then(|v| v["id"].as_str().map(str::to_owned))
            .filter(|id| !id.is_empty())
            .ok_or_else(|| format!("{}: {}", NO_REPORT_ID, clip(reply, MAX_ERROR_ECHO))),
        401 | 403 => Err(REJECTED.to_owned()),
        413 => Err(TOO_LARGE.to_owned()),
        429 => Err(TOO_MANY.to_owned()),
        _ => Err(format!("upload failed: HTTP {} — {}", status, clip(reply, MAX_ERROR_ECHO))),
    }
}

fn credential() -> Option<String> {
    crate::meshapi::load_identity()
        .map(|identity| identity.token.trim().to_owned())
        .filter(|token| !token.is_empty())
        .or_else(crate::api::load_account_token)
}

pub fn upload(platform: &str, app_version: &str, note: &str, app_log: &str) -> Result<String, String> {
    let token = credential().ok_or_else(|| NO_CREDENTIAL.to_owned())?;
    let body = report_body(platform, app_version, note, &core_log(), app_log);
    let (status, reply) = http_tls_request(
        &api_host(),
        TlsRequest {
            method: "POST",
            path: DIAGNOSTICS_PATH,
            body: Some(&body),
            auth: Some(&token),
            read_timeout: UPLOAD_TIMEOUT,
        },
    )?;
    report_id(status, &reply)
}

pub fn install_capture() {
    #[cfg(unix)]
    {
        static INSTALLED: std::sync::Once = std::sync::Once::new();
        INSTALLED.call_once(capture::start);
    }
}

#[cfg(unix)]
mod capture {
    use std::io::{BufRead, BufReader};
    use std::os::unix::io::FromRawFd;
    use std::sync::{Condvar, Mutex, OnceLock};
    use std::time::Duration;

    const FLUSH_GRACE: Duration = Duration::from_millis(300);
    #[cfg(target_os = "android")]
    const LOGCAT_TAG: &std::ffi::CStr = c"NexGuardCore";
    #[cfg(target_os = "android")]
    const LOGCAT_INFO: libc::c_int = 4;

    #[cfg(target_os = "android")]
    #[link(name = "log")]
    extern "C" {
        fn __android_log_write(prio: libc::c_int, tag: *const libc::c_char, text: *const libc::c_char) -> libc::c_int;
    }

    struct Passthrough {
        original: libc::c_int,
        drained: Mutex<bool>,
        done: Condvar,
    }

    static PASSTHROUGH: OnceLock<Passthrough> = OnceLock::new();

    pub fn start() {
        let mut ends = [0 as libc::c_int; 2];
        if unsafe { libc::pipe(ends.as_mut_ptr()) } != 0 {
            return;
        }
        let [read_end, write_end] = ends;
        let original = unsafe { libc::dup(libc::STDERR_FILENO) };
        if original < 0 || unsafe { libc::dup2(write_end, libc::STDERR_FILENO) } < 0 {
            unsafe {
                libc::close(read_end);
                libc::close(write_end);
                if original >= 0 {
                    libc::close(original);
                }
            }
            return;
        }
        unsafe {
            libc::close(write_end);
            libc::fcntl(read_end, libc::F_SETFD, libc::FD_CLOEXEC);
            libc::fcntl(original, libc::F_SETFD, libc::FD_CLOEXEC);
        }
        PASSTHROUGH.get_or_init(|| Passthrough { original, drained: Mutex::new(false), done: Condvar::new() });
        let reader = std::thread::Builder::new()
            .name("diag-capture".into())
            .spawn(move || drain(read_end));
        if reader.is_err() {
            unsafe {
                libc::dup2(original, libc::STDERR_FILENO);
                libc::close(read_end);
            }
            return;
        }
        unsafe {
            libc::atexit(flush_at_exit);
        }
    }

    fn drain(read_end: libc::c_int) {
        let mut reader = BufReader::new(unsafe { std::fs::File::from_raw_fd(read_end) });
        let mut buf = Vec::new();
        loop {
            buf.clear();
            match reader.read_until(b'\n', &mut buf) {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
            let text = String::from_utf8_lossy(&buf);
            let line = text.trim_end_matches(['\n', '\r']);
            forward(line);
            super::record(line);
        }
        if let Some(pass) = PASSTHROUGH.get() {
            if let Ok(mut drained) = pass.drained.lock() {
                *drained = true;
            }
            pass.done.notify_all();
        }
    }

    #[cfg(not(target_os = "android"))]
    fn forward(line: &str) {
        use std::io::Write;
        let Some(pass) = PASSTHROUGH.get() else { return };
        let mut out = std::mem::ManuallyDrop::new(unsafe { std::fs::File::from_raw_fd(pass.original) });
        let _ = writeln!(out, "{}", line);
    }

    #[cfg(target_os = "android")]
    fn forward(line: &str) {
        let Ok(text) = std::ffi::CString::new(line.replace('\0', "")) else { return };
        unsafe {
            __android_log_write(LOGCAT_INFO, LOGCAT_TAG.as_ptr(), text.as_ptr());
        }
    }

    extern "C" fn flush_at_exit() {
        let Some(pass) = PASSTHROUGH.get() else { return };
        unsafe {
            libc::dup2(pass.original, libc::STDERR_FILENO);
        }
        if let Ok(drained) = pass.drained.lock() {
            let _ = pass.done.wait_timeout_while(drained, FLUSH_GRACE, |done| !*done);
        }
    }
}
