//! Only identity fields and fixed labels cross the logging boundary.
use serde_json::json;
use std::{io::Write, os::unix::net::UnixDatagram, time::Instant};

pub struct Audit<'a> {
    pub user: &'a str,
    pub service: &'a str,
    pub rhost: &'a str,
    pub started: Instant,
    pub mode: &'static str,
    pub reason: &'static str,
    pub pam: bool,
}

impl Audit<'_> {
    pub fn log(&self, event: &'static str, outcome: Option<&'static str>) {
        let bounded = |s: &str| s.chars().take(255).collect::<String>();
        let line = json!({
            "helper":"rust", "event":event, "user":bounded(self.user),
            "service":bounded(self.service), "rhost":bounded(self.rhost),
            "mode":self.mode, "outcome":outcome, "reason":self.reason,
            "elapsed_ms":self.started.elapsed().as_millis()
        });
        // pam_exec normally discards stderr. LOG_AUTHPRIV | LOG_INFO = 86.
        // A missing or congested journal must never change the login decision.
        if self.pam
            && let Ok(socket) = UnixDatagram::unbound()
            && socket.set_nonblocking(true).is_ok()
        {
            let msg = format!("<86>pushgate-pam[{}]: {line}", std::process::id());
            let _ = socket.send_to(msg.as_bytes(), "/dev/log");
        }
        let _ = writeln!(std::io::stderr().lock(), "{line}");
    }
}
