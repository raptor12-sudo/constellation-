//! Stops the real binary with SIGTERM while clients are connected (the updater depends on it).
#![cfg(unix)]

use std::{
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    path::PathBuf,
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

struct Server {
    child: Child,
    port: u16,
    dir: PathBuf,
}

impl Server {
    fn start(name: &str) -> Self {
        let port = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let dir = std::env::temp_dir().join(format!("constellation-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let child = Command::new(env!("CARGO_BIN_EXE_constellation"))
            .env("DEMO", "true")
            .env("DATA_DIR", &dir)
            .env("BIND_ADDR", "127.0.0.1")
            .env("PORT", port.to_string())
            .env("LOG_LEVEL", "info")
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        Self { child, port, dir }
    }

    fn send(&self, request: &str) -> TcpStream {
        let start = Instant::now();
        loop {
            if let Ok(mut s) = TcpStream::connect(("127.0.0.1", self.port)) {
                s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
                s.write_all(request.as_bytes()).unwrap();
                return s;
            }
            assert!(start.elapsed() < Duration::from_secs(20), "not listening");
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// SIGTERM, then checks the clean exit and the WAL checkpoint. Returns the time it took.
    fn stop(&mut self) -> Duration {
        let wal = self.dir.join("constellation-demo.db-wal");
        assert!(wal.metadata().unwrap().len() > 0, "nothing to checkpoint");
        let start = Instant::now();
        let pid = self.child.id().to_string();
        assert!(Command::new("kill").arg(&pid).status().unwrap().success());
        let status = loop {
            if let Some(s) = self.child.try_wait().unwrap() {
                break s;
            }
            assert!(start.elapsed() < Duration::from_secs(10), "still running");
            std::thread::sleep(Duration::from_millis(20));
        };
        let took = start.elapsed();
        assert!(status.success(), "{status}");
        let mut log = String::new();
        let mut out = self.child.stdout.take().unwrap();
        out.read_to_string(&mut log).unwrap();
        assert!(log.contains("shutting down"), "{log}");
        assert!(!log.contains("checkpoint failed"), "{log}");
        assert_eq!(wal.metadata().map_or(0, |m| m.len()), 0, "WAL left behind");
        took
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[test]
fn sigterm_ends_open_event_streams() {
    let mut srv = Server::start("sse");
    let mut events = srv.send("GET /api/events HTTP/1.1\r\nHost: localhost\r\n\r\n");
    let mut buf = [0; 1024];
    let n = events.read(&mut buf).unwrap();
    assert!(buf[..n].starts_with(b"HTTP/1.1 200"));
    // Below the 5 s drain limit: the stream itself ended.
    let took = srv.stop();
    assert!(took < Duration::from_secs(4), "{took:?}");
}

#[test]
fn sigterm_does_not_wait_for_a_stalled_client() {
    let mut srv = Server::start("stalled");
    // The request never ends.
    let _stalled = srv.send("POST /api/auth/login HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{");
    std::thread::sleep(Duration::from_millis(500));
    srv.stop();
}
