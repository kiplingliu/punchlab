//! A tiny rendezvous + relay server over TCP, speaking JSON lines.
//!
//! 1. Each peer connects and sends `{"type":"hello","session":S,"id":I,"info":{..}}`.
//! 2. When two peers with the same session have arrived, each receives
//!    `{"type":"peer","id":<other id>,"info":<other info>}`.
//! 3. From then on, every line either peer sends is forwarded verbatim to the
//!    other. That forwarding is the "relay" path apps fall back to when hole
//!    punching fails.

use anyhow::{Context, Result};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::io::{BufRead, BufReader, Write};
use std::net::{SocketAddrV4, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

type Waiting = Arc<Mutex<HashMap<String, (TcpStream, String, Value)>>>;

pub struct SignalServer {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl SignalServer {
    /// Bind in the calling thread's netns and start accepting.
    pub fn start(addr: SocketAddrV4) -> Result<Self> {
        let listener = TcpListener::bind(addr).with_context(|| format!("bind signal {addr}"))?;
        listener.set_nonblocking(true)?;
        let stop = Arc::new(AtomicBool::new(false));
        let stop2 = stop.clone();
        let waiting: Waiting = Arc::default();
        let thread = std::thread::Builder::new()
            .name("signal".into())
            .spawn(move || {
                while !stop2.load(Ordering::Relaxed) {
                    match listener.accept() {
                        Ok((conn, _)) => {
                            let waiting = waiting.clone();
                            std::thread::spawn(move || {
                                let _ = handle(conn, &waiting);
                            });
                        }
                        Err(_) => std::thread::sleep(Duration::from_millis(20)),
                    }
                }
            })?;
        Ok(SignalServer {
            stop,
            thread: Some(thread),
        })
    }
}

impl Drop for SignalServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

fn handle(conn: TcpStream, waiting: &Waiting) -> Result<()> {
    conn.set_nonblocking(false)?;
    let mut line = String::new();
    BufReader::new(conn.try_clone()?).read_line(&mut line)?;
    let hello: Value = serde_json::from_str(&line)?;
    let session = hello["session"].as_str().unwrap_or_default().to_string();
    let id = hello["id"].as_str().unwrap_or_default().to_string();
    let info = hello["info"].clone();

    let other = {
        let mut w = waiting.lock().unwrap();
        match w.remove(&session) {
            Some(o) => o,
            None => {
                w.insert(session, (conn, id, info));
                return Ok(());
            }
        }
    };
    let (mut other_conn, other_id, other_info) = other;
    let mut me = conn;
    writeln!(me, "{}", json!({"type": "peer", "id": other_id, "info": other_info}))?;
    writeln!(other_conn, "{}", json!({"type": "peer", "id": id, "info": info}))?;

    let (a_r, b_w) = (me.try_clone()?, other_conn.try_clone()?);
    std::thread::spawn(move || forward(a_r, b_w));
    forward(other_conn, me);
    Ok(())
}

fn forward(from: TcpStream, mut to: TcpStream) {
    for line in BufReader::new(from).lines() {
        let Ok(line) = line else { break };
        if writeln!(to, "{line}").is_err() {
            break;
        }
    }
    let _ = to.shutdown(std::net::Shutdown::Write);
}
