//! Compiles the agent's network poller on its own so its tests run before main.rs wires it in.
//! The live test needs a real machine: `cargo test -p nightjar-agent --test net_live -- --ignored --nocapture`,
//! as root to see every process.

#[path = "../src/net.rs"]
#[allow(dead_code)]
mod net;

use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use nightjar_proto::{Body, Direction, Event};

#[repr(C)]
struct Rusage([i64; 18]);

unsafe extern "C" {
    fn getrusage(who: i32, usage: *mut Rusage) -> i32;
}

fn cpu() -> Duration {
    let mut r = Rusage([0; 18]);
    unsafe { getrusage(0, &mut r) };
    let us = |sec: i64, usec: i64| sec as u64 * 1_000_000 + (usec & 0xffff_ffff) as u64;
    Duration::from_micros(us(r.0[0], r.0[1]) + us(r.0[2], r.0[3]))
}

struct Kill(Child);

impl Drop for Kill {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn port_of(addr: &str) -> u16 {
    addr.rsplit(':').next().unwrap().parse().unwrap()
}

#[test]
#[ignore]
fn live_listener_and_connection_are_reported() {
    let mut p = net::NetPoller::new("live");
    assert!(p.poll().is_empty(), "the first poll is a baseline");

    let mut samples = Vec::new();
    for _ in 0..5 {
        let (c, t) = (cpu(), Instant::now());
        let _ = p.poll();
        samples.push((cpu() - c, t.elapsed()));
    }
    let n = samples.len() as u32;
    let cpu_avg = samples.iter().map(|s| s.0).sum::<Duration>() / n;
    let wall_avg = samples.iter().map(|s| s.1).sum::<Duration>() / n;
    println!("poll cost over {n} polls: cpu {cpu_avg:?} avg, wall {wall_avg:?} avg");

    let dir = std::env::temp_dir().join(format!("nightjar-net-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("blob"), vec![b'x'; 32 << 20]).unwrap();
    let port = 18_000 + (std::process::id() % 1000) as u16;
    let server = Kill(
        Command::new("python3")
            .args(["-m", "http.server", &port.to_string(), "--bind", "127.0.0.1", "--directory"])
            .arg(&dir)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let server_pid = server.0.id() as i32;

    let mut events: Vec<Event> = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut curl = None;
    while Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(500));
        events.extend(p.poll());
        let listening = events
            .iter()
            .any(|e| matches!(&e.body, Body::Network { direction: Direction::Listen, local, .. } if port_of(local) == port));
        if listening && curl.is_none() {
            curl = Some(Kill(
                Command::new("/usr/bin/curl")
                    .args(["-s", "-o", "/dev/null", "--limit-rate", "40k"])
                    .arg(format!("http://127.0.0.1:{port}/blob"))
                    .spawn()
                    .unwrap(),
            ));
        }
        let inbound = events
            .iter()
            .any(|e| matches!(&e.body, Body::Network { direction: Direction::Inbound, local, .. } if port_of(local) == port));
        let outbound = events.iter().any(|e| matches!(&e.body, Body::Network { direction: Direction::Outbound, remote, .. } if !remote.is_empty() && port_of(remote) == port));
        if inbound && outbound {
            break;
        }
    }
    let curl_pid = curl.as_ref().map(|c| c.0.id() as i32);
    drop(curl);
    drop(server);
    let _ = std::fs::remove_dir_all(&dir);

    let ours: Vec<&Event> = events.iter().filter(|e| e.actor.pid == server_pid || Some(e.actor.pid) == curl_pid).collect();
    for e in &ours {
        println!("{}", serde_json::to_string(e).unwrap());
    }
    let dir_of = |pid: i32, d: Direction| {
        ours.iter().any(|e| e.actor.pid == pid && matches!(&e.body, Body::Network { direction, .. } if *direction == d))
    };
    assert!(dir_of(server_pid, Direction::Listen), "python listener reported");
    assert!(dir_of(server_pid, Direction::Inbound), "accepted connection reported");
    assert!(dir_of(curl_pid.unwrap(), Direction::Outbound), "curl connection reported");
    let curl_ev = ours.iter().find(|e| Some(e.actor.pid) == curl_pid).unwrap();
    assert_eq!(curl_ev.actor.path, "/usr/bin/curl");
    assert!(curl_ev.actor.signing.platform_binary && !curl_ev.actor.signing.is_unsigned());
    assert_ne!(curl_ev.actor.key.0, format!("{}.0", curl_ev.actor.pid), "pidversion comes from the audit token");
}
