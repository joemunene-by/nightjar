//! Cuts the Mac off from everything but the Nightjar server, using one pf anchor of its own.

use std::net::IpAddr;
use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};

use crate::report::server_answers;
use crate::saved;

/// Apple's main ruleset always evaluates `com.apple/*`, so a sub-anchor there is live without
/// reloading the main ruleset, which other system services insert anchors into at runtime.
/// The `000.` prefix sorts it ahead of Apple's own sub-anchors.
const PF_ANCHOR: &str = "com.apple/000.com.nightjar";
/// The last ruleset that was checked, loaded or not.
const CANDIDATE: &str = "isolation.pf";
/// Present only while the host is isolated. uninstall.sh names it too.
const SAVED: &str = "isolation.saved.pf";
const TOKEN: &str = "pf.token";
/// At boot this can run before com.apple.pfctl has loaded the main ruleset.
const ANCHOR_POINT_WAIT: Duration = Duration::from_secs(60);

/// Loads the rules, then proves the server still answers. If it does not, the previous state comes
/// back, because a host that cannot hear from the server could never be released.
pub fn isolate(server_url: &str, allow: &[String], state_dir: &Path, dry_run: bool) -> Result<String> {
    let (host, port) = server_endpoint(server_url)?;
    let server_ips: Vec<IpAddr> = match host.parse() {
        Ok(ip) => vec![ip],
        Err(_) => std::net::ToSocketAddrs::to_socket_addrs(&(host.as_str(), port))
            .with_context(|| format!("resolving server {host}"))?
            .map(|a| a.ip())
            .collect(),
    };
    ensure!(!server_ips.is_empty(), "server {host} resolved to no address");
    // DNS stays open only when the server is named, so the agent can still find it; an
    // IP literal needs no resolver and leaves no DNS channel open.
    let resolvers = if host.parse::<IpAddr>().is_ok() { vec![] } else { system_resolvers() };
    let allow: Vec<IpAddr> =
        allow.iter().map(|a| a.parse().with_context(|| format!("bad allow address {a}"))).collect::<Result<_>>()?;
    let rules = isolation_ruleset(&server_ips, port, &resolvers, &allow);

    let file = state_dir.join(CANDIDATE);
    saved::save(&file, &rules)?;
    pfctl(&["-a", PF_ANCHOR, "-n", "-f"], Some(&file)).context("ruleset failed validation")?;
    if dry_run {
        bail!("dry run: ruleset validated with pfctl -n at {} but not loaded", file.display());
    }
    ensure!(has_anchor_point()?, "main pf ruleset has no com.apple/* anchor point; refusing to touch it");

    let before = saved::load(&state_dir.join(SAVED)).ok().flatten();
    if let Err(e) = load(state_dir, &rules).and_then(|_| server_answers(server_url)) {
        let undone = match &before {
            Some(rules) => load(state_dir, rules),
            None => unload(state_dir),
        };
        undone.context("isolation failed, and so did undoing it")?;
        return Err(e.context("not isolated: the server did not answer through the new rules, so they were undone"));
    }
    let lasting = match saved::save(&state_dir.join(SAVED), &rules) {
        Ok(()) => String::new(),
        Err(e) => format!("; this will NOT survive a restart: {e:#}"),
    };
    Ok(format!("isolated: anchor {PF_ANCHOR} loaded, server {} port {port} reachable{lasting}", join(&server_ips)))
}

pub fn release(state_dir: &Path, dry_run: bool) -> Result<String> {
    if dry_run {
        bail!("dry run: release not performed");
    }
    saved::remove(&state_dir.join(SAVED))?;
    unload(state_dir)?;
    Ok(format!("released: anchor {PF_ANCHOR} flushed"))
}

/// Loads the saved rules again after a restart. Returns false when the host was not isolated. The
/// server is not checked, because at boot the network may not be up yet.
pub fn restore(state_dir: &Path) -> Result<bool> {
    let Some(rules) = saved::load(&state_dir.join(SAVED))? else { return Ok(false) };
    load(state_dir, &rules)?;
    let start = Instant::now();
    while !has_anchor_point()? {
        ensure!(start.elapsed() < ANCHOR_POINT_WAIT, "rules are loaded, but the main pf ruleset has no com.apple/* anchor point");
        std::thread::sleep(Duration::from_millis(200));
    }
    Ok(true)
}

fn load(state_dir: &Path, rules: &str) -> Result<()> {
    let file = state_dir.join(CANDIDATE);
    saved::save(&file, rules)?;
    pfctl(&["-a", PF_ANCHOR, "-f"], Some(&file))?;
    if live_token(state_dir)?.is_none() {
        let out = pfctl(&["-E"], None)?;
        saved::save(&state_dir.join(TOKEN), &parse_enable_token(&out).context("pfctl -E gave no token")?)?;
    }
    // A connection that pf already tracks would otherwise carry on past the new rules.
    pfctl(&["-F", "states"], None)?;
    Ok(())
}

fn unload(state_dir: &Path) -> Result<()> {
    pfctl(&["-a", PF_ANCHOR, "-F", "rules"], None)?;
    if let Some(token) = live_token(state_dir)? {
        pfctl(&["-X", &token], None)?;
    }
    let _ = std::fs::remove_file(state_dir.join(TOKEN));
    Ok(())
}

/// The enable reference this agent holds. One saved before a restart means nothing to pf now.
fn live_token(state_dir: &Path) -> Result<Option<String>> {
    let Some(token) = saved::load(&state_dir.join(TOKEN))? else { return Ok(None) };
    let token = token.trim().to_string();
    Ok(pfctl(&["-s", "References"], None)?.split_whitespace().any(|w| w == token).then_some(token))
}

fn has_anchor_point() -> Result<bool> {
    Ok(pfctl(&["-s", "rules"], None)?.contains("anchor \"com.apple/*\""))
}

fn server_endpoint(url: &str) -> Result<(String, u16)> {
    let (scheme, rest) = url.split_once("://").context("server url has no scheme")?;
    let authority = rest.split('/').next().unwrap_or_default();
    let authority = authority.rsplit_once('@').map(|(_, h)| h).unwrap_or(authority);
    let default = match scheme {
        "https" => 443,
        "http" => 80,
        _ => bail!("unsupported scheme {scheme}"),
    };
    let (host, port) = if let Some(v6) = authority.strip_prefix('[') {
        let (h, tail) = v6.split_once(']').context("bad IPv6 literal")?;
        (h.to_string(), tail.strip_prefix(':').map(str::parse).transpose()?.unwrap_or(default))
    } else {
        match authority.rsplit_once(':') {
            Some((h, p)) => (h.to_string(), p.parse()?),
            None => (authority.to_string(), default),
        }
    };
    ensure!(!host.is_empty(), "server url has no host");
    Ok((host, port))
}

fn system_resolvers() -> Vec<IpAddr> {
    let out = Command::new("/usr/sbin/scutil").arg("--dns").output().map(|o| String::from_utf8_lossy(&o.stdout).into_owned());
    let mut v = parse_resolvers(&out.unwrap_or_default());
    v.sort();
    v.dedup();
    v
}

fn parse_resolvers(scutil: &str) -> Vec<IpAddr> {
    scutil
        .lines()
        .filter_map(|l| l.trim().strip_prefix("nameserver[").and_then(|r| r.split_once(':')).map(|(_, a)| a.trim()))
        .filter_map(|a| a.split('%').next()?.parse().ok())
        .collect()
}

fn join(ips: &[IpAddr]) -> String {
    ips.iter().map(ToString::to_string).collect::<Vec<_>>().join(", ")
}

fn pf_addr(ip: &IpAddr) -> String {
    match ip {
        IpAddr::V4(a) => format!("inet proto {{ tcp udp }} to {a}"),
        IpAddr::V6(a) => format!("inet6 proto {{ tcp udp }} to {a}"),
    }
}

/// Everything is blocked except loopback, DHCP and IPv6 neighbour discovery (so the host keeps
/// its address and can still reach the server), DNS to the given resolvers, and the server.
fn isolation_ruleset(server: &[IpAddr], port: u16, resolvers: &[IpAddr], extra: &[IpAddr]) -> String {
    let mut r = String::from("# Nightjar host isolation. Remove with a release_host action.\n");
    r.push_str("pass quick on lo0 all\n");
    r.push_str("pass out quick inet proto udp from any port 68 to any port 67 keep state\n");
    r.push_str("pass in quick inet proto udp from any port 67 to any port 68\n");
    r.push_str("pass quick inet6 proto icmp6 all icmp6-type { neighbrsol, neighbradv, routersol, routeradv }\n");
    for d in resolvers {
        r.push_str(&format!("pass out quick {} port 53 keep state\n", pf_addr(d)));
    }
    for s in server {
        let fam = if s.is_ipv4() { "inet" } else { "inet6" };
        r.push_str(&format!("pass out quick {fam} proto tcp to {s} port {port} keep state\n"));
    }
    for e in extra {
        r.push_str(&format!("pass out quick {} keep state\n", pf_addr(e)));
    }
    r.push_str("block drop quick all\n");
    r
}

fn parse_enable_token(out: &str) -> Option<String> {
    out.lines().find_map(|l| l.trim().strip_prefix("Token :").map(|t| t.trim().to_string())).filter(|t| !t.is_empty())
}

fn pfctl(args: &[&str], file: Option<&Path>) -> Result<String> {
    let mut cmd = Command::new("/sbin/pfctl");
    cmd.args(args);
    if let Some(f) = file {
        cmd.arg(f);
    }
    let out = cmd.output().context("running pfctl")?;
    let text = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    ensure!(out.status.success(), "pfctl {} failed: {}", args.join(" "), text.trim());
    Ok(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ruleset_blocks_by_default_and_allows_only_what_it_must() {
        let server: Vec<IpAddr> = vec!["10.0.0.5".parse().unwrap(), "fd00::5".parse().unwrap()];
        let dns: Vec<IpAddr> = vec!["192.168.1.1".parse().unwrap()];
        let r = isolation_ruleset(&server, 8740, &dns, &[]);
        let lines: Vec<&str> = r.lines().filter(|l| !l.starts_with('#')).collect();
        assert_eq!(*lines.last().unwrap(), "block drop quick all");
        assert!(lines.iter().all(|l| l.contains("quick")), "every rule is final so order is explicit");
        assert!(r.contains("pass quick on lo0 all"));
        assert!(r.contains("pass out quick inet proto tcp to 10.0.0.5 port 8740 keep state"));
        assert!(r.contains("pass out quick inet6 proto tcp to fd00::5 port 8740 keep state"));
        assert!(r.contains("to 192.168.1.1 port 53"));
        assert!(!isolation_ruleset(&server, 8740, &[], &[]).contains("port 53"));
    }

    #[test]
    fn server_endpoint_and_resolver_parsing() {
        assert_eq!(server_endpoint("http://127.0.0.1:8741").unwrap(), ("127.0.0.1".into(), 8741));
        assert_eq!(server_endpoint("https://nj.example.com/").unwrap(), ("nj.example.com".into(), 443));
        assert_eq!(server_endpoint("http://[fd00::1]:9000/x").unwrap(), ("fd00::1".into(), 9000));
        assert!(server_endpoint("ftp://x").is_err());
        let scutil = "resolver #1\n  nameserver[0] : 192.168.1.1\n  nameserver[1] : fe80::1%en0\n  if_index : 4\n";
        assert_eq!(parse_resolvers(scutil), vec!["192.168.1.1".parse::<IpAddr>().unwrap(), "fe80::1".parse().unwrap()]);
        assert_eq!(parse_enable_token("No ALTQ support in kernel\npf enabled\nToken : 1234567890\n").as_deref(), Some("1234567890"));
    }

    fn connects(addr: &str) -> bool {
        std::net::TcpStream::connect_timeout(&addr.parse().unwrap(), Duration::from_secs(3)).is_ok()
    }

    /// Reads the whole reply, so that the next call cannot be answered by bytes left over from it.
    fn fetches(s: &mut std::net::TcpStream) -> bool {
        use std::io::{Read, Write};
        s.set_read_timeout(Some(Duration::from_secs(4))).unwrap();
        if s.write_all(b"HEAD / HTTP/1.1\r\nHost: 1.1.1.1\r\n\r\n").is_err() {
            return false;
        }
        let mut reply = Vec::new();
        let mut buf = [0; 4096];
        while !reply.ends_with(b"\r\n\r\n") {
            match s.read(&mut buf) {
                Ok(n) if n > 0 => reply.extend_from_slice(&buf[..n]),
                _ => return false,
            }
        }
        true
    }

    fn until(what: &str, f: impl Fn() -> bool) {
        let start = Instant::now();
        while !f() {
            assert!(start.elapsed() < Duration::from_secs(30), "timed out waiting for {what}");
            std::thread::sleep(Duration::from_millis(200));
        }
    }

    struct ReleaseOnExit<'a>(&'a Path);
    impl Drop for ReleaseOnExit<'_> {
        fn drop(&mut self) {
            let _ = release(self.0, false);
        }
    }

    /// Cuts this machine off for a few seconds, so it runs only as root on a throwaway CI runner.
    /// sim/isolate-macos.sh installs the agent and then starts it.
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "changes the firewall of the machine it runs on"]
    async fn live_isolation_on_a_disposable_mac() {
        assert_eq!(std::env::var("GITHUB_ACTIONS").as_deref(), Ok("true"), "only for a CI runner");
        tokio::task::spawn_blocking(live_isolation).await.unwrap();
    }

    fn live_isolation() {
        const SERVER: &str = "https://api.github.com";
        const ELSEWHERE: [&str; 2] = ["1.1.1.1:443", "9.9.9.9:443"];
        let dir = Path::new("/var/db/nightjar");
        let blocked = || ELSEWHERE.iter().all(|a| !connects(a));
        let open = || ELSEWHERE.iter().all(|a| connects(a));
        let holders = || pfctl(&["-s", "References"], None).unwrap();
        let status = || {
            let info = pfctl(&["-s", "info"], None).unwrap();
            info.split_whitespace().skip_while(|w| *w != "Status:").nth(1).unwrap().to_string()
        };
        let boot_job = || {
            let job = "system/io.github.joemunene-by.nightjar.isolation";
            assert!(Command::new("/bin/launchctl").args(["kickstart", "-k", job]).status().unwrap().success());
        };
        let pass = |what: &str| println!("PASS  {what}");

        assert!(open(), "the runner needs its network before the test");
        let (status_before, holders_before) = (status(), holders());
        println!("pf before: {status_before}; {}", holders_before.trim());
        let _guard = ReleaseOnExit(dir);

        let e = format!("{:#}", isolate("http://127.0.0.1:9", &[], dir, false).unwrap_err());
        assert!(e.contains("not isolated"), "{e}");
        assert!(open(), "the network is back");
        assert_eq!(status(), status_before);
        assert!(!dir.join(SAVED).exists());
        pass("isolation that would cut off the server is undone");

        let mut session = std::net::TcpStream::connect("1.1.1.1:80").unwrap();
        assert!(fetches(&mut session) && fetches(&mut session), "the session can be used more than once");
        println!("      {}", isolate(SERVER, &[], dir, false).unwrap());
        assert!(blocked());
        pass("isolated: other addresses are blocked");
        assert!(!fetches(&mut session));
        pass("isolated: an open session is cut");
        server_answers(SERVER).unwrap();
        pass("isolated: the server answers");

        let token = live_token(dir).unwrap().expect("an enable reference");
        isolate(SERVER, &[], dir, false).unwrap();
        assert_eq!(live_token(dir).unwrap().as_deref(), Some(token.as_str()));
        assert!(isolate("http://127.0.0.1:9", &[], dir, false).is_err());
        assert!(blocked());
        pass("isolating again takes no second token, and a failed change keeps the old rules");

        pfctl(&["-f"], Some(Path::new("/etc/pf.conf"))).unwrap();
        assert!(blocked());
        pass("reloading the main ruleset, as macOS does at boot, does not end it");

        pfctl(&["-a", PF_ANCHOR, "-F", "rules"], None).unwrap();
        pfctl(&["-X", &token], None).unwrap();
        assert!(open(), "wiping pf should open the network");
        assert_eq!(live_token(dir).unwrap(), None, "the old token is stale");
        boot_job();
        until("the boot job to isolate", blocked);
        server_answers(SERVER).unwrap();
        pass("after pf was wiped, as in a restart, the boot job isolates again");

        println!("      {}", release(dir, false).unwrap());
        assert!(open());
        assert_eq!(status(), status_before);
        assert!(!dir.join(SAVED).exists() && !dir.join(TOKEN).exists());
        pass("released: the network is open and pf is as it was found");
        boot_job();
        std::thread::sleep(Duration::from_secs(3));
        assert!(open());
        pass("a restart after release does not isolate again");

        isolate(SERVER, &[], dir, false).unwrap();
        pfctl(&["-a", PF_ANCHOR, "-F", "rules"], None).unwrap();
        pfctl(&["-X", &live_token(dir).unwrap().unwrap()], None).unwrap();
        release(dir, false).unwrap();
        pass("release works with a token from before a restart");
    }
}
