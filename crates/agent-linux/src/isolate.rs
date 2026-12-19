//! Cuts the host off from everything but the Nightjar server, using one nftables table of its own.

use std::io::{Read, Write};
use std::net::IpAddr;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};

const NFT_PATHS: &[&str] = &["/usr/sbin/nft", "/sbin/nft", "/usr/bin/nft"];
/// The stub listed in resolv.conf forwards to these, and its own queries must get out too.
const RESOLV_CONFS: &[&str] = &["/etc/resolv.conf", "/run/systemd/resolve/resolv.conf", "/run/NetworkManager/no-stub-resolv.conf"];
/// Declaring the table first makes the delete succeed whether or not it existed.
const RESET: &str = "table inet nightjar\ndelete table inet nightjar\n";

/// Loads the rules, then proves the server still answers. If it does not, the previous rules come
/// back, because a host that cannot hear from the server could never be released. The rules are
/// kept in `saved` so that a restart does not end the isolation.
pub fn isolate(server_url: &str, allow: &[String], dry_run: bool, saved: &Path) -> Result<String> {
    let url = reqwest::Url::parse(server_url).context("bad server url")?;
    let host = url.host_str().context("server url has no host")?;
    let port = url.port_or_known_default().context("server url has no port")?;
    let mut server: Vec<IpAddr> =
        url.socket_addrs(|| None).with_context(|| format!("resolving server {host}"))?.iter().map(|a| a.ip()).collect();
    server.sort();
    server.dedup();
    ensure!(!server.is_empty(), "server {host} resolved to no address");
    // An address needs no resolver, so DNS stays closed unless the server is given by name.
    let literal = host.trim_matches(['[', ']']).parse::<IpAddr>().is_ok();
    let resolvers = if literal { vec![] } else { resolvers() };
    let allow: Vec<IpAddr> =
        allow.iter().map(|a| a.parse().with_context(|| format!("bad allow address {a}"))).collect::<Result<_>>()?;

    let rules = format!("{RESET}{}", ruleset(&server, port, &resolvers, &allow));
    nft(&["-c", "-f", "-"], &rules).context("ruleset failed validation")?;
    if dry_run {
        bail!("dry run: ruleset validated with nft -c but not loaded");
    }
    let before = nft(&["list", "table", "inet", "nightjar"], "").unwrap_or_default();
    nft(&["-f", "-"], &rules)?;
    if let Err(e) = server_answers(server_url) {
        nft(&["-f", "-"], &format!("{RESET}{before}")).context("server unreachable, and restoring the previous rules failed")?;
        return Err(e.context("not isolated: the server did not answer through the new rules, so they were undone"));
    }
    let ips = server.iter().map(ToString::to_string).collect::<Vec<_>>().join(", ");
    let lasting = match save(saved, &rules) {
        Ok(()) => String::new(),
        Err(e) => format!("; this will NOT survive a restart: {e:#}"),
    };
    Ok(format!("isolated: table inet nightjar loaded, server {ips} port {port} reachable{lasting}"))
}

pub fn release(dry_run: bool, saved: &Path) -> Result<String> {
    if dry_run {
        bail!("dry run: release not performed");
    }
    match std::fs::remove_file(saved) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            return Err(e).with_context(|| format!("removing {}, which would isolate the host again at boot", saved.display()));
        }
        _ => {}
    }
    nft(&["-f", "-"], RESET)?;
    Ok("released: table inet nightjar removed".into())
}

/// Loads the saved rules again after a restart. Returns false when the host was not isolated. The
/// server is not checked, because at boot the network is not up yet.
pub fn restore(saved: &Path) -> Result<bool> {
    let file = std::fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(saved);
    let mut file = match file {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        f => f.with_context(|| format!("opening {}", saved.display()))?,
    };
    let meta = file.metadata()?;
    // SAFETY: geteuid has no preconditions.
    let me = unsafe { libc::geteuid() };
    ensure!(
        meta.is_file() && meta.uid() == me && meta.mode() & 0o022 == 0,
        "{} is not a file that only the agent's user can write; not loading it",
        saved.display()
    );
    let mut rules = String::new();
    file.read_to_string(&mut rules)?;
    nft(&["-f", "-"], &rules)?;
    Ok(true)
}

fn save(path: &Path, rules: &str) -> Result<()> {
    let dir = path.parent().context("no parent folder")?;
    std::fs::DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
    let tmp = path.with_extension(format!("{}.tmp", uuid::Uuid::new_v4()));
    let written = (|| {
        let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&tmp)?;
        f.write_all(rules.as_bytes())?;
        f.sync_all()?;
        std::fs::rename(&tmp, path)?;
        std::fs::File::open(dir)?.sync_all()
    })();
    if written.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    written.with_context(|| format!("saving {}", path.display()))
}

/// Every chain drops by default, and a drop is final in nftables, so no other table can let the
/// traffic back in. Priority -10 runs after connection tracking and before ordinary firewalls.
fn ruleset(server: &[IpAddr], port: u16, resolvers: &[IpAddr], allow: &[IpAddr]) -> String {
    let mut out = vec![
        "oifname \"lo\" accept".to_string(),
        "udp sport 68 udp dport 67 accept".into(),
        "udp sport 546 udp dport 547 accept".into(),
    ];
    let mut inp = vec![
        "iifname \"lo\" accept".to_string(),
        "udp sport 67 udp dport 68 accept".into(),
        "udp sport 547 udp dport 546 accept".into(),
        "meta l4proto { icmp, ipv6-icmp } ct state related accept".into(),
    ];
    for c in [&mut out, &mut inp] {
        c.push(
            "icmpv6 type { nd-router-solicit, nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert } ip6 hoplimit 255 accept"
                .into(),
        );
    }
    let mut pass = |ip: &IpAddr, to: &str, from: &str| {
        let fam = if ip.is_ipv4() { "ip" } else { "ip6" };
        out.push(format!("{fam} daddr {ip} {to}accept"));
        inp.push(format!("{fam} saddr {ip} {from}ct state established accept"));
    };
    for s in server {
        pass(s, &format!("tcp dport {port} "), &format!("tcp sport {port} "));
    }
    for d in resolvers {
        pass(d, "meta l4proto { tcp, udp } th dport 53 ", "meta l4proto { tcp, udp } th sport 53 ");
    }
    for a in allow {
        pass(a, "", "");
    }
    let chain = |hook: &str, rules: &[String]| {
        let body: String = rules.iter().map(|r| format!("    {r}\n")).collect();
        format!("  chain {hook} {{\n    type filter hook {hook} priority -10; policy drop;\n{body}  }}\n")
    };
    format!("table inet nightjar {{\n{}{}{}}}\n", chain("input", &inp), chain("output", &out), chain("forward", &[]))
}

fn resolvers() -> Vec<IpAddr> {
    let mut v: Vec<IpAddr> =
        RESOLV_CONFS.iter().filter_map(|p| std::fs::read_to_string(p).ok()).flat_map(|s| parse_resolvers(&s)).collect();
    v.sort();
    v.dedup();
    v
}

fn parse_resolvers(conf: &str) -> Vec<IpAddr> {
    conf.lines()
        .filter_map(|l| l.trim().strip_prefix("nameserver")?.split_whitespace().next()?.split('%').next()?.parse().ok())
        .filter(|ip: &IpAddr| !ip.is_loopback())
        .collect()
}

/// Uses a new client so an already open connection cannot hide a blocked path. It honours the same
/// proxy settings as the agent's own client. Any HTTP status counts as an answer.
fn server_answers(url: &str) -> Result<()> {
    let rt = tokio::runtime::Handle::try_current().context("no runtime to check the server from")?;
    rt.block_on(async {
        let client = reqwest::Client::builder().timeout(Duration::from_secs(5)).build()?;
        if client.get(url).send().await.is_err() {
            client.get(url).send().await?;
        }
        Ok(())
    })
}

fn nft(args: &[&str], stdin: &str) -> Result<String> {
    let bin = NFT_PATHS.iter().find(|p| Path::new(p).is_file()).context("nft is not installed; isolation needs nftables")?;
    let mut child = Command::new(bin)
        .args(args)
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("running nft")?;
    // A failed write means nft exited early, and its own error below says why.
    let _ = child.stdin.take().context("nft stdin")?.write_all(stdin.as_bytes());
    let out = child.wait_with_output()?;
    ensure!(out.status.success(), "nft {} failed: {}", args.join(" "), String::from_utf8_lossy(&out.stderr).trim());
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ips(v: &[&str]) -> Vec<IpAddr> {
        v.iter().map(|s| s.parse().unwrap()).collect()
    }

    #[test]
    fn only_the_server_port_is_opened_and_replies_must_be_established() {
        let r = ruleset(&ips(&["10.0.0.5", "fd00::5"]), 8740, &[], &[]);
        assert!(r.contains("ip daddr 10.0.0.5 tcp dport 8740 accept"));
        assert!(r.contains("ip saddr 10.0.0.5 tcp sport 8740 ct state established accept"));
        assert!(r.contains("ip6 daddr fd00::5 tcp dport 8740 accept"));
        assert!(!r.contains("dport 53"), "no DNS when the server is an address");
        assert_eq!(r.matches("policy drop;").count(), 3);
        assert!(r.contains("hook forward priority -10; policy drop;\n  }"), "nothing is forwarded");
    }

    #[test]
    fn resolvers_and_extra_addresses_are_opened_when_given() {
        let r = ruleset(&ips(&["10.0.0.5"]), 443, &ips(&["9.9.9.9"]), &ips(&["fd00::7"]));
        assert!(r.contains("ip daddr 9.9.9.9 meta l4proto { tcp, udp } th dport 53 accept"));
        assert!(r.contains("ip6 daddr fd00::7 accept"));
        assert!(r.contains("ip6 saddr fd00::7 ct state established accept"));
    }

    #[test]
    fn resolver_parsing_skips_stubs_comments_and_junk() {
        let conf = "# nameserver 1.1.1.1\nnameserver 127.0.0.53\nnameserver 192.168.0.1\n nameserver fe80::1%eth0\nnameserver x\nnameserver\nsearch lan\n";
        assert_eq!(parse_resolvers(conf), ips(&["192.168.0.1", "fe80::1"]));
    }

    #[test]
    fn bad_input_is_refused_before_any_rule_is_touched() {
        let msg = |r: Result<String>| format!("{:#}", r.unwrap_err());
        let none = Path::new("/nonexistent/isolation.nft");
        assert!(msg(isolate("http://127.0.0.1:9", &["10.0.0.1; flush ruleset".into()], false, none)).contains("bad allow address"));
        assert!(msg(isolate("127.0.0.1", &[], false, none)).contains("bad server url"));
        assert!(msg(release(true, none)).contains("dry run"));
    }

    #[test]
    fn saved_rules_others_could_have_written_are_not_loaded() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("nj-isolate-{}", uuid::Uuid::new_v4()));
        let path = dir.join("isolation.nft");
        assert!(!restore(&path).unwrap(), "nothing saved means not isolated");
        save(&path, "first").unwrap();
        save(&path, "second").unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "second");
        assert_eq!(path.metadata().unwrap().mode() & 0o777, 0o600);
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1, "no temporary files are left");

        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o620)).unwrap();
        assert!(format!("{:#}", restore(&path).unwrap_err()).contains("not loading"));
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::os::unix::fs::symlink(&path, dir.join("link")).unwrap();
        assert!(restore(&dir.join("link")).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Changes the firewall, so it runs only in a private network namespace:
    /// `unshare -rn sh -c 'ip link set lo up && cargo test -- --ignored'`
    #[tokio::test]
    #[ignore = "needs its own network namespace"]
    async fn isolation_loads_rolls_back_and_releases() {
        assert!(std::fs::read_to_string("/proc/net/route").unwrap().lines().count() <= 1, "this namespace has real routes");
        let list = || nft(&["list", "table", "inet", "nightjar"], "");
        let dir = std::env::temp_dir().join(format!("nj-isolate-{}", uuid::Uuid::new_v4()));
        let saved = dir.join("isolation.nft");
        let run = |url: String, dry: bool| {
            let saved = saved.clone();
            async move { tokio::task::spawn_blocking(move || isolate(&url, &[], dry, &saved)).await.unwrap() }
        };
        let server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up = format!("http://{}", server.local_addr().unwrap());
        tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            loop {
                let (mut c, _) = server.accept().await.unwrap();
                let _ = c.read(&mut [0u8; 1024]).await;
                let _ = c.write_all(b"HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\nconnection: close\r\n\r\n").await;
            }
        });
        let down = "http://127.0.0.1:9".to_string();

        assert!(format!("{:#}", run(up.clone(), true).await.unwrap_err()).contains("dry run"));
        assert!(list().is_err(), "a dry run loads nothing");
        assert!(format!("{:#}", run(down.clone(), false).await.unwrap_err()).contains("not isolated"));
        assert!(!list().unwrap_or_default().contains("chain"), "a failed isolation leaves no rules");
        assert!(!saved.exists(), "a failed isolation is not restored at boot");

        run(up.clone(), false).await.unwrap();
        let first = list().unwrap();
        run(up, false).await.unwrap();
        assert_eq!(list().unwrap(), first, "repeating it does not stack rules");
        assert!(run(down, false).await.is_err());
        assert_eq!(list().unwrap(), first, "a failed change keeps the host isolated as before");

        nft(&["delete", "table", "inet", "nightjar"], "").unwrap();
        assert!(restore(&saved).unwrap());
        assert_eq!(list().unwrap(), first, "a restart brings back the same rules");

        release(false, &saved).unwrap();
        assert!(list().is_err());
        assert!(!restore(&saved).unwrap(), "a released host stays released");
        release(false, &saved).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
