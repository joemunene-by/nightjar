# Installing Nightjar

Nightjar has two parts to deploy: the server (any Linux host or container runtime) and an agent on each machine: macOS 13 or later, run as a root LaunchDaemon (section 3), or Linux, run as a systemd service ([linux.md](linux.md#install-with-systemd)). Packaging files live in `packaging`.

## Downloads

Each [release](https://github.com/joemunene-by/nightjar/releases) has these files, plus `SHA256SUMS`:

| File | For |
| --- | --- |
| `nightjar-<version>-linux-x86_64.tar.gz`, `-linux-aarch64.tar.gz` | server and Linux agent, statically linked, so they start on any distribution |
| `nightjar-<version>-macos-universal.tar.gz` | server and macOS agent, for Intel and Apple silicon |
| `nightjar-agent-<version>.pkg` | macOS agent installer |

Every archive also holds the rules, the built console, the service files and the licence notices, laid out so that `./nightjar-server` works from inside the folder. To check a download, with [gh](https://cli.github.com) for the second line:

```sh
sha256sum --check --ignore-missing SHA256SUMS      # shasum -a 256 on macOS
gh attestation verify nightjar-*.tar.gz --repo joemunene-by/nightjar
```

The commands below build from source. With an archive, skip the build commands, run the rest from inside the unpacked folder, and use `./nightjar-server`, `./nightjar-agent-linux` and `./nightjar-agent` in place of the `target/release` paths. On macOS that means `sudo packaging/macos/install.sh --binary ./nightjar-agent --server ...`.

The macOS files are not signed with a Developer ID or notarised, so macOS blocks them when a browser downloads them. Fetch them with `curl -LO` or `gh release download`, and install the package with `sudo installer -pkg nightjar-agent-<version>.pkg -target /`.

## 1. Tokens

The server needs two different tokens, each at least 24 characters:

- `NIGHTJAR_AGENT_TOKEN`: shared by every agent to send telemetry and fetch response actions.
- `NIGHTJAR_ADMIN_TOKEN`: used by the console and API clients to read data and request actions.

Generate each with `openssl rand -hex 32`. The server refuses to start if either is missing, short, or if they match.

## 2. Server

The server speaks plain HTTP. Bind it to localhost (the default in both setups below) and put a TLS reverse proxy such as Caddy or nginx in front of it, because every agent request carries the agent token.

### 2.1 Docker Compose

```sh
cd packaging/server
cp server.env.example server.env     # fill in both tokens; server.env is git-ignored
chmod 600 server.env
docker compose up -d --build
docker compose logs -f server
```

- The image is built from the repository root with a multi-stage build (`rust:1.96-slim-trixie` to `gcr.io/distroless/cc-debian13:nonroot`) and runs as uid 65532 with a read-only root file system and no capabilities. BuildKit is required (the default builder since Docker 23).
- The database lives in the named volume `nightjar-data` at `/var/lib/nightjar/nightjar.db`.
- `rules/` is mounted read-only at `/etc/nightjar/rules`. Edit rules in the repository and run `docker compose restart server` to load them. The image also contains a copy of the rules from build time, used if the mount is removed.
- The port is published on `127.0.0.1:8740` only. Change the `ports` entry if the proxy runs on another host.
- The server shuts down cleanly on SIGTERM (what `docker compose stop` sends) and SIGINT.

Back up the database with the server stopped:

```sh
docker compose stop server
docker run --rm -v nightjar_nightjar-data:/data -v "$PWD":/backup debian:trixie-slim \
  cp /data/nightjar.db /backup/nightjar-$(date +%F).db
docker compose start server
```

### 2.2 systemd

```sh
cargo build --release --locked -p nightjar-server
sudo install -m 0755 target/release/nightjar-server /usr/local/bin/
sudo install -d -m 0755 /etc/nightjar
sudo cp -R rules /etc/nightjar/rules
(cd console && npm ci && npm run build)
sudo install -d -m 0755 /usr/local/share/nightjar
sudo cp -R console/dist /usr/local/share/nightjar/console
sudo install -m 0600 -o root -g root packaging/server/server.env.example /etc/nightjar/server.env
sudoedit /etc/nightjar/server.env    # fill in both tokens
sudo install -m 0644 packaging/server/nightjar-server.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now nightjar-server
journalctl -u nightjar-server -f
```

The unit runs the server as a transient user (`DynamicUser=yes`), keeps its database in `/var/lib/nightjar` (`StateDirectory`), makes the rest of the file system read-only, and stops it with SIGTERM, on which the server shuts down cleanly. systemd reads `server.env` as root before dropping privileges, so the file stays `root:root 0600`. Rules must be world-readable.

## 3. macOS agent

The agent runs Apple's `/usr/bin/eslogger` as a child process. eslogger only starts when it runs as root and its responsible process (the agent) holds Full Disk Access, so both are part of every install path below.

### 3.1 What gets installed

| Path | Owner and mode | Purpose |
| --- | --- | --- |
| `/Library/Application Support/Nightjar/bin/nightjar-agent` | root:wheel 0755 | agent binary |
| `/Library/Application Support/Nightjar/bin/nightjar-agent-launch` | root:wheel 0755 | launcher run by launchd |
| `/Library/Application Support/Nightjar/agent.env` | root:wheel 0600 | server URL and agent token |
| `/Library/Application Support/Nightjar/uninstall.sh` | root:wheel 0755 | removes everything below |
| `/Library/LaunchDaemons/io.github.joemunene-by.nightjar.agent.plist` | root:wheel 0644 | LaunchDaemon |
| `/Library/LaunchDaemons/io.github.joemunene-by.nightjar.isolation.plist` | root:wheel 0644 | at boot, isolates the host again if it was isolated; otherwise exits at once |
| `/etc/newsyslog.d/nightjar.conf` | root:wheel 0644 | log rotation |
| `/var/log/nightjar/agent.log` | root:wheel 0640 | agent and eslogger output |
| `/var/db/nightjar/spool` | root:wheel 0700 | batches waiting for the server |
| `/var/db/nightjar/quarantine` | root:wheel 0700 | created by the agent when it quarantines a file |
| `/var/db/nightjar/isolation.saved.pf`, `pf.token` | root:wheel 0600 | present only while the host is isolated |
| `/var/run/nightjar-agent.pid` | root | written by the launcher for newsyslog |

The token is never written into the plist or passed as an argument. launchd runs `nightjar-agent-launch`, which checks that `agent.env` is owned by root and not readable by group or others, reads it as data (it does not `source` it), exports the token as `NIGHTJAR_AGENT_TOKEN` and `exec`s the agent. Because of the `exec`, the agent keeps the pid launchd started, so it is the job's responsible process for Full Disk Access. Only root can read a root process's environment.

The job has `KeepAlive` and `RunAtLoad` set, so launchd starts it at boot and restarts it whenever it exits, no more than once every 15 seconds (`ThrottleInterval`). A misconfigured `agent.env` makes the launcher exit with code 78 and an explanation in `agent.log`; launchd keeps retrying until the file is fixed.

`agent.env` format, one `KEY=value` per line, no quotes:

```
NIGHTJAR_SERVER=https://nightjar.example.internal
NIGHTJAR_AGENT_TOKEN=<agent token>
NIGHTJAR_HOST=<optional host name, defaults to uname -n>
NIGHTJAR_EVENTS=<optional comma separated Endpoint Security events>
RUST_LOG=info
```

### 3.2 Install on one Mac from source

```sh
cargo build --release -p nightjar-agent
sudo packaging/macos/install.sh --server https://nightjar.example.internal
```

The token is read, in order, from `--token-file PATH`, the `NIGHTJAR_AGENT_TOKEN` environment variable, the existing `agent.env`, or a hidden prompt. It is never accepted as a command line argument, so it does not show up in `ps` or shell history.

For an unattended install, use `--token-file` with a file only you can read, and delete the file afterwards. Do not pass the token with `sudo --preserve-env=NIGHTJAR_AGENT_TOKEN`: sudo can write the value of a variable named that way to its log (on Ubuntu and Mint, `/var/log/auth.log`). If you have installed that way, check sudo's log and replace the token if it is there.

`install.sh` refuses to run without root, can be run again at any time (it replaces the files, keeps the existing server, token, host and spool, and restarts the job), and accepts `--no-load` to install without starting. `--destdir DIR` installs into a scratch directory without root or `launchctl`, which is how the scripts are tested.

Then grant Full Disk Access (section 3.4) and restart the job:

```sh
sudo launchctl kickstart -k system/io.github.joemunene-by.nightjar.agent
```

### 3.3 Build the installer package

```sh
cargo build --release -p nightjar-agent
packaging/macos/build-pkg.sh                     # writes target/pkg/nightjar-agent-<version>.pkg
```

The package installs only into `/Library/Application Support/Nightjar`, so it never changes the owner or mode of shared folders such as `/Library/Application Support` (root:admin). Its `postinstall` script puts the LaunchDaemon plist and newsyslog config in place, creates the log and spool directories, and starts the job only if `agent.env` already holds a token. The package carries no token; a fleet delivers `agent.env` separately (section 3.5). `preinstall` stops a running agent so upgrades replace the binary cleanly. The script prints the agent's code signing requirement for the PPPC profile.

The package targets macOS 13 or later and the architectures of the binary it was built from. For Intel and Apple silicon in one package, build a universal binary first:

```sh
cargo build --release -p nightjar-agent --target aarch64-apple-darwin
cargo build --release -p nightjar-agent --target x86_64-apple-darwin
lipo -create -output target/nightjar-agent-universal \
  target/aarch64-apple-darwin/release/nightjar-agent target/x86_64-apple-darwin/release/nightjar-agent
packaging/macos/build-pkg.sh --binary target/nightjar-agent-universal
```

### 3.4 Full Disk Access

On a single Mac, open System Settings, Privacy & Security, Full Disk Access, click the add button, press Command-Shift-G and enter `/Library/Application Support/Nightjar/bin/nightjar-agent`. An unsigned or ad hoc signed build is identified by its code hash, so the grant has to be made again after every upgrade. A Developer ID signed build keeps its grant across upgrades.

On a fleet, deploy `packaging/macos/nightjar-agent-pppc.mobileconfig` through MDM. It holds two payloads:

- `com.apple.TCC.configuration-profile-policy` granting `SystemPolicyAllFiles` (Full Disk Access) to the agent binary by path and code requirement.
- `com.apple.servicemanagement` marking the LaunchDaemon label as managed, so users cannot switch it off under Login Items and do not see the "Background Items Added" notice.

Before deploying, replace `REPLACE_WITH_TEAM_ID` in the `CodeRequirement` with your Apple team ID, or paste the full requirement printed by `build-pkg.sh` (from `codesign -d -r-`). PPPC payloads only take effect when installed by a user-approved or automated MDM enrolment; installing the profile by hand does not grant access. An ad hoc signed build's requirement is a code hash that changes with every build, so a fleet should ship Developer ID signed builds.

### 3.5 Fleet rollout with MDM

1. Upload the PPPC profile (section 3.4) and scope it to the target Macs first, so Full Disk Access is in place when the agent starts.
2. Push `agent.env` with an MDM script that writes the file and sets its owner and mode, for example:

   ```sh
   umask 077
   mkdir -p "/Library/Application Support/Nightjar"
   printf 'NIGHTJAR_SERVER=%s\nNIGHTJAR_AGENT_TOKEN=%s\nRUST_LOG=info\n' "$SERVER" "$TOKEN" \
     > "/Library/Application Support/Nightjar/agent.env"
   chown root:wheel "/Library/Application Support/Nightjar/agent.env"
   chmod 600 "/Library/Application Support/Nightjar/agent.env"
   launchctl kickstart -k system/io.github.joemunene-by.nightjar.agent 2>/dev/null || true
   ```

   Keep the token in the MDM's secret store, not in the script body.
3. Deploy the signed and notarised package. If `agent.env` arrived first, `postinstall` starts the agent; otherwise the `kickstart` line in step 2 starts it once the file lands.

### 3.6 Signing and notarisation

Gatekeeper and most MDMs expect a signed, notarised package. With a paid Apple Developer account:

```sh
packaging/macos/build-pkg.sh \
  --sign-app "Developer ID Application: Example Ltd (TEAMID)" \
  --sign-installer "Developer ID Installer: Example Ltd (TEAMID)"

xcrun notarytool store-credentials nightjar-notary --apple-id you@example.com --team-id TEAMID
xcrun notarytool submit target/pkg/nightjar-agent-0.1.2.pkg --keychain-profile nightjar-notary --wait
xcrun stapler staple target/pkg/nightjar-agent-0.1.2.pkg
spctl --assess --type install -vv target/pkg/nightjar-agent-0.1.2.pkg
```

`--sign-app` signs the agent with the hardened runtime, a secure timestamp and the identifier `io.github.joemunene-by.nightjar.agent`, which is what the PPPC code requirement matches. The launcher is a shell script and is covered by the package signature, not by its own.

### 3.7 Day to day

```sh
sudo launchctl print system/io.github.joemunene-by.nightjar.agent | grep -E 'state|pid|last exit'
sudo tail -f /var/log/nightjar/agent.log
sudo launchctl kickstart -k system/io.github.joemunene-by.nightjar.agent    # restart
sudo ls /var/db/nightjar/spool | wc -l                                       # batches waiting for the server
```

`newsyslog` checks the log once an hour (at half past) and rotates it once it passes 10 MB, keeping five gzip compressed copies. launchd holds the log file open for the life of the process, so after rotating, newsyslog sends SIGTERM to the pid in `/var/run/nightjar-agent.pid` and launchd restarts the agent on the new file. Batches already spooled survive the restart.

To upgrade, run `install.sh` again or install the newer package. Re-grant Full Disk Access afterwards if the build is not Developer ID signed.

### 3.8 Uninstall

```sh
sudo "/Library/Application Support/Nightjar/uninstall.sh"            # or packaging/macos/uninstall.sh
sudo "/Library/Application Support/Nightjar/uninstall.sh" --keep-data # keep spool and quarantine
```

It stops both LaunchDaemons, releases network isolation if the agent had isolated the host (flushes the `com.apple/000.com.nightjar` pf anchor and drops the pf reference the agent took), removes every path in the table in section 3.1, and forgets the package receipt. It touches nothing else. Full Disk Access entries added by hand stay in System Settings until removed there; MDM profiles are removed through the MDM. Without `--keep-data`, quarantined files under `/var/db/nightjar/quarantine` are deleted with the rest.

## 4. Known limitations

- launchd cannot hold back the network until a job has run, so an isolated Mac may be reachable for a moment during boot, before the isolation job loads its rules. Linux has no such gap.
- When the server is given by name, its addresses are looked up once, at isolation. If they change while the Mac is isolated, the agent loses the server. Use an IP address to avoid this.
- To release a Mac by hand, as root: `rm /var/db/nightjar/isolation.saved.pf; pfctl -a com.apple/000.com.nightjar -F rules`.
- The agent stops cleanly on SIGTERM, which launchd sends on a restart (log rotation, upgrade, `kickstart -k`), so events still in memory are shipped or spooled first.
- The token reaches the agent through its environment, which the agent's eslogger child inherits. Both run as root, so only root can read it. A `--token-file` option in the agent would let the launcher go away entirely.
- That Full Disk Access granted to `nightjar-agent` covers the launcher's `exec` into it has not yet been confirmed on a test Mac. If eslogger reports that it is not permitted, check `agent.log` and the TCC entries before widening any grant; never grant Full Disk Access to `/bin/sh`.
- The Docker image has no health check: the distroless base has no shell or HTTP client, and every API route requires a token.
- Server logs include ANSI colour codes, which show up as escape sequences in `journalctl` and `docker logs`.
