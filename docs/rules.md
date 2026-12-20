# Detection rules

65 rules, generated from `rules` by `nightjar-rules docs`. Each rule has regression fixtures (alerting and near-miss cases) that `nightjar-rules test` runs.

Logic: single matches one event, sequence links ordered events inside a time window, threshold counts matching events.

## Execution (10)

| Rule | Title | Platform | Severity | Logic | Techniques | False positives |
|---|---|---|---|---|---|---|
| `curl-or-wget-piped-to-shell` | Download piped straight into a shell | linux | high | single | [T1059.004](https://attack.mitre.org/techniques/T1059/004/), [T1105](https://attack.mitre.org/techniques/T1105/) | Installer one-liners run by hand from vendor documentation (rustup, Docker, Homebrew on Linux). |
| `document-app-spawns-shell` | Office app or browser started a shell or script interpreter | macos | high | single | [T1204.002](https://attack.mitre.org/techniques/T1204/002/), [T1059](https://attack.mitre.org/techniques/T1059/) | Office add-ins that shell out; some browser helpers run sh for downloads on older versions. |
| `download-then-execute` | File downloaded to a temporary folder and then executed | macos | high | sequence | [T1105](https://attack.mitre.org/techniques/T1105/), [T1204.002](https://attack.mitre.org/techniques/T1204/002/) | Installer scripts run by hand from documentation (Homebrew, rustup). Allow-list by full command line if needed. |
| `downloaded-file-made-executable-and-run` | File in Downloads made executable and then run | macos | medium | sequence | [T1204.002](https://attack.mitre.org/techniques/T1204/002/), [T1222.002](https://attack.mitre.org/techniques/T1222/002/) | Developers running unsigned command line tools they downloaded from release pages. |
| `interpreter-fetch-and-exec` | Script interpreter one-liner downloads and runs code | macos | high | single | [T1059.006](https://attack.mitre.org/techniques/T1059/006/), [T1059.007](https://attack.mitre.org/techniques/T1059/007/), [T1105](https://attack.mitre.org/techniques/T1105/) | Bootstrap one-liners copied from project documentation that fetch and eval an installer. |
| `launchctl-load-from-unusual-path` | launchctl loaded a plist from a temporary or user document folder | macos | high | single | [T1569.001](https://attack.mitre.org/techniques/T1569/001/), [T1543.001](https://attack.mitre.org/techniques/T1543/001/) | Developers testing a launchd job from a working copy before installing it. |
| `osascript-jxa-objc-bridge` | JavaScript for Automation calling native APIs through the ObjC bridge | macos | high | single | [T1059.007](https://attack.mitre.org/techniques/T1059/007/), [T1106](https://attack.mitre.org/techniques/T1106/) | Power users automating apps with JXA that reaches into Cocoa (clipboard or file managers). |
| `reverse-shell-command-line` | Reverse shell command line | macos, linux | critical | single | [T1059.004](https://attack.mitre.org/techniques/T1059/004/), [T1059.006](https://attack.mitre.org/techniques/T1059/006/) | Penetration tests and CTF practice on the machine. |
| `shell-fed-by-download` | Shell waiting for input while curl or wget downloads | linux | high | sequence | [T1059.004](https://attack.mitre.org/techniques/T1059/004/), [T1105](https://attack.mitre.org/techniques/T1105/) | Installer one-liners run by hand from vendor documentation (rustup, Docker, Homebrew on Linux). Opening and leaving a plain shell, then downloading a file from the same terminal within 30 seconds. |
| `shell-outbound-tcp-connection` | Shell opened an outbound TCP connection | linux | high | single | [T1059.004](https://attack.mitre.org/techniques/T1059/004/), [T1071](https://attack.mitre.org/techniques/T1071/) | Health-check scripts that use bash /dev/tcp instead of curl or nc to probe a port. |

## Persistence (12)

| Rule | Title | Platform | Severity | Logic | Techniques | False positives |
|---|---|---|---|---|---|---|
| `background-item-from-temp-path` | Login or background item registered for a program in a temporary or hidden path | macos | high | single | [T1543.001](https://attack.mitre.org/techniques/T1543/001/), [T1547.015](https://attack.mitre.org/techniques/T1547/015/) | Developer tools registering helpers from a build folder. |
| `cron-file-written` | System or user cron table written | linux | medium | single | [T1053.003](https://attack.mitre.org/techniques/T1053/003/) | Package installs and configuration management that ship cron jobs (logrotate, certbot, Ansible). |
| `crontab-installed` | Crontab installed or edited | macos | low | single | [T1053.003](https://attack.mitre.org/techniques/T1053/003/) | Developers and admins who still use cron. |
| `kernel-extension-loaded-manually` | Kernel extension loaded from the command line | macos | medium | single | [T1547.006](https://attack.mitre.org/techniques/T1547/006/) | Kernel extension developers testing their own kext on a test machine. |
| `kernel-module-loaded` | Kernel module loaded by a user process | linux | medium | single | [T1547.006](https://attack.mitre.org/techniques/T1547/006/) | Administrators loading drivers by hand, DKMS rebuilds, VirtualBox or VPN software. |
| `launch-agent-plist-written` | Launch agent or daemon plist written by a non-Apple process | macos | medium | single | [T1543.001](https://attack.mitre.org/techniques/T1543/001/), [T1543.004](https://attack.mitre.org/techniques/T1543/004/) | Legitimate app installers (Google updater, Zoom, Docker). Check the signing team of the writer. |
| `local-account-created` | Local user account created from the command line | macos | high | single | [T1136.001](https://attack.mitre.org/techniques/T1136/001/) | IT provisioning scripts. |
| `local-account-manipulated` | Local account password reset or admin rights granted from the command line | macos | high | single | [T1098](https://attack.mitre.org/techniques/T1098/) | IT staff resetting a password or promoting a user by hand; MDM usually does this instead. |
| `login-item-added-via-applescript` | Login item added with AppleScript | macos | medium | single | [T1547.015](https://attack.mitre.org/techniques/T1547/015/) | Apps adding themselves as login items through an AppleScript helper (most use SMAppService instead). |
| `ssh-authorized-keys-changed` | SSH authorized_keys changed | macos | medium | single | [T1098.004](https://attack.mitre.org/techniques/T1098/004/) | Users adding their own keys with ssh-copy-id. |
| `ssh-authorized-keys-changed-linux` | SSH authorized_keys changed on Linux | linux | medium | single | [T1098.004](https://attack.mitre.org/techniques/T1098/004/) | Users adding their own keys with ssh-copy-id, and cloud-init provisioning on first boot. |
| `systemd-unit-written` | Systemd unit file created or changed | linux | medium | single | [T1543.002](https://attack.mitre.org/techniques/T1543/002/), [T1053.006](https://attack.mitre.org/techniques/T1053/006/) | Package installs and administrators adding services by hand. |

## Privilege escalation (4)

| Rule | Title | Platform | Severity | Logic | Techniques | False positives |
|---|---|---|---|---|---|---|
| `container-escape-attempt` | Container escape technique used | linux | high | single | [T1611](https://attack.mitre.org/techniques/T1611/) | Administrators debugging the host from a privileged toolbox container. |
| `setuid-bit-set` | Setuid or setgid bit added to a file | linux | high | single | [T1548.001](https://attack.mitre.org/techniques/T1548/001/) | Package maintainer scripts and administrators installing tools that need setuid by design. |
| `sudo-password-from-stdin` | sudo reading its password from standard input | macos | medium | single | [T1548.003](https://attack.mitre.org/techniques/T1548/003/) | Automation scripts that keep the user's password and pipe it into sudo -S. |
| `sudoers-modified` | Sudo configuration changed | macos, linux | high | single | [T1548.003](https://attack.mitre.org/techniques/T1548/003/) | Configuration management (Ansible, Jamf) applying policy. |

## Defense evasion (20)

| Rule | Title | Platform | Severity | Logic | Techniques | False positives |
|---|---|---|---|---|---|---|
| `decoded-payload-to-interpreter` | Base64 payload decoded and run | macos, linux | high | single | [T1140](https://attack.mitre.org/techniques/T1140/), [T1059.004](https://attack.mitre.org/techniques/T1059/004/) | Rare; some installers embed small decoded snippets. |
| `dyld-insert-libraries-injection` | Library injected with DYLD_INSERT_LIBRARIES | macos | high | single | [T1574.006](https://attack.mitre.org/techniques/T1574/006/) | Developers loading their own interposing libraries while debugging; libgmalloc and Xcode sanitizer runtimes are excluded. |
| `edr-agent-tampering-linux` | Nightjar Linux agent signalled to stop | linux | high | single | [T1562.001](https://attack.mitre.org/techniques/T1562/001/) | An administrator stopping the agent by hand or through systemd. |
| `edr-sensor-tampering` | Attempt to kill the security sensor | macos | critical | single | [T1562.001](https://attack.mitre.org/techniques/T1562/001/) | An administrator stopping the agent for maintenance. |
| `exec-from-shared-memory-or-memfd` | Program executed from shared memory, /var/tmp or a memfd | linux | high | single | [T1059](https://attack.mitre.org/techniques/T1059/), [T1620](https://attack.mitre.org/techniques/T1620/) | Software that unpacks itself into /var/tmp before running, such as some installers. |
| `hidden-file-in-users-shared` | Hidden file created in /Users/Shared | macos | medium | single | [T1564.001](https://attack.mitre.org/techniques/T1564/001/) | Shared licence or cache files that some cross-platform apps hide in /Users/Shared. |
| `ld-so-preload-modified` | /etc/ld.so.preload changed | linux | critical | single | [T1574.006](https://attack.mitre.org/techniques/T1574/006/) | Rare; some memory allocators or profilers are installed this way on purpose. |
| `macos-security-control-disabled` | macOS security control turned off | macos | high | single | [T1562.001](https://attack.mitre.org/techniques/T1562/001/) | IT staff changing policy by hand; MDM normally does this through profiles instead. |
| `packet-filter-disabled` | pf packet filter disabled or flushed | macos | high | single | [T1562.004](https://attack.mitre.org/techniques/T1562/004/) | VPN or firewall apps resetting pf when they disconnect (check the parent's signer). |
| `ptrace-attach-to-other-process` | Process attached to another process with ptrace | linux | high | single | [T1055.008](https://attack.mitre.org/techniques/T1055/008/) | Debuggers and tracers (gdb, strace, ltrace) and crash reporters. |
| `quarantine-attribute-removed` | Gatekeeper quarantine attribute stripped | macos | medium | single | [T1553.001](https://attack.mitre.org/techniques/T1553/001/) | Developers clearing quarantine on their own builds or Homebrew casks installed with --no-quarantine. |
| `remote-thread-created` | Thread created inside another process | macos | critical | single | [T1055](https://attack.mitre.org/techniques/T1055/) | Debuggers and some accessibility tools. |
| `root-certificate-trusted` | Certificate added to the trust store from the command line | macos | high | single | [T1553.004](https://attack.mitre.org/techniques/T1553/004/) | mkcert -install and debugging proxies (Charles, Proxyman, mitmproxy) installing their own root. Corporate setup scripts adding an internal CA. |
| `screen-lock-disabled` | Screen lock password turned off | macos | medium | single | [T1562.001](https://attack.mitre.org/techniques/T1562/001/) | Kiosk or lab machine setup scripts. |
| `shell-history-cleared` | Shell history deleted or truncated | macos | medium | single | [T1070.003](https://attack.mitre.org/techniques/T1070/003/) | Users cleaning up history on purpose. |
| `shell-history-file-deleted` | Shell history file deleted on Linux | linux | medium | single | [T1070.003](https://attack.mitre.org/techniques/T1070/003/) | Users cleaning up history on purpose, or account removal scripts. |
| `system-extension-protection-weakened` | System extension checks turned off or extensions removed | macos | high | single | [T1562.001](https://attack.mitre.org/techniques/T1562/001/) | Developers of system extensions toggling developer mode or cleaning up test builds. |
| `task-port-taken-by-unsigned` | Unsigned process took another process's task port | macos | high | single | [T1055](https://attack.mitre.org/techniques/T1055/) | lldb or other debuggers built locally; Xcode's are signed by Apple. |
| `tcc-database-modified` | Privacy permission database written directly | macos | critical | single | [T1548.006](https://attack.mitre.org/techniques/T1548/006/) | None expected; legitimate changes go through tccd or MDM profiles. |
| `unsigned-exec-from-temp-or-hidden` | Unsigned program executed from a temporary or hidden path | macos | medium | single | [T1036](https://attack.mitre.org/techniques/T1036/), [T1564.001](https://attack.mitre.org/techniques/T1564/001/) | Build systems that compile and run test binaries out of a temporary folder (cargo, go test). |

## Credential access (6)

| Rule | Title | Platform | Severity | Logic | Techniques | False positives |
|---|---|---|---|---|---|---|
| `browser-credential-store-accessed` | Browser cookie or password database read from the command line | macos | high | single | [T1555.003](https://attack.mitre.org/techniques/T1555/003/), [T1539](https://attack.mitre.org/techniques/T1539/) | Developers inspecting their own browser profile with sqlite3 while debugging cookies. |
| `keychain-secret-dump` | Keychain contents dumped with the security tool | macos | high | single | [T1555.001](https://attack.mitre.org/techniques/T1555/001/) | Developer scripts that read their own API token from the keychain with find-generic-password -w. |
| `osascript-password-prompt` | Fake password prompt shown with AppleScript | macos | high | single | [T1056.002](https://attack.mitre.org/techniques/T1056/002/) | Admin scripts that prompt for a password; these are rare and usually signed and installed via MDM. |
| `password-hash-read` | Local account password hash read | macos | high | single | [T1003](https://attack.mitre.org/techniques/T1003/) | Account migration scripts run by administrators. |
| `repeated-sudo-failures` | Repeated failed sudo attempts | macos | medium | threshold | [T1110.001](https://attack.mitre.org/techniques/T1110/001/), [T1548.003](https://attack.mitre.org/techniques/T1548/003/) | A user who forgot a recently changed password. |
| `wallet-and-key-file-search` | Search for crypto wallets or private key files | macos | medium | single | [T1552.001](https://attack.mitre.org/techniques/T1552/001/), [T1083](https://attack.mitre.org/techniques/T1083/) | Users looking for their own wallet backup or an SSH key they misplaced. |

## Discovery (2)

| Rule | Title | Platform | Severity | Logic | Techniques | False positives |
|---|---|---|---|---|---|---|
| `host-discovery-burst` | Burst of system discovery commands from one parent | macos | medium | threshold | [T1082](https://attack.mitre.org/techniques/T1082/), [T1033](https://attack.mitre.org/techniques/T1033/), [T1016](https://attack.mitre.org/techniques/T1016/) | Inventory and support scripts (MDM agents run these on a schedule; check the parent's signer). |
| `security-software-discovery` | Process list searched for security tools | macos | low | threshold | [T1518.001](https://attack.mitre.org/techniques/T1518/001/) | Users checking whether their own security tools are running. |

## Collection (3)

| Rule | Title | Platform | Severity | Logic | Techniques | False positives |
|---|---|---|---|---|---|---|
| `applescript-reads-notes-or-safari` | AppleScript reading Notes or Safari data | macos | medium | single | [T1005](https://attack.mitre.org/techniques/T1005/), [T1059.002](https://attack.mitre.org/techniques/T1059/002/) | Personal automations that export notes or save the open Safari tabs. |
| `silent-screen-capture` | Silent screen capture from the command line | macos | medium | single | [T1113](https://attack.mitre.org/techniques/T1113/) | Screenshot automation scripts the user wrote. |
| `user-data-archived-to-temp` | User documents archived into a temporary folder | macos | high | single | [T1560.001](https://attack.mitre.org/techniques/T1560/001/), [T1005](https://attack.mitre.org/techniques/T1005/) | Backup scripts that write to /tmp before uploading. |

## Command and control (5)

| Rule | Title | Platform | Severity | Logic | Techniques | False positives |
|---|---|---|---|---|---|---|
| `download-tool-to-raw-ip` | curl or wget fetching from a bare IP address | macos | medium | single | [T1105](https://attack.mitre.org/techniques/T1105/) | Admins and developers testing servers on the local network by IP. |
| `insecure-download-from-ip-address` | TLS verification disabled for a download from a public IP address | macos | medium | single | [T1105](https://attack.mitre.org/techniques/T1105/), [T1071.001](https://attack.mitre.org/techniques/T1071/001/) | Admins testing a server by IP before its certificate is in place. Loopback and private ranges are excluded. |
| `interpreter-to-reverse-shell-port` | Interpreter connected to a common reverse shell port | macos | critical | single | [T1571](https://attack.mitre.org/techniques/T1571/), [T1059](https://attack.mitre.org/techniques/T1059/) | Penetration tests and CTF practice on the machine. Developers running a local service on one of these ports and testing it from a script on another host. |
| `shell-outbound-connection` | Shell process opened a network connection | macos | high | single | [T1059.004](https://attack.mitre.org/techniques/T1059/004/), [T1095](https://attack.mitre.org/techniques/T1095/) | Hand-written health checks that use /dev/tcp to probe a port. |
| `unsigned-process-listening` | Unsigned program listening on the network | macos | medium | single | [T1095](https://attack.mitre.org/techniques/T1095/), [T1571](https://attack.mitre.org/techniques/T1571/) | Developers running servers they compiled locally (cargo, go build and clang produce ad hoc signed binaries) bound to all interfaces. |

## Exfiltration (1)

| Rule | Title | Platform | Severity | Logic | Techniques | False positives |
|---|---|---|---|---|---|---|
| `osascript-outbound-connection` | AppleScript process talking to the network | macos | high | single | [T1059.002](https://attack.mitre.org/techniques/T1059/002/), [T1041](https://attack.mitre.org/techniques/T1041/) | Automation scripts that post to a web hook straight from JXA. |

## Impact (2)

| Rule | Title | Platform | Severity | Logic | Techniques | False positives |
|---|---|---|---|---|---|---|
| `backups-disabled-or-deleted` | Time Machine backups disabled or snapshots deleted | macos | high | single | [T1490](https://attack.mitre.org/techniques/T1490/) | Disk cleaning tools and users freeing space by deleting local snapshots. |
| `mass-file-rename` | One process renamed many files in seconds | macos | critical | threshold | [T1486](https://attack.mitre.org/techniques/T1486/) | Photo or music library tools renaming in bulk; sync clients restoring folders. |
