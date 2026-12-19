#!/bin/sh
# Installs or upgrades the Nightjar agent as a LaunchDaemon. Safe to run again.
set -eu

LABEL=io.github.joemunene-by.nightjar.agent
ISOLATION_LABEL=io.github.joemunene-by.nightjar.isolation
here=$(cd "$(dirname "$0")" && pwd)

usage() {
	cat <<EOF
Usage: sudo $0 [options]

  --server URL        Nightjar server base URL (kept from the existing config if omitted)
  --token-file PATH   read the agent token from PATH. Otherwise NIGHTJAR_AGENT_TOKEN from the
                      environment, then the existing config, then a hidden prompt.
  --host NAME         host name stamped on events (default: uname -n)
  --binary PATH       agent binary (default: target/release/nightjar-agent in this repo)
  --no-load           install files but do not (re)start the LaunchDaemon
  --destdir DIR       install under DIR instead of /, without launchctl (for testing; no root needed)
  -h, --help          show this help
EOF
}

die() {
	echo "install.sh: $*" >&2
	exit 1
}

server='' token_file='' host='' destdir='' load=1
binary="$here/../../target/release/nightjar-agent"
while [ $# -gt 0 ]; do
	case $1 in
		--server) server=${2:?--server needs a value}; shift 2 ;;
		--token-file) token_file=${2:?--token-file needs a value}; shift 2 ;;
		--host) host=${2:?--host needs a value}; shift 2 ;;
		--binary) binary=${2:?--binary needs a value}; shift 2 ;;
		--destdir) destdir=${2:?--destdir needs a value}; shift 2 ;;
		--no-load) load=0; shift ;;
		-h | --help) usage; exit 0 ;;
		*) usage >&2; die "unknown option $1" ;;
	esac
done

if [ -n "$destdir" ]; then
	mkdir -p "$destdir"
	destdir=$(cd "$destdir" && pwd)
	load=0
elif [ "$(id -u)" -ne 0 ]; then
	die "must run as root (sudo $0 ...)"
fi
[ "$(uname -s)" = Darwin ] || die "the agent package is macOS only"

prefix="$destdir/Library/Application Support/Nightjar"
config="$prefix/agent.env"
plist="$destdir/Library/LaunchDaemons/$LABEL.plist"
isolation_plist="$destdir/Library/LaunchDaemons/$ISOLATION_LABEL.plist"
newsyslog="$destdir/etc/newsyslog.d/nightjar.conf"
logdir="$destdir/var/log/nightjar"
statedir="$destdir/var/db/nightjar"

[ -f "$binary" ] || die "agent binary not found at $binary (cargo build --release -p nightjar-agent)"

owned() {
	if [ "$(id -u)" -eq 0 ]; then chown root:wheel "$@"; fi
}

put_dir() {
	mkdir -p "$2"
	chmod "$1" "$2"
	owned "$2"
}

put_file() {
	tmp="$3.tmp.$$"
	cp "$2" "$tmp"
	chmod "$1" "$tmp"
	owned "$tmp"
	mv -f "$tmp" "$3"
}

existing() {
	[ -f "$config" ] || return 0
	sed -n "s/^$1=//p" "$config" | tail -n 1
}

[ -n "$server" ] || server=$(existing NIGHTJAR_SERVER)
[ -n "$host" ] || host=$(existing NIGHTJAR_HOST)
events=$(existing NIGHTJAR_EVENTS)
rust_log=$(existing RUST_LOG)
[ -n "$rust_log" ] || rust_log=info

if [ -n "$token_file" ]; then
	[ -r "$token_file" ] || die "cannot read $token_file"
	token=$(head -n 1 "$token_file")
elif [ -n "${NIGHTJAR_AGENT_TOKEN:-}" ]; then
	token=$NIGHTJAR_AGENT_TOKEN
else
	token=$(existing NIGHTJAR_AGENT_TOKEN)
	if [ -z "$token" ] && [ -t 0 ]; then
		printf 'Agent token: ' >&2
		stty -echo
		trap 'stty echo' EXIT INT TERM
		IFS= read -r token || true
		stty echo
		trap - EXIT INT TERM
		echo >&2
	fi
fi

[ -n "$server" ] || die "no server URL: pass --server https://..."
case $server in
	https://*) ;;
	http://localhost* | http://127.0.0.1*) ;;
	http://*) echo "install.sh: warning: $server is plain HTTP, so the token crosses the network in clear text" >&2 ;;
	*) die "server URL must start with https:// or http://" ;;
esac
for v in "$server" "$token" "$host" "$events" "$rust_log"; do
	case $v in *[[:space:]]*) die "values must not contain whitespace" ;; esac
done
[ "${#token}" -ge 24 ] || die "agent token missing or shorter than 24 characters"

put_dir 0755 "$prefix"
put_dir 0755 "$prefix/bin"
put_dir 0755 "$destdir/Library/LaunchDaemons"
put_dir 0755 "$destdir/etc/newsyslog.d"
put_dir 0750 "$logdir"
put_dir 0700 "$statedir"
put_dir 0700 "$statedir/spool"

put_file 0755 "$binary" "$prefix/bin/nightjar-agent"
put_file 0755 "$here/nightjar-agent-launch" "$prefix/bin/nightjar-agent-launch"
put_file 0755 "$here/uninstall.sh" "$prefix/uninstall.sh"
put_file 0644 "$here/agent.env.example" "$prefix/agent.env.example"
put_file 0644 "$here/$LABEL.plist" "$plist"
put_file 0644 "$here/$ISOLATION_LABEL.plist" "$isolation_plist"
put_file 0644 "$here/nightjar.newsyslog.conf" "$newsyslog"

if [ ! -f "$logdir/agent.log" ]; then
	: >"$logdir/agent.log"
	chmod 0640 "$logdir/agent.log"
	owned "$logdir/agent.log"
fi

tmp=$(umask 077 && mktemp "$prefix/.agent.env.XXXXXX")
{
	echo "# Written by install.sh. Root only: holds the agent token."
	echo "NIGHTJAR_SERVER=$server"
	echo "NIGHTJAR_AGENT_TOKEN=$token"
	if [ -n "$host" ]; then echo "NIGHTJAR_HOST=$host"; fi
	if [ -n "$events" ]; then echo "NIGHTJAR_EVENTS=$events"; fi
	echo "RUST_LOG=$rust_log"
} >"$tmp"
chmod 0600 "$tmp"
owned "$tmp"
mv -f "$tmp" "$config"

start_job() {
	if launchctl print "system/$1" >/dev/null 2>&1; then
		launchctl bootout "system/$1" 2>/dev/null || true
		i=0
		while launchctl print "system/$1" >/dev/null 2>&1 && [ "$i" -lt 20 ]; do
			sleep 0.5
			i=$((i + 1))
		done
	fi
	launchctl enable "system/$1"
	launchctl bootstrap system "$2"
}

if [ "$load" -eq 1 ]; then
	start_job "$ISOLATION_LABEL" "$isolation_plist"
	start_job "$LABEL" "$plist"
	echo "Started $LABEL. Logs: /var/log/nightjar/agent.log"
else
	echo "Installed under ${destdir:-/} without starting the LaunchDaemon."
fi

cat <<EOF

The agent needs Full Disk Access before eslogger will run. Either deploy
packaging/macos/nightjar-agent-pppc.mobileconfig through MDM, or add
"$prefix/bin/nightjar-agent" in System Settings, Privacy & Security, Full Disk Access,
then run: sudo launchctl kickstart -k system/$LABEL
EOF
