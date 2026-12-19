#!/bin/sh
# Removes the Nightjar agent and every file install.sh or the .pkg put down, and nothing else.
set -eu

LABEL=io.github.joemunene-by.nightjar.agent
ISOLATION_LABEL=io.github.joemunene-by.nightjar.isolation
PKG_ID=io.github.joemunene-by.nightjar.agent.pkg
PF_ANCHOR=com.apple/000.com.nightjar

usage() {
	cat <<EOF
Usage: sudo $0 [--keep-data] [--destdir DIR]

  --keep-data    keep /var/db/nightjar (undelivered spool and quarantined files)
  --destdir DIR  remove from under DIR instead of /, without launchctl or pfctl (for testing)
EOF
}

die() {
	echo "uninstall.sh: $*" >&2
	exit 1
}

destdir='' keep_data=0
while [ $# -gt 0 ]; do
	case $1 in
		--keep-data) keep_data=1; shift ;;
		--destdir) destdir=${2:?--destdir needs a value}; shift 2 ;;
		-h | --help) usage; exit 0 ;;
		*) usage >&2; die "unknown option $1" ;;
	esac
done

if [ -n "$destdir" ]; then
	[ -d "$destdir" ] || die "$destdir does not exist"
	destdir=$(cd "$destdir" && pwd)
elif [ "$(id -u)" -ne 0 ]; then
	die "must run as root (sudo $0)"
fi

if [ -z "$destdir" ]; then
	for job in "$LABEL" "$ISOLATION_LABEL"; do
		if launchctl print "system/$job" >/dev/null 2>&1; then
			launchctl bootout "system/$job" || true
		fi
	done
	# A host isolated by the agent stays cut off unless its pf anchor is flushed and the pf
	# enable reference it took is released.
	if pfctl -a "$PF_ANCHOR" -s rules 2>/dev/null | grep -q .; then
		pfctl -a "$PF_ANCHOR" -F rules 2>/dev/null || true
		echo "Released network isolation (pf anchor $PF_ANCHOR)."
	fi
	if [ -f /var/db/nightjar/pf.token ]; then
		pfctl -X "$(cat /var/db/nightjar/pf.token)" 2>/dev/null || true
	fi
fi

rm -f "$destdir/Library/LaunchDaemons/$LABEL.plist" "$destdir/Library/LaunchDaemons/$ISOLATION_LABEL.plist"
# Kept data must not isolate the host if the agent is installed again.
rm -f "$destdir/var/db/nightjar/isolation.saved.pf" "$destdir/var/db/nightjar/pf.token"
rm -f "$destdir/etc/newsyslog.d/nightjar.conf"
rm -f "$destdir/var/run/nightjar-agent.pid"
rm -rf "$destdir/Library/Application Support/Nightjar"
rm -rf "$destdir/var/log/nightjar"
if [ "$keep_data" -eq 0 ]; then
	rm -rf "$destdir/var/db/nightjar"
else
	echo "Kept $destdir/var/db/nightjar."
fi

if [ -z "$destdir" ] && pkgutil --pkg-info "$PKG_ID" >/dev/null 2>&1; then
	pkgutil --forget "$PKG_ID" >/dev/null
fi

echo "Nightjar agent removed. Remove its Full Disk Access entry in System Settings if one was added by hand."
