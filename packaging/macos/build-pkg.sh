#!/bin/sh
# Builds dist/nightjar-agent-<version>.pkg. Unsigned unless signing identities are given.
set -eu

LABEL=io.github.joemunene-by.nightjar.agent
ISOLATION_LABEL=io.github.joemunene-by.nightjar.isolation
PKG_ID=$LABEL.pkg
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)

usage() {
	cat <<EOF
Usage: $0 [options]

  --binary PATH           agent binary (default: target/release/nightjar-agent)
  --notices FILE          licence notices of the libraries in the binary
  --out DIR               output directory (default: target/pkg)
  --sign-app IDENTITY     codesign the agent, e.g. "Developer ID Application: Name (TEAMID)"
  --sign-installer ID     sign the .pkg, e.g. "Developer ID Installer: Name (TEAMID)"
EOF
}

binary="$repo/target/release/nightjar-agent"
out="$repo/target/pkg"
notices='' sign_app='' sign_installer=''
while [ $# -gt 0 ]; do
	case $1 in
		--binary) binary=${2:?}; shift 2 ;;
		--notices) notices=${2:?}; shift 2 ;;
		--out) out=${2:?}; shift 2 ;;
		--sign-app) sign_app=${2:?}; shift 2 ;;
		--sign-installer) sign_installer=${2:?}; shift 2 ;;
		-h | --help) usage; exit 0 ;;
		*) usage >&2; exit 1 ;;
	esac
done

[ -f "$binary" ] || { echo "build-pkg.sh: no binary at $binary (cargo build --release -p nightjar-agent)" >&2; exit 1; }
version=$(sed -n 's/^version = "\(.*\)"$/\1/p' "$repo/Cargo.toml" | head -n 1)
[ -n "$version" ] || { echo "build-pkg.sh: could not read the workspace version" >&2; exit 1; }
archs=$(lipo -archs "$binary" | tr ' ' ',')

work=$(mktemp -d "${TMPDIR:-/tmp}/nightjar-pkg.XXXXXX")
trap 'rm -rf "$work"' EXIT
# The payload holds only the Nightjar directory, so installing never rewrites the modes or
# owners of shared parents such as /Library/Application Support (root:admin). postinstall
# copies the LaunchDaemon plist and newsyslog config from share/ into place.
app="$work/root"

mkdir -p "$app/bin" "$app/share" "$work/scripts" "$work/components"
cp "$binary" "$app/bin/nightjar-agent"
cp "$here/nightjar-agent-launch" "$app/bin/nightjar-agent-launch"
cp "$here/uninstall.sh" "$app/uninstall.sh"
cp "$here/agent.env.example" "$app/agent.env.example"
cp "$here/$LABEL.plist" "$here/$ISOLATION_LABEL.plist" "$app/share/"
cp "$here/nightjar.newsyslog.conf" "$app/share/nightjar.newsyslog.conf"
cp "$repo/LICENSE" "$app/share/LICENSE"
if [ -n "$notices" ]; then cp "$notices" "$app/share/THIRD_PARTY_LICENSES.txt"; fi
cp "$here/scripts/preinstall" "$here/scripts/postinstall" "$work/scripts/"

find "$app" -type d -exec chmod 0755 {} +
find "$app" -type f -exec chmod 0644 {} +
chmod 0755 "$app/bin/nightjar-agent" "$app/bin/nightjar-agent-launch" "$app/uninstall.sh" "$work/scripts/preinstall" "$work/scripts/postinstall"

if [ -n "$sign_app" ]; then
	codesign --force --timestamp --options runtime --identifier "$LABEL" --sign "$sign_app" "$app/bin/nightjar-agent"
fi

pkgbuild --root "$app" --scripts "$work/scripts" --identifier "$PKG_ID" --version "$version" \
	--install-location "/Library/Application Support/Nightjar" --ownership recommended "$work/components/nightjar-agent-component.pkg"

sed -e "s/@VERSION@/$version/g" -e "s/@ARCHS@/$archs/g" "$here/distribution.xml" >"$work/distribution.xml"
mkdir -p "$out"
product="$out/nightjar-agent-$version.pkg"
if [ -n "$sign_installer" ]; then
	productbuild --distribution "$work/distribution.xml" --package-path "$work/components" --sign "$sign_installer" "$product"
else
	productbuild --distribution "$work/distribution.xml" --package-path "$work/components" "$product"
fi

echo "Built $product ($archs, version $version)"
echo "Designated requirement of the packaged agent (paste into the PPPC profile's CodeRequirement):"
codesign -d -r- "$app/bin/nightjar-agent" 2>&1 | sed -n 's/^#* *designated => //p'
