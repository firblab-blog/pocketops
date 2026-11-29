#!/usr/bin/env bash
# =============================================================================
# build-deb.sh: assemble the pocketops .deb for the CardputerZero (arm64).
# =============================================================================
# Usage: packaging/build-deb.sh <aarch64 pocketops binary>
#          <aarch64 pocketops-secrets binary> <output dir> [<SBOM>]
#
# Ships both binaries: pocketops, and pocketops-secrets for scripting the
# store on the device. Checks each before packaging it: it must be an
# AArch64 ELF and need no glibc newer than the device's (2.41, Debian 13),
# so a toolchain change can never ship a package that won't start. Every file in the package comes
# from packaging/ in the repo. Timestamps come from the last commit
# (SOURCE_DATE_EPOCH) so rebuilds of the same commit are identical.
# The optional CycloneDX SBOM (from cargo-cyclonedx) is copied next to the
# .deb as pocketops_<version>_arm64.cdx.json; it is not installed. It
# describes pocketops; pocketops-secrets uses a subset of the same crates.
#
# Optional environment: PACKAGE_MAINTAINER ("Name <email>"), PACKAGE_HOMEPAGE.
# Needs: dpkg-deb, readelf (binutils), git, sha256sum.
# =============================================================================
set -euo pipefail

usage() { echo "usage: $0 <aarch64 pocketops binary> <aarch64 pocketops-secrets binary> <output dir> [<SBOM>]" >&2; exit 2; }
[ $# -eq 3 ] || [ $# -eq 4 ] || usage
bin=$1
secrets_bin=$2
out=$3
sbom=${4:-}
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/.." && pwd)
max_glibc=2.41

check_binary() {
  local b=$1 needed
  [ -f "$b" ] || { echo "no binary at $b" >&2; exit 1; }
  # grep -c, not -q: reading all input can't SIGPIPE readelf under pipefail.
  readelf -h "$b" | grep -c 'Machine:.*AArch64' >/dev/null \
    || { echo "$b is not an AArch64 ELF" >&2; exit 1; }
  needed=$(readelf -W --dyn-syms "$b" | grep -o 'GLIBC_[0-9.]*' | sed 's/GLIBC_//' | sort -uV | tail -1)
  if [ -n "$needed" ] && [ "$(printf '%s\n%s\n' "$needed" "$max_glibc" | sort -V | tail -1)" != "$max_glibc" ]; then
    echo "$b needs glibc $needed; the device has $max_glibc" >&2
    exit 1
  fi
  echo "$(basename "$b"): AArch64, needs glibc ${needed:-none} (device: $max_glibc)"
}
check_binary "$bin"
check_binary "$secrets_bin"

[ -z "$sbom" ] || [ -f "$sbom" ] || { echo "no SBOM at $sbom" >&2; exit 1; }
[ -f "$here/pocketops.png" ] || { echo "missing packaging/pocketops.png" >&2; exit 1; }

version=$(sed -n '/^\[workspace.package\]/,/^\[/s/^version *= *"\(.*\)"/\1/p' "$root/Cargo.toml")
[ -n "$version" ] || { echo "no version in Cargo.toml" >&2; exit 1; }
SOURCE_DATE_EPOCH=$(git -C "$root" log -1 --format=%ct)
export SOURCE_DATE_EPOCH
maintainer=${PACKAGE_MAINTAINER:-pocketops maintainers <pocketops@example.invalid>}
homepage=${PACKAGE_HOMEPAGE:-}

name=pocketops_${version}_arm64
tree=$(mktemp -d)
trap 'rm -rf "$tree"' EXIT
pkg=$tree/$name
install -d "$pkg/DEBIAN" "$pkg/usr/bin" "$pkg/usr/lib/pocketops" \
  "$pkg/usr/share/APPLaunch/applications" "$pkg/usr/share/APPLaunch/share/images" \
  "$pkg/usr/share/doc/pocketops/fonts"
install -m 0755 "$bin" "$pkg/usr/bin/pocketops"
install -m 0755 "$secrets_bin" "$pkg/usr/bin/pocketops-secrets"
install -m 0755 "$here/launch" "$pkg/usr/lib/pocketops/launch"
install -m 0644 "$here/pocketops.desktop" "$pkg/usr/share/APPLaunch/applications/pocketops.desktop"
install -m 0644 "$here/pocketops.png" "$pkg/usr/share/APPLaunch/share/images/pocketops.png"
sed "s|@HOMEPAGE@|${homepage:-the pocketops source repository}|" "$here/copyright" \
  > "$pkg/usr/share/doc/pocketops/copyright"
chmod 0644 "$pkg/usr/share/doc/pocketops/copyright"
# The binary includes glyphs rendered from JetBrains Mono (OFL 1.1), whose
# licence travels with it.
install -m 0644 "$here/../assets/fonts/OFL.txt" "$pkg/usr/share/doc/pocketops/fonts/OFL.txt"

size=$(du -sk "$pkg/usr" | cut -f1)
sed -e "s|@VERSION@|$version|" -e "s|@MAINTAINER@|$maintainer|" -e "s|@SIZE@|$size|" \
  -e "s|@HOMEPAGE@|$homepage|" "$here/control.in" \
  | { if [ -z "$homepage" ]; then grep -v '^Homepage: *$'; else cat; fi; } \
  > "$pkg/DEBIAN/control"
find "$pkg" -exec touch -h -d "@$SOURCE_DATE_EPOCH" {} +

mkdir -p "$out"
dpkg-deb --root-owner-group -Zxz --build "$pkg" "$out/$name.deb" >/dev/null
dpkg-deb --info "$out/$name.deb"
dpkg-deb --contents "$out/$name.deb"
(cd "$out" && sha256sum "$name.deb" | tee "$name.deb.sha256")
if [ -n "$sbom" ]; then
  install -m 0644 "$sbom" "$out/$name.cdx.json"
  echo "SBOM: $out/$name.cdx.json"
fi
