#!/bin/bash
# Builds the Linux packages of Blowfish² for AdiIRC (AdiIRC under Wine). Runs in WSL or on Linux with Docker.
#   packaging/linux/package-linux.sh <version> <repo root>
# Needs build/plugin (made by build.ps1). Output in <repo>/build:
#   blowfish2-adiirc_<v>_all.deb            Ubuntu / Debian
#   blowfish2-adiirc-<v>-1.noarch.rpm       Fedora (built in a fedora container)
#   blowfish2-adiirc-<v>-linux.tar.gz       any other distribution: run ./blowfish2-adiirc install from the folder
# The packages put the plugin in /usr/share/blowfish2-adiirc and add the command blowfish2-adiirc, which each user
# runs to install the plugin into their AdiIRC (a package cannot reach into a user's Wine prefix).
set -euo pipefail

VERSION="$1"
ROOT="$(cd "$2" && pwd)"
PLUGIN="$ROOT/build/plugin"
OUT="$ROOT/build"
SRC="$ROOT/packaging/linux"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
for f in Fish2.dll Fish2.Core.dll BouncyCastle.Cryptography.dll; do
  [ -f "$PLUGIN/$f" ] || { echo "missing $PLUGIN/$f (run build.ps1 first)" >&2; exit 1; }
done

SUMMARY="Blowfish² encryption for AdiIRC under Wine"
DESC_DEB=" Installs the Blowfish² plugin into AdiIRC running under Wine (plain Wine,
 Bottles, Lutris, PlayOnLinux, CrossOver or a portable AdiIRC). Blowfish² is
 the authenticated, forward-secret and post-quantum successor to FiSH and is
 spoken by cpIRC; the plugin works next to FiSH 10.
 .
 After installing the package, run blowfish2-adiirc install as yourself."

# the shared payload: /usr/share/blowfish2-adiirc + /usr/bin/blowfish2-adiirc
stage() { # <root>
  local r="$1"
  mkdir -p "$r/usr/share/blowfish2-adiirc" "$r/usr/bin" "$r/usr/share/doc/blowfish2-adiirc"
  cp "$PLUGIN/Fish2.dll" "$PLUGIN/Fish2.Core.dll" "$PLUGIN/BouncyCastle.Cryptography.dll" "$r/usr/share/blowfish2-adiirc/"
  cp "$ROOT/README.md" "$ROOT/LICENSE" "$r/usr/share/blowfish2-adiirc/"
  echo "$VERSION" > "$r/usr/share/blowfish2-adiirc/VERSION"
  cp "$SRC/blowfish2-adiirc" "$r/usr/bin/blowfish2-adiirc"
  cp "$ROOT/README.md" "$r/usr/share/doc/blowfish2-adiirc/"
  find "$r" -type d -exec chmod 755 {} +
  find "$r" -type f -exec chmod 644 {} +
  chmod 755 "$r/usr/bin/blowfish2-adiirc"
}

POSTMSG='echo "Blowfish² for AdiIRC: run  blowfish2-adiirc install  as yourself (with AdiIRC closed) to add it to your AdiIRC; blowfish2-adiirc update after an upgrade."'

# ---------- .deb ----------
DEB="$WORK/deb"
stage "$DEB"
{
  echo "Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/"
  echo "Upstream-Name: Blowfish² for AdiIRC"
  echo "Source: https://github.com/Taoism/blowfish-squared"
  echo
  echo "Files: *"
  echo "License: MIT"
  echo
  sed 's/^$/./; s/^/ /' "$ROOT/LICENSE"
} > "$DEB/usr/share/doc/blowfish2-adiirc/copyright"
chmod 644 "$DEB/usr/share/doc/blowfish2-adiirc/copyright"
mkdir -p "$DEB/DEBIAN"
SIZE_KB=$(du -sk "$DEB" --exclude=DEBIAN | cut -f1)
cat > "$DEB/DEBIAN/control" <<EOF
Package: blowfish2-adiirc
Version: $VERSION
Architecture: all
Maintainer: Taoism <366831+Taoism@users.noreply.github.com>
Installed-Size: $SIZE_KB
Depends: python3
Suggests: wine | winehq-stable | winehq-staging | winehq-devel
Section: net
Priority: optional
Homepage: https://github.com/Taoism/blowfish-squared
Description: $SUMMARY
$DESC_DEB
EOF
printf '#!/bin/sh\nset -e\nif [ "$1" = configure ]; then %s; fi\n' "$POSTMSG" > "$DEB/DEBIAN/postinst"
chmod 644 "$DEB/DEBIAN/control"; chmod 755 "$DEB/DEBIAN/postinst"
dpkg-deb --root-owner-group -Zxz --build "$DEB" "$OUT/blowfish2-adiirc_${VERSION}_all.deb" >/dev/null

# ---------- tar.gz ----------
TGZ="$WORK/blowfish2-adiirc-$VERSION"
mkdir -p "$TGZ"
cp "$PLUGIN/Fish2.dll" "$PLUGIN/Fish2.Core.dll" "$PLUGIN/BouncyCastle.Cryptography.dll" "$ROOT/README.md" "$ROOT/LICENSE" "$TGZ/"
cp "$SRC/blowfish2-adiirc" "$TGZ/"
echo "$VERSION" > "$TGZ/VERSION"
chmod 644 "$TGZ"/*; chmod 755 "$TGZ/blowfish2-adiirc"
tar -C "$WORK" --owner=0 --group=0 -czf "$OUT/blowfish2-adiirc-$VERSION-linux.tar.gz" "blowfish2-adiirc-$VERSION"

# ---------- .rpm (in a fedora container) ----------
RPM="$WORK/rpm"
mkdir -p "$RPM/SOURCES/payload" "$RPM/SPECS"
stage "$RPM/SOURCES/payload"
cat > "$RPM/SPECS/blowfish2-adiirc.spec" <<EOF
Name:           blowfish2-adiirc
Version:        $VERSION
Release:        1
Summary:        $SUMMARY
License:        MIT
URL:            https://github.com/Taoism/blowfish-squared
BuildArch:      noarch
Requires:       python3
Suggests:       wine

%description
Installs the Blowfish² plugin into AdiIRC running under Wine (plain Wine,
Bottles, Lutris, PlayOnLinux, CrossOver or a portable AdiIRC). Blowfish² is
the authenticated, forward-secret and post-quantum successor to FiSH and is
spoken by cpIRC; the plugin works next to FiSH 10.

After installing the package, run blowfish2-adiirc install as yourself.

%install
cp -a %{_sourcedir}/payload/. %{buildroot}/

%files
%license /usr/share/blowfish2-adiirc/LICENSE
%doc /usr/share/doc/blowfish2-adiirc/README.md
/usr/bin/blowfish2-adiirc
/usr/share/blowfish2-adiirc

%post
if [ "\$1" = 1 ]; then $POSTMSG; fi

%changelog
* $(LC_ALL=C date '+%a %b %d %Y') Taoism <366831+Taoism@users.noreply.github.com> - $VERSION-1
- Blowfish² for AdiIRC $VERSION
EOF
docker run --rm -e HOST_IDS="$(id -u):$(id -g)" -v "$RPM:/rpm" fedora:latest bash -c \
  'dnf -y -q install rpm-build >/dev/null 2>&1 && rpmbuild -bb --define "_topdir /rpm" --define "__brp_mangle_shebangs %{nil}" /rpm/SPECS/blowfish2-adiirc.spec >/rpm/log 2>&1; r=$?; chown -R "$HOST_IDS" /rpm; [ $r = 0 ] || cat /rpm/log; exit $r'
cp "$RPM/RPMS/noarch/blowfish2-adiirc-$VERSION-1.noarch.rpm" "$OUT/"
ls -l "$OUT"/blowfish2-adiirc*"$VERSION"*
