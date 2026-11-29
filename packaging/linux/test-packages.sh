#!/bin/bash
# Installs the built packages in throwaway Ubuntu, Debian and Fedora containers and runs blowfish2-adiirc against
# fake Wine prefixes (plain ~/.wine, a portable AdiIRC, a Bottles bottle): list, install, a running AdiIRC,
# uninstall (config.ini byte-identical again), update, package removal. Also the tar.gz on Debian.
#   packaging/linux/test-packages.sh <version> <repo root>
set -euo pipefail
VERSION="$1"
ROOT="$(cd "$2" && pwd)"
B="$ROOT/build"

inner() { # runs inside the container as root; $1 = how to install, $2 = how to remove
cat <<'EOS'
set -euo pipefail
fail() { echo "FAIL: $*"; exit 1; }
id tester >/dev/null 2>&1 || useradd -m tester
EOS
echo "$1"
cat <<'EOS'
command -v blowfish2-adiirc >/dev/null || fail "command not installed"
[ -f /usr/share/blowfish2-adiirc/Fish2.dll ] || fail "plugin files not installed"
set +e; blowfish2-adiirc list >/dev/null 2>&1; r=$?; set -e
[ $r = 5 ] || fail "root was not refused ($r)"
cp /t/as-tester.sh /home/tester/ && chown tester /home/tester/as-tester.sh
su tester -c "BIN=blowfish2-adiirc bash /home/tester/as-tester.sh"
EOS
echo "$2"
cat <<'EOS'
[ ! -e /usr/bin/blowfish2-adiirc ] || fail "command left after removal"
[ ! -e /usr/share/blowfish2-adiirc ] || fail "files left after removal"
echo "PASS"
EOS
}

cat > "$B/as-tester.sh" <<'EOS'
set -euo pipefail
fail() { echo "FAIL: $*"; exit 1; }
cd ~
mkprefix() { mkdir -p "$1/drive_c/users/tester/AppData/Local" "$1/drive_c/windows" "$1/dosdevices"; touch "$1/system.reg"; ln -sfn ../drive_c "$1/dosdevices/c:"; }
mkprefix ~/.wine
mkprefix ~/.local/share/bottles/bottles/AdiIRC
A=~/.wine/drive_c/users/tester/AppData/Local/AdiIRC
P="$HOME/.wine/drive_c/Program Files/AdiIRC"
O=~/.local/share/bottles/bottles/AdiIRC/drive_c/users/tester/AppData/Local/AdiIRC
mkdir -p "$A" "$P" "$O" "$A/Plugins"
printf '\xef\xbb\xbf[Main]\r\nNick=tester\r\n\r\n[Plugins]\r\nn0=Plugins\\Other.dll\r\n\r\n[Colors]\r\nColor_1=0,0,0\r\n' > "$A/config.ini"
cp "$A/config.ini" ~/orig.ini
touch "$P/AdiIRC.exe"; printf '[Main]\nNick=portable\n' > "$P/config.ini"
printf '[Main]\n' > "$O/config.ini"
# another plugin's BouncyCastle, newer than ours (file version 99.x): must be neither replaced nor removed
python3 - "$(dirname "$(readlink -f "$(command -v $BIN)")")" "$A/Plugins/BouncyCastle.Cryptography.dll" <<'PY'
import sys, pathlib
src = pathlib.Path(sys.argv[1]) / "BouncyCastle.Cryptography.dll"
if not src.exists():
    src = pathlib.Path("/usr/share/blowfish2-adiirc/BouncyCastle.Cryptography.dll")
d = bytearray(src.read_bytes()); i = d.find(b"\xbd\x04\xef\xfe")
d[i + 10:i + 12] = (99).to_bytes(2, "little")
pathlib.Path(sys.argv[2]).write_bytes(d)
PY
cp "$A/Plugins/BouncyCastle.Cryptography.dll" ~/bc-other.dll

n=$($BIN list | wc -l); [ "$n" = 3 ] || { $BIN list; fail "list found $n folders, not 3"; }
$BIN list | grep -q "Program Files/AdiIRC  (Wine prefix" || fail "portable copy not listed"
set +e; $BIN install </dev/null >/dev/null 2>&1; r=$?; set -e
[ $r = 2 ] || fail "several folders without a choice should stop ($r)"

$BIN install "$A"
for f in Fish2.dll Fish2.Core.dll BouncyCastle.Cryptography.dll; do [ -f "$A/Plugins/$f" ] || fail "$f not copied"; done
cmp -s "$A/Plugins/Fish2.dll" /usr/share/blowfish2-adiirc/Fish2.dll 2>/dev/null || fail "Fish2.dll differs"
grep -q $'^n1=Plugins\\\\Fish2.dll\r$' "$A/config.ini" || { cat -A "$A/config.ini"; fail "not registered"; }
head -c3 "$A/config.ini" | od -An -tx1 | grep -q "ef bb bf" || fail "BOM lost"
$BIN list | grep "$A" | grep -q "Blowfish² " || fail "list does not show the install"

# a running AdiIRC in that prefix (Wine shows the Windows path in the command line)
bash -c 'exec -a "C:\\Program Files\\AdiIRC\\AdiIRC.exe" sleep 30' &
pid=$!; sleep 0.5
$BIN list | grep "Program Files/AdiIRC" | grep -q "AdiIRC running" || { $BIN list; fail "running portable AdiIRC not seen"; }
kill $pid; wait $pid 2>/dev/null || true
WINEPREFIX=$HOME/.wine bash -c 'exec -a "C:\\Program Files\\Other\\AdiIRC.exe" sleep 30' &
pid=$!; sleep 0.5
set +e; $BIN uninstall "$A" </dev/null >/dev/null 2>&1; r=$?; set -e
[ $r = 3 ] || fail "uninstall while AdiIRC runs should stop ($r)"
kill $pid; wait $pid 2>/dev/null || true

# update: an older version installed
echo "0.1.0" > "$A/Plugins/Blowfish2/version"
$BIN update | grep -q "updated to" || fail "update did not update"
grep -q "^$($BIN version)\$" "$A/Plugins/Blowfish2/version" || fail "version not updated"

$BIN uninstall "$A"
cmp -s ~/orig.ini "$A/config.ini" || { cat -A "$A/config.ini"; fail "config.ini not byte-identical after uninstall"; }
[ ! -e "$A/Plugins/Fish2.dll" ] || fail "Fish2.dll left"
cmp -s ~/bc-other.dll "$A/Plugins/BouncyCastle.Cryptography.dll" || fail "the other plugin's newer BouncyCastle was replaced or removed"
[ -f "$A/config.ini.before-blowfish2" ] || fail "no backup"

# portable copy
$BIN install "$P" >/dev/null
grep -q 'Fish2.dll' "$P/config.ini" || fail "portable not registered"
$BIN uninstall "$P" >/dev/null
[ ! -e "$P/Plugins/BouncyCastle.Cryptography.dll" ] || fail "own BouncyCastle left"
echo "tester checks passed"
EOS

run() { # <image> <install> <remove>
  local img="$1"
  inner "$2" "$3" > "$B/inner.sh"
  echo "=== $img"
  docker run --rm -v "$B:/t:ro" "$img" bash /t/inner.sh > "$B/out.txt" 2>&1 || FAILED="$FAILED $img"
  tail -4 "$B/out.txt"
}
FAILED=""
DEB=/t/blowfish2-adiirc_${VERSION}_all.deb
RPM=/t/blowfish2-adiirc-${VERSION}-1.noarch.rpm
APT_IN="export DEBIAN_FRONTEND=noninteractive; apt-get update -qq >/dev/null; apt-get install -y -qq $DEB >/dev/null 2>&1 || apt-get install -y $DEB"
APT_RM="apt-get purge -y -qq blowfish2-adiirc >/dev/null"
run ubuntu:24.04 "$APT_IN" "$APT_RM"
run debian:12 "$APT_IN" "$APT_RM"
run debian:trixie "$APT_IN" "$APT_RM"
run fedora:latest "dnf -y -q install $RPM util-linux shadow-utils diffutils >/dev/null 2>&1 || dnf -y install $RPM util-linux shadow-utils diffutils" "dnf -y -q remove blowfish2-adiirc >/dev/null"

# the tar.gz, run from its folder
echo "=== tar.gz on debian:12"
docker run --rm -v "$B:/t:ro" debian:12 bash -c "
set -e; apt-get update -qq >/dev/null; apt-get install -y -qq python3 >/dev/null 2>&1; useradd -m tester
su tester -c 'cd ~ && tar xzf /t/blowfish2-adiirc-$VERSION-linux.tar.gz && cd blowfish2-adiirc-$VERSION && ./blowfish2-adiirc version &&
  mkdir -p ~/.wine/drive_c/users/tester/AppData/Local/AdiIRC && touch ~/.wine/system.reg && printf \"[Main]\n\" > ~/.wine/drive_c/users/tester/AppData/Local/AdiIRC/config.ini &&
  ./blowfish2-adiirc install && grep -q Fish2.dll ~/.wine/drive_c/users/tester/AppData/Local/AdiIRC/config.ini && ./blowfish2-adiirc uninstall && echo PASS'
" > "$B/out.txt" 2>&1 || FAILED="$FAILED tar.gz"
tail -3 "$B/out.txt"
rm -f "$B/inner.sh" "$B/as-tester.sh" "$B/out.txt"
if [ -n "$FAILED" ]; then echo "FAILED:$FAILED"; exit 1; fi
echo "all package tests passed"
