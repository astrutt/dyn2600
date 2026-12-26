#!/bin/sh
# Build dyn2600 on this Mac and swap it in on its host.
#   sh update-rodent.sh              # rodent.2600.chat, your login name
#   sh update-rodent.sh you@host     # somewhere else
#   SKIP_TESTS=1 sh update-rodent.sh # skip "go vet" and "go test"
# The service is down for the few seconds the restart takes; Hurricane
# Electric keeps answering DNS meanwhile. The old binary is kept beside the
# new one and put back automatically if the new one does not stay up.
set -eu
HOST="${1:-rodent.2600.chat}"
UNIT=dyn2600
cd "$(dirname "$0")"
test -f ircbot.go || { echo "run this from the dyn2600 source folder"; exit 1; }
# Go: whatever is on PATH, else the copy in ~/sdk/go, else MacPorts.
PATH="$PATH:$HOME/sdk/go/bin:/opt/local/bin:/usr/local/go/bin:/opt/homebrew/bin:$HOME/go/bin:$HOME/.local/bin"
command -v go >/dev/null || { echo "go not found on this Mac (looked in ~/sdk/go/bin and /opt/local/bin); try: sudo port install go"; exit 1; }
echo "==> using $(command -v go): $(go version)"

# One SSH connection for every step, so one password prompt.
CP="/tmp/dyn2600-ssh-$$"
SSH="ssh -o ControlMaster=auto -o ControlPath=$CP -o ControlPersist=300"
trap '$SSH -O exit "$HOST" 2>/dev/null || true; rm -f dyn2600.linux /tmp/dyn2600-remote-$$.sh' EXIT

echo "==> asking $HOST what CPU it has"
case "$($SSH "$HOST" uname -m)" in
  x86_64) ARCH=amd64 ;;
  aarch64 | arm64) ARCH=arm64 ;;
  *) echo "unexpected CPU type on $HOST"; exit 1 ;;
esac

if [ -z "${SKIP_TESTS:-}" ]; then
  echo "==> go vet and go test (about a minute)"
  go vet ./...
  go test -count=1 ./... >/tmp/dyn2600-test-$$.log 2>&1 || { tail -40 /tmp/dyn2600-test-$$.log; echo "tests failed, nothing was changed on $HOST"; exit 1; }
  rm -f /tmp/dyn2600-test-$$.log
fi

VERSION="$(date -u +%Y%m%d)-$(git rev-parse --short HEAD 2>/dev/null || echo nogit)"
[ -z "$(git status --porcelain 2>/dev/null)" ] || VERSION="$VERSION+local"
echo "==> building $VERSION for linux/$ARCH"
CGO_ENABLED=0 GOOS=linux GOARCH=$ARCH go build -trimpath -ldflags "-s -w -X main.version=$VERSION" -o dyn2600.linux .

cat >/tmp/dyn2600-remote-$$.sh <<'REMOTE'
set -eu
NEW="$1" UNIT="$2"
trap 'rm -f "$NEW" "$0"' EXIT
# Where the service really lives, from systemd rather than from memory.
BIN="$(systemctl show -p ExecStart --value "$UNIT" | sed -n 's/.*path=\([^ ;]*\).*/\1/p')"
[ -n "$BIN" ] && [ -x "$BIN" ] || { echo "cannot find the $UNIT binary from its systemd unit"; exit 1; }
chmod 0755 "$NEW"
echo "    binary:  $BIN"
echo "    running: $("$BIN" version 2>&1 || true)"
NEWV="$("$NEW" version 2>&1)" || { echo "the new binary does not run on this machine; nothing was changed"; exit 1; }
echo "    new:     $NEWV"
BAK="$BIN.prev-$(date -u +%Y%m%d%H%M%S)"
cp -p "$BIN" "$BAK"
install -m 0755 "$NEW" "$BIN.new"
mv -f "$BIN.new" "$BIN"
systemctl restart "$UNIT"
sleep 5
P1="$(systemctl show -p MainPID --value "$UNIT")"
sleep 4
P2="$(systemctl show -p MainPID --value "$UNIT")"
if ! systemctl is-active -q "$UNIT" || [ "$P1" = 0 ] || [ "$P1" != "$P2" ]; then
  echo "!!! the new version did not stay up; putting the old one back"
  journalctl -u "$UNIT" -n 30 --no-pager || true
  cp -p "$BAK" "$BIN.new" && mv -f "$BIN.new" "$BIN"
  systemctl restart "$UNIT"
  sleep 3
  systemctl --no-pager --lines=5 status "$UNIT" || true
  exit 1
fi
journalctl -u "$UNIT" -n 12 --no-pager || true
echo
echo "OK: $UNIT is running the new version."
echo "To go back:  sudo cp -p $BAK $BIN && sudo systemctl restart $UNIT"
REMOTE

echo "==> copying to $HOST"
scp -q -o ControlPath="$CP" dyn2600.linux "$HOST:/tmp/dyn2600.new.$$"
scp -q -o ControlPath="$CP" /tmp/dyn2600-remote-$$.sh "$HOST:/tmp/dyn2600-remote.$$.sh"
echo "==> installing and restarting (sudo may ask for your password on $HOST)"
$SSH -t "$HOST" "sudo sh /tmp/dyn2600-remote.$$.sh /tmp/dyn2600.new.$$ $UNIT"
