#!/bin/sh
# Root half of the dyn2600 install on rodent. Run:  sudo sh install-rodent.sh
# Same steps as `make install`, minus the build (Go lives in ~astrutt/.local,
# which root's PATH does not have), plus the rodent config and service start.
set -eu
cd "$(dirname "$0")"
test -x ./dyn2600 || { echo "build ./dyn2600 first"; exit 1; }

id dyn2600 >/dev/null 2>&1 || useradd --system --home /var/lib/dyn2600 --shell /usr/sbin/nologin dyn2600
install -m 0755 dyn2600 /usr/local/bin/dyn2600
install -d -m 0750 -g dyn2600 /etc/dyn2600
if [ ! -f /etc/dyn2600/config.toml ]; then
    install -m 0640 -g dyn2600 config.rodent.toml /etc/dyn2600/config.toml
fi
install -m 0644 deploy/dyn2600.service /etc/systemd/system/dyn2600.service
systemctl daemon-reload
systemctl enable --now dyn2600
sleep 2
systemctl --no-pager --lines=15 status dyn2600 || true
dig @172.26.7.24 dyn.2600.chat SOA +norec +short || true
