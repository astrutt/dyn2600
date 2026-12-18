VERSION := $(shell date -u +%Y%m%d)
GOFLAGS := -trimpath -ldflags "-s -w -X main.version=$(VERSION)"

build:
	CGO_ENABLED=0 go build $(GOFLAGS) -o dyn2600 .

test:
	go vet ./...
	go test -race -count=1 ./...

# Run as root on the server.
install: build
	id dyn2600 >/dev/null 2>&1 || useradd --system --home /var/lib/dyn2600 --shell /usr/sbin/nologin dyn2600
	install -m 0755 dyn2600 /usr/local/bin/dyn2600
	install -d -m 0750 -g dyn2600 /etc/dyn2600
	test -f /etc/dyn2600/config.toml || install -m 0640 -g dyn2600 config.example.toml /etc/dyn2600/config.toml
	install -m 0644 deploy/dyn2600.service /etc/systemd/system/dyn2600.service
	systemctl daemon-reload
	@echo "Edit /etc/dyn2600/config.toml, then: systemctl enable --now dyn2600"

.PHONY: build test install
