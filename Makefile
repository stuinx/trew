.PHONY: check test build build-linux clean

VERSION ?= v0.1.0-dev
LDFLAGS := -s -w -X main.version=$(VERSION)
LINUX_BINARIES := trew-linux-amd64 trew-linux-arm64

check:
	go vet ./...
	go test -race -count=1 ./...

test:
	go test -race -count=1 ./...

build:
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o bin/trew ./cmd/trew

build-linux: $(addprefix bin/,$(LINUX_BINARIES))

$(addprefix bin/,$(LINUX_BINARIES)):
	mkdir -p $(@D)
	CGO_ENABLED=0 GOOS=linux GOARCH=$(@F:trew-linux-%=%) go build -trimpath -ldflags "$(LDFLAGS)" -o $@ ./cmd/trew

clean:
	rm -rf bin dist
