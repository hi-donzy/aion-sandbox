.PHONY: build build-windows test vet check clean

BINARY := bin/aion-sandbox
WIN_BINARY := bin/aion-sandbox.exe

build:
	@mkdir -p bin
	go build -o $(BINARY) ./cmd/aion-sandbox

build-windows:
	@mkdir -p bin
	GOOS=windows GOARCH=amd64 go build -o $(WIN_BINARY) ./cmd/aion-sandbox

test:
	go test -race ./...

vet:
	go vet ./...

check: vet test build build-windows

clean:
	rm -rf bin
