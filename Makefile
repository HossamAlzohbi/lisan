.PHONY: build test check bench demo

build:
	go build -trimpath -o lisan ./cmd/lisan

test:
	go test -race ./...

# Everything CI checks.
check:
	test -z "$$(gofmt -l .)"
	go vet ./...
	go test -race -count=1 ./...
	go run ./cmd/lisan attacks validate attacks

bench: build
	./lisan bench

demo: build
	./lisan scan --target demo --demo-level 2
