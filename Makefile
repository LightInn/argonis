VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION)

.PHONY: build build-arm64 test unit perf vet lint clean

build:
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "$(LDFLAGS)" -o argonis ./cmd/argonis

build-arm64:
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags "$(LDFLAGS)" -o argonis-arm64 ./cmd/argonis

# Les tests, puis les mesures réelles comparées aux budgets (tools/perf) : une modification
# qui fait régresser la taille, la mémoire ou le CPU échoue comme un test.
test: unit perf

unit:
	go test ./...

perf:
	tools/perf/measure.sh

vet:
	go vet ./...

lint:
	golangci-lint run ./...

clean:
	rm -f argonis argonis-arm64
