VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION)
# grpcnotrace : grpc (tiré par SCALIBR) sans golang.org/x/net/trace, qui importe html/template.
# Avec la copie des gabarits (internal/tmpl), plus rien n'appelle MethodByName : l'éditeur de
# liens élimine les méthodes inutilisées, 5,8 Mo de binaire. Mêmes étiquettes partout où le
# binaire est construit (Dockerfile, release.yml, tools/perf) ; cmd/argonis/deps_test.go le vérifie.
TAGS := grpcnotrace

.PHONY: build build-arm64 test unit perf locks vet lint clean

build:
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -tags "$(TAGS)" -ldflags "$(LDFLAGS)" -o argonis ./cmd/argonis

build-arm64:
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -tags "$(TAGS)" -ldflags "$(LDFLAGS)" -o argonis-arm64 ./cmd/argonis

# Les tests, puis les mesures réelles comparées aux budgets (tools/perf) : une modification
# qui fait régresser la taille, la mémoire ou le CPU échoue comme un test.
test: unit perf

unit:
	go test ./...

perf:
	tools/perf/measure.sh

# Verrous d'écriture avec les vrais binaires : le dashboard pendant un rapprochement, le collecteur
# pendant l'envoi d'un gros secondaire (environ 1 min 30).
locks:
	tools/perf/locks.sh

vet:
	go vet ./...

lint:
	golangci-lint run ./...

clean:
	rm -f argonis argonis-arm64
