# Image d'Argonis pour Kubernetes (collecteur + dashboard dans la même image).
#   docker build --build-arg VERSION=v0.3.0 -t ghcr.io/lightinn/argonis:v0.3.0 .
# Compilation sur l'architecture du runner (Go cross-compile) : sans --platform, la
# variante arm64 était compilée sous émulation QEMU, environ 20 min de CI.
# Version exacte, celle de la ligne toolchain de go.mod : internal/tmpl est la copie du
# html/template de ce Go (TestToolchainPinned le vérifie). Le test de la copie échoue si
# elle ne correspond pas à la bibliothèque standard de l'image.
FROM --platform=$BUILDPLATFORM golang:1.27.5 AS build
ARG VERSION=dev
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN go test ./internal/tmpl
ARG TARGETOS TARGETARCH
RUN CGO_ENABLED=0 GOOS=${TARGETOS:-linux} GOARCH=${TARGETARCH:-amd64} \
    go build -trimpath -tags grpcnotrace -ldflags "-s -w -X main.version=${VERSION}" -o /out/argonis ./cmd/argonis

FROM alpine:3.25
# git : clonage des dépôts d'infrastructure surveillés (ARGONIS_BUMP_REPOS).
RUN apk add --no-cache ca-certificates git tzdata \
 && adduser -D -u 65532 -h /var/lib/argonis argonis \
 && mkdir -p /var/lib/argonis/tmp && chown -R 65532:65532 /var/lib/argonis
COPY --from=build /out/argonis /usr/local/bin/argonis
USER 65532:65532
ENV ARGONIS_DB=/var/lib/argonis/argonis.db \
    ARGONIS_TMP_DIR=/var/lib/argonis/tmp \
    ARGONIS_BUMP_DIR=/var/lib/argonis/repos \
    ARGONIS_LISTEN=0.0.0.0:8484 \
    HOME=/var/lib/argonis
EXPOSE 8484
ENTRYPOINT ["/usr/local/bin/argonis"]
CMD ["serve"]
