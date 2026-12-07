# feralos-dbus-audit CI/dev image — the same ursine ci/Containerfile
# pattern the feralos and feralos-aports repos carry (Alpine 3.24, musl):
# ONE image, everything from the distro repositories, nothing from a
# foreign base image. Independent: build + vet + test + the static-analysis
# suite run here.
#
#   docker build -t feralos-dbus-audit-ci .
#   docker run --rm feralos-dbus-audit-ci sh -c 'go vet ./... && go test ./...'
FROM alpine:3.24

# The distro repositories ship the Go toolchain + the static-analysis suite
# (community). The LANGUAGE version pin lives in go.mod (`go 1.26.11` — the
# distro toolchain matches it, and the module files stay the single source
# of the language contract).
RUN apk add --no-cache \
    bash ca-certificates curl git go nodejs npm \
    shellcheck typos editorconfig-checker taplo yamllint \
    && rm -rf /var/cache/apk/*

# Pinned Go-language tools: everything the Alpine repositories do not
# package comes from the LANGUAGE package manager, version-pinned (the
# ursine pattern: rustup/npm pins there, go install here) — the SAME
# releases the feralos and feralos-aports images pin. GOTOOLCHAIN=auto
# where the pinned module declares a newer go than the distro ships.
# gitleaks: module path = github.com/zricethezav/gitleaks/v8 (the repo
# moved, the module path did not).
ENV GOBIN=/usr/local/bin
RUN go install github.com/golangci/golangci-lint/cmd/golangci-lint@v1.64.8 \
  && GOTOOLCHAIN=auto go install golang.org/x/vuln/cmd/govulncheck@v1.7.0 \
  && go install github.com/zricethezav/gitleaks/v8@v8.30.1 \
  && golangci-lint version \
  && govulncheck -version \
  && gitleaks version

# Pinned npm tool: the docs lint (ursine pattern — npm registry for the
# one tool neither apk nor go covers).
RUN npm install -g --prefix /usr markdownlint-cli2@0.24.0 \
    && npm cache clean --force

WORKDIR /src

# module layer first (cached until go.mod/go.sum changes)
COPY go.mod go.sum* ./
RUN go mod download

COPY . .

CMD ["sh", "-c", "go vet ./... && go test ./... && go build -o /tmp/feralos-dbus-audit ."]
