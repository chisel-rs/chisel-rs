VERSION=$(shell git describe --abbrev=0 --tags)
BUILD=$(shell git rev-parse HEAD)
GODIR=upstream/chisel
DIRBASE=$(CURDIR)/build
DIR=${DIRBASE}/${VERSION}/${BUILD}/bin

LDFLAGS=-ldflags "-s -w ${XBUILD} -buildid=${BUILD} -X github.com/jpillora/chisel/share.BuildVersion=${VERSION}"

GOFILES=`go list ./...`
GOFILESNOTEST=`go list ./... | grep -v test`

all:
	@cd ${GODIR} && goreleaser build --skip-validate --single-target --config .github/goreleaser.yml

freebsd: lint ${DIR}
	cd ${GODIR} && env CGO_ENABLED=0 GOOS=freebsd GOARCH=amd64 go build -trimpath ${LDFLAGS} ${GCFLAGS} ${ASMFLAGS} -o ${DIR}/chisel-freebsd_amd64 .

linux: lint ${DIR}
	cd ${GODIR} && env CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath ${LDFLAGS} ${GCFLAGS} ${ASMFLAGS} -o ${DIR}/chisel-linux_amd64 .

windows: lint ${DIR}
	cd ${GODIR} && env CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath ${LDFLAGS} ${GCFLAGS} ${ASMFLAGS} -o ${DIR}/chisel-windows_amd64 .

darwin: ${DIR}
	cd ${GODIR} && env CGO_ENABLED=0 GOOS=darwin GOARCH=amd64 go build -trimpath ${LDFLAGS} ${GCFLAGS} ${ASMFLAGS} -o ${DIR}/chisel-darwin_amd64 .

docker:
	@docker build ${GODIR}

dep: ## Get the dependencies
	@go install github.com/goreleaser/goreleaser/v2@latest
	@go install github.com/boumenot/gocover-cobertura@latest
	@cd ${GODIR} && go mod tidy

lint: ## Lint the files
	@cd ${GODIR} && go fmt ${GOFILES}
	@cd ${GODIR} && go vet ${GOFILESNOTEST}

${DIR}:
	mkdir -p ${DIR}

test: ${DIR} ## Run unit tests
	@cd ${GODIR} && go test -coverprofile=${DIR}/coverage.out -race -short ${GOFILESNOTEST}
	@cd ${GODIR} && go tool cover -html=${DIR}/coverage.out -o ${DIR}/coverage.html
	@gocover-cobertura < ${DIR}/coverage.out > ${DIR}/coverage.xml

release: lint test
	cd ${GODIR} && goreleaser release --config .github/goreleaser.yml

clean:
	rm -rf ${DIRBASE}/*

.PHONY: all freebsd linux windows docker dep lint test release clean

# go vet with GOOS=windows and GOOS=darwin over conformance/ and upstream/chisel (crs-2wq).
.PHONY: cross-vet
cross-vet:
	scripts/cross-vet

.PHONY: conformance
conformance:
	cd conformance && go run ./cmd/matrix

# Matrix plus the ratchet gate. CI runs it as ratchet-stable.
.PHONY: ratchet
ratchet: conformance
	cd conformance && go run ./cmd/ratchet

# The ratchet with every test run twice (COUNT=2), so a test that flaps is
# reported as FLAKY instead of passing or failing at random (what CI runs).
.PHONY: ratchet-stable
ratchet-stable:
	COUNT=2 $(MAKE) ratchet

# Run every test twice (COUNT=2), add each combo's stable unlisted passes to
# its expectations file (sorted, never removing a line; flaky or once-seen
# tests are not added), then gate. COMBO= and SLOW=1 work as usual.
.PHONY: ratchet-update
ratchet-update:
	COUNT=2 $(MAKE) conformance
	cd conformance && go run ./cmd/ratchet -update

# Decision 0005 §5: the whole parity suite again, with every Rust binary started with
# --extended, against the same expectations (results in conformance/results/extended).
.PHONY: ratchet-extended
ratchet-extended:
	EXTENDED=1 $(MAKE) ratchet

# Decision 0005 §6: the extension suite, conformance/ext, against conformance/expectations/ext.
.PHONY: ratchet-ext
ratchet-ext:
	EXT=1 $(MAKE) ratchet

# Go-chisel coverage gap report: conformance/coverage/report.md (see conformance/coverage/README.md).
.PHONY: coverage
coverage:
	cd conformance && go run ./cmd/coverage

# Rust line coverage, as CI's `Rust coverage` job measures it (crs-cctq): needs cargo-llvm-cov.
# Reports in target/coverage/ (HTML, lcov); prints the per-crate table, then fails under 90%.
COVERAGE_IGNORE := (^|/)(tests|fuzz|vendor)/
.PHONY: coverage-rust
coverage-rust:
	cargo llvm-cov clean --workspace
	cargo llvm-cov --no-report --workspace --no-fail-fast || true
	cargo llvm-cov --no-report --no-fail-fast -p chisel-rs-client --features vpn || true
	cargo llvm-cov --no-report --no-fail-fast -p chisel-rs --features ext || true
	cargo llvm-cov --no-report --no-fail-fast -p chisel-rs --features vpn --test tun_fd || true
	cargo llvm-cov --no-report --no-fail-fast -p chisel-rs-core -p chisel-rs-server -p chisel-rs-client -p chisel-rs-ext-example --features chisel-rs-ext-example/ext || true
	mkdir -p target/coverage
	cargo llvm-cov report --lcov --output-path target/coverage/lcov.info --ignore-filename-regex '$(COVERAGE_IGNORE)'
	cargo llvm-cov report --html --output-dir target/coverage --ignore-filename-regex '$(COVERAGE_IGNORE)'
	python3 scripts/coverage-summary target/coverage/lcov.info
	cargo llvm-cov report --fail-under-lines 90 --ignore-filename-regex '$(COVERAGE_IGNORE)'

# Opt-in slow lane (default keepalive and other long timers): docs/slow-lane.md.
.PHONY: ratchet-slow
ratchet-slow:
	SLOW=1 $(MAKE) ratchet

# The Rust API docs with rustdoc warnings denied, as CI builds them (crs-14d).
.PHONY: doc
doc:
	RUSTDOCFLAGS='-D warnings' cargo doc --no-deps --workspace --all-features

# The container topology suite (e2e/, docs/e2e-containers.md): chisel across isolated Docker
# networks. E2E_BASE_IMAGE picks the containers' base (default ubuntu:24.04, as CI's runner);
# use the release of your own host if its glibc is newer.
# The cargo output directory: CARGO_TARGET_DIR may put it outside the repo, so ask cargo.
TARGET_DIR = $(shell cargo metadata --format-version 1 --no-deps | python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')

.PHONY: e2e-build
e2e-build:
	mkdir -p e2e/bin
	cargo build --release --features vpn
	cp $(TARGET_DIR)/release/chisel e2e/bin/chisel-rs
	cd upstream/chisel && CGO_ENABLED=0 go build -o ../../e2e/bin/chisel-go .
	cd e2e && CGO_ENABLED=0 go build -o bin/probe ./probe

.PHONY: e2e
e2e: e2e-build
	cd e2e && E2E=1 go test -count=1 -v ./...

# The negative control must fail when every container shares one network.
.PHONY: e2e-flat
e2e-flat: e2e-build
	@cd e2e && E2E=1 E2E_COMPOSE_OVERRIDE=compose.flat.yaml go test -count=1 -run NegativeControl ./... 2>&1 | tee /dev/stderr | grep -q 'directly' && echo 'e2e-flat: the control failed on the flat topology, as it must'
