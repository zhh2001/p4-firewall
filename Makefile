P4C ?= p4c-bm2-ss
PYTHON ?= python3
GO ?= go
SUDO ?= sudo

BUILD_DIR := build
P4_SOURCE := p4/firewall.p4
P4_JSON := $(BUILD_DIR)/firewall.json
P4INFO := $(BUILD_DIR)/firewall.p4info.txtpb
CONTROLLER := $(BUILD_DIR)/firewall-controller
CONTROLLER_SOURCES := $(wildcard controller/*.go)
PYTHON_UNIT_TESTS := tests.test_pipeline tests.test_controller tests.test_runtime

.PHONY: all build run test test-unit test-integration clean

all: build

build: $(P4_JSON) $(P4INFO) $(CONTROLLER)

run: build
	$(SUDO) env PYTHONDONTWRITEBYTECODE=1 $(PYTHON) -m firewall_runtime

$(P4_JSON) $(P4INFO) &: $(P4_SOURCE)
	@mkdir -p $(BUILD_DIR)
	$(P4C) --std p4-16 --Werror \
		--p4runtime-files $(P4INFO) \
		-o $(P4_JSON) $(P4_SOURCE)

$(CONTROLLER): $(CONTROLLER_SOURCES) go.mod go.sum
	@mkdir -p $(BUILD_DIR)
	$(GO) build -o $(CONTROLLER) ./controller

test: test-unit test-integration

test-unit: build
	$(GO) test ./...
	$(GO) vet ./...
	$(PYTHON) -m compileall -q firewall_runtime.py tests
	$(PYTHON) -m unittest $(PYTHON_UNIT_TESTS) -v

test-integration: build
	$(SUDO) env PYTHONDONTWRITEBYTECODE=1 $(PYTHON) -m tests.test_integration -v

clean:
	rm -rf -- $(BUILD_DIR) __pycache__
	find tests -type d -name __pycache__ -prune -exec rm -rf -- {} +
