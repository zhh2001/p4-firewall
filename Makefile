P4C ?= p4c-bm2-ss
PYTHON ?= python3
GO ?= go

BUILD_DIR := build
P4_SOURCE := p4/firewall.p4
P4_JSON := $(BUILD_DIR)/firewall.json
P4INFO := $(BUILD_DIR)/firewall.p4info.txtpb
CONTROLLER := $(BUILD_DIR)/firewall-controller
CONTROLLER_SOURCES := $(wildcard controller/*.go)

.PHONY: all build test clean

all: build

build: $(P4_JSON) $(P4INFO) $(CONTROLLER)

$(P4_JSON) $(P4INFO) &: $(P4_SOURCE)
	@mkdir -p $(BUILD_DIR)
	$(P4C) --std p4-16 --Werror \
		--p4runtime-files $(P4INFO) \
		-o $(P4_JSON) $(P4_SOURCE)

$(CONTROLLER): $(CONTROLLER_SOURCES) go.mod go.sum
	@mkdir -p $(BUILD_DIR)
	$(GO) build -o $(CONTROLLER) ./controller

test: build
	$(GO) test ./...
	$(GO) vet ./...
	$(PYTHON) -m compileall -q mininet tests
	$(PYTHON) -m unittest discover -s tests -p 'test_*.py' -v

clean:
	rm -rf -- $(BUILD_DIR)
	find mininet tests -type d -name __pycache__ -prune -exec rm -rf -- {} +
