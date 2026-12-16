GO   ?= go
BIN  ?= assets

.PHONY: build scrape enum readme fmt vet test tools tools-deep clean data

build:
	$(GO) build -o $(BIN) .

scrape: build
	./$(BIN) scrape

enum: build
	./$(BIN) enum

readme: build
	./$(BIN) readme

fmt:
	$(GO) fmt ./...

vet:
	$(GO) vet ./...

test:
	$(GO) test -race ./...

tools:
	$(GO) install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
	$(GO) install github.com/projectdiscovery/httpx/cmd/httpx@latest
	$(GO) install github.com/projectdiscovery/naabu/v2/cmd/naabu@latest
	$(GO) install github.com/projectdiscovery/dnsx/cmd/dnsx@latest
	$(GO) install github.com/projectdiscovery/tlsx/cmd/tlsx@latest

tools-deep: tools
	$(GO) install github.com/projectdiscovery/alterx/cmd/alterx@latest
	$(GO) install github.com/owasp-amass/amass/v4/cmd/amass@v4.2.0

# Check out (or update) the data branch at results/. The branch is replaced on
# every CI run, so updating resets results/ to it; refuse if there are local changes.
data:
	@git fetch -q origin +data:refs/remotes/origin/data
	@if [ -e results/.git ] && ! git -C results rev-parse -q --git-dir >/dev/null 2>&1; then \
		echo "results/ points at a moved repository; repairing the worktree link"; \
		git worktree repair results || exit 1; \
	fi
	@if [ -e results/.git ]; then \
		if [ -n "$$(git -C results status --porcelain)" ] && [ "$(FORCE)" != 1 ]; then \
			echo "results/ has local changes; commit/copy them or run 'make data FORCE=1' to discard"; exit 1; \
		fi; \
		git -C results checkout -q -B data origin/data && git -C results reset -q --hard origin/data; \
	elif [ -e results ]; then \
		echo "results/ exists but is not a data checkout; move it away first"; exit 1; \
	else \
		git worktree add -q -B data results origin/data; \
	fi
	@echo "results/ is at data branch $$(git -C results rev-parse --short HEAD)"

clean:
	rm -f $(BIN)
