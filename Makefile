# Common tasks. `make` lists them.
.DEFAULT_GOAL := help
.PHONY: help build test lint fmt web demo integration ci

help: ## List tasks
	@awk -F ':.*## ' '/^[a-z-]+:.*## / { printf "  make %-12s %s\n", $$1, $$2 }' $(MAKEFILE_LIST)

build: ## Build the CLI and the broker
	cargo build --workspace

test: ## Run every Rust test
	cargo test --workspace --all-features --locked

lint: ## Check formatting, lints, and the example policies
	cargo fmt --all -- --check
	cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
	cargo run --quiet -p keyden-cli -- policy lint examples/policies

fmt: ## Format the Rust code
	cargo fmt --all

web: ## Rebuild the console bundle that the broker embeds
	npm ci --prefix web
	npm run build --prefix web

demo: ## Run the walkthrough against a mock API
	./scripts/demo.sh

integration: ## Run the Docker suite with Vault
	docker compose -f deploy/docker-compose.test.yml up -d --build
	./scripts/itest.sh; status=$$?; \
	  docker compose -f deploy/docker-compose.test.yml down -v; exit $$status

ci: lint test ## What CI checks, except Docker and the console
	./scripts/demo.sh --auto
	./scripts/test-git.sh
	./scripts/test-install.sh
