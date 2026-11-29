# Entry points for development.
SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c

.PHONY: install check lint types test ansible-lint

install:
	uv sync --locked

lint:
	uv run ruff format --check .
	uv run ruff check .
	uv run yamllint --strict .

types:
	uv run mypy

test:
	uv run pytest --cov

ansible-lint:
	cd ansible && uv run ansible-lint playbooks/site.yml

check: lint types test ansible-lint
