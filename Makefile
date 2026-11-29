# Entry points for development.
SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c

.PHONY: install check lint types test

install:
	uv sync --locked

lint:
	uv run ruff format --check .
	uv run ruff check .

types:
	uv run mypy

test:
	uv run pytest --cov

check: lint types test
