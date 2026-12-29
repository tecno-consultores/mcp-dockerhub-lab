# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores

.PHONY: all sandbox scenario clean qa-clean help qa-lint qa-unit qa-security qa-all certify

all:
	@./harness/run-lab.sh --json all

sandbox:
	@./harness/run-lab.sh --json sandbox

scenario:
	@test -n "$(SCENARIO)" || { echo "Usage: make scenario SCENARIO=<scenario-name>" >&2; exit 2; }
	@./harness/run-lab.sh --json scenario "$(SCENARIO)"

clean:
	@./harness/run-lab.sh --json clean

qa-clean:
	@bash ./scripts/limpieza.sh

qa-lint:
	@bash ./scripts/qa.sh lint

qa-unit:
	@bash ./scripts/qa.sh unit

qa-security:
	@bash ./scripts/qa.sh security

qa-all:
	@bash ./scripts/qa.sh all

certify:
	@bash ./scripts/qa.sh all
	@bash ./scripts/qa.sh lab

help:
	@./harness/run-lab.sh help
