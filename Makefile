# Entry points for development and for the lab. CI runs the same targets.
SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c

CLAB ?= sudo --preserve-env=ROUTEROS_VERSION,OPNSENSE_RELEASE containerlab
TOPOLOGY := lab/topology.clab.yml
SECRETS := lab/.secrets
ARTIFACTS := lab/artifacts
INVENTORY := ansible/inventory/lab/hosts.yml
SSH_OPTS := --known-hosts $(SECRETS)/known_hosts --accept-new-host-keys

.PHONY: install check lint types test ansible-lint lab-images lab-up lab-configure \
        lab-idempotency lab-test lab-monitoring lab-backup lab-restore lab-lb-drill lab-drill \
        lab-all lab-down

install:
	uv sync --locked

lint:
	uv run ruff format --check .
	uv run ruff check .
	uv run yamllint --strict .
	shellcheck lab/scripts/*.sh lab/images/debian/msp-firstboot

types:
	uv run mypy

test:
	uv run pytest --cov

ansible-lint:
	cd ansible && uv run ansible-lint playbooks/site.yml

check: lint types test ansible-lint

lab-images:
	lab/scripts/build-images.sh

lab-up:
	lab/scripts/setup-secrets.sh
	$(CLAB) deploy --topo $(TOPOLOGY) --reconfigure
	lab/scripts/wait-ready.sh

lab-configure:
	mkdir -p $(ARTIFACTS)
	cd ansible && uv run ansible-playbook playbooks/site.yml | tee ../$(ARTIFACTS)/ansible-first-run.log

# A second run must change nothing; otherwise a role is not idempotent.
lab-idempotency:
	cd ansible && uv run ansible-playbook playbooks/site.yml | tee ../$(ARTIFACTS)/ansible-second-run.log
	! grep -E 'changed=[1-9]' $(ARTIFACTS)/ansible-second-run.log

lab-test:
	uv run msptools reachability -i $(INVENTORY) $(SSH_OPTS) \
		--key $(SECRETS)/id_ed25519 --matrix tests/network/matrix.yml \
		| tee $(ARTIFACTS)/reachability.txt

# Every target up, every alert rule reading live series, nothing firing, Grafana provisioned.
lab-monitoring:
	uv run msptools monitoring-check -i $(INVENTORY) --monitoring-host hq-mon \
		--expect tests/monitoring/expected.yml \
		--grafana-password-file $(SECRETS)/grafana_admin --report-dir $(ARTIFACTS)

lab-backup:
	uv run msptools routeros-backup -i $(INVENTORY) $(SSH_OPTS) \
		--repo $(ARTIFACTS)/router-configs --show-diff

# A backup now, restored into a throwaway server, every table compared with the source.
lab-restore:
	uv run msptools restore-check -i $(INVENTORY) $(SSH_OPTS) --key $(SECRETS)/id_ed25519 \
		--backup-host hq-backup --source sitea-db2 --fresh-backup --report-dir $(ARTIFACTS)

# Stop one application server: clients must see no errors, and the alert must arrive.
lab-lb-drill:
	uv run msptools lb-drill -i $(INVENTORY) $(SSH_OPTS) --key $(SECRETS)/id_ed25519 \
		--balancer sitea-lb --backend sitea-app1 --client sitea-pc --url http://10.20.20.10/ \
		--monitoring-host hq-mon --report-dir $(ARTIFACTS)

# Lose the database primary for good: promote the replica, and the alert must arrive.
lab-drill:
	uv run msptools dr-drill -i $(INVENTORY) $(SSH_OPTS) --key $(SECRETS)/id_ed25519 \
		--primary sitea-db1 --replica sitea-db2 --monitoring-host hq-mon \
		--report-dir $(ARTIFACTS)

lab-all: lab-up lab-configure lab-idempotency lab-test lab-monitoring lab-backup \
        lab-restore lab-lb-drill lab-drill

lab-down:
	$(CLAB) destroy --topo $(TOPOLOGY) --cleanup
