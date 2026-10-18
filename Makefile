# One command per step (spec section 13.2).  Targets marked (root) call
# sudo themselves and need Mininet; everything else runs as a normal user.
#
#   make test                         unit + local swarm tests, no Mininet needed
#   make test PYTHON=~/venv38/bin/python
#   make analyze plots RESULTS=results/dev

PYTHON  ?= python3
RESULTS ?= results
RUNS    ?= 3
N       ?= 16
SUDO    ?= sudo

.DEFAULT_GOAL := help
.PHONY: help testfile manifest test topo demo experiments analyze plots evidence \
        diagrams figures clean

help:  ## list the targets
	@awk 'BEGIN {FS = ":.*## "} /^[a-z]+:.*## / {printf "  make %-12s %s\n", $$1, $$2}' $(MAKEFILE_LIST)
	@echo "  variables: PYTHON=$(PYTHON) RESULTS=$(RESULTS) RUNS=$(RUNS) N=$(N)"

testfile:  ## data/file50.bin, the deterministic 50 MiB test file
	bash scripts/make_testfile.sh

manifest: testfile  ## data/file50.manifest.json from the test file
	$(PYTHON) -m common.manifest create data/file50.bin -o data/file50.manifest.json

test:  ## pytest: unit tests and the local 127.0.0.1 swarm
	$(PYTHON) -m pytest -q tests

topo:  ## (root) N-leecher topology and the Mininet CLI
	$(SUDO) $(PYTHON) -m topo.topo --n $(N)

demo: testfile  ## (root) scripted live proof of concept
	$(SUDO) $(PYTHON) -m demo.run_demo

experiments: manifest  ## (root) E1-E3 matrix, RUNS runs per cell, resumable
	$(SUDO) $(PYTHON) -m experiments.run_experiment --exp all --runs $(RUNS) --out $(RESULTS)/ --resume

analyze:  ## RESULTS/results.csv, summary.csv, summary_table.md
	$(PYTHON) -m experiments.analyze --results $(RESULTS)

plots:  ## RESULTS/figures/*.png|pdf from summary.csv
	$(PYTHON) -m experiments.plot --results $(RESULTS)

evidence:  ## (root) routing evidence and the three packet captures
	$(SUDO) bash evidence/show_routing.sh
	$(SUDO) bash evidence/capture_demo.sh

diagrams:  ## docs/architecture and docs/message_flow (svg + png)
	$(PYTHON) docs/make_diagrams.py

figures:  ## docs/screenshots/*.png from pcaps/ (tshark, not as root)
	$(PYTHON) docs/make_capture_figures.py

# Removes only results/dev*, __pycache__ and .pytest_cache; never results/raw,
# pcaps/ or data/.  Prints every path it removes.
clean:  ## remove dev results and Python caches
	find results -mindepth 1 -maxdepth 1 -type d -name 'dev*' -print -exec rm -r {} + 2>/dev/null || true
	find . \( -path ./results -o -path ./data -o -path ./pcaps -o -path ./.git \) -prune -o \
	    -type d \( -name __pycache__ -o -name .pytest_cache \) -prune -print -exec rm -r {} +
