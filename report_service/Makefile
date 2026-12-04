# Makefile for the Security Reports service
# Run every target from this folder, e.g.  make install && make build
SERVICE  := report_service
PORT     := 5006
ROOT     := ..
VENV     := $(ROOT)/venv
PY       := $(VENV)/bin/python
PYTHON3  ?= python3
IMAGE    := report-service:sprint2

.DEFAULT_GOAL := help
.PHONY: help install build test coverage lint run package docker-build profile profile-baseline compare plans clean

help:   ## list the targets
	@grep -E '^[a-z-]+:.*##' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*## "} {printf "  make %-13s %s\n", $$1, $$2}'

$(PY):
	$(PYTHON3) -m venv $(VENV)

install: $(PY)   ## create the virtual environment and install runtime + build/test dependencies
	$(PY) -m pip install --quiet --upgrade pip
	$(PY) -m pip install --quiet -r $(ROOT)/requirements.txt -r $(ROOT)/requirements-dev.txt
	@echo "dependencies installed in $(VENV)"

build: install   ## full PyBuilder build: clean, stage, flake8, pytest, sdist + wheel
	$(VENV)/bin/pyb

test: install   ## run only the pytest suite (temporary database, nothing in database/security.db is touched)
	$(PY) -m pytest tests -v

coverage: install   ## pytest with line + branch coverage of this service and shared/
	$(PY) -m pytest tests -q --cov=$(SERVICE) --cov=shared --cov-branch --cov-report=term-missing --cov-report=html:target/htmlcov

lint: install   ## flake8 style report
	$(PY) -m flake8 --max-line-length=120 --ignore=E402,E241,E265 --exclude=tests,target,.pybuilder $(ROOT)/$(SERVICE) || true

run: install   ## start this service (needs the .env file in the project root)
	cd $(ROOT) && $(PY) $(SERVICE)/app.py

package: build   ## list the packaged artifacts PyBuilder produced
	@find target/dist -name '*.whl' -o -name '*.tar.gz'

docker-build:   ## build the Docker image for this service (context is the project root)
	docker build -f Dockerfile -t $(IMAGE) $(ROOT)

profile-baseline: install   ## profile the Sprint I code (cProfile, line_profiler, memory_profiler, wall clock)
	$(PY) -I $(ROOT)/profiling/run_profile.py $(SERVICE) all --variant baseline

profile: install   ## profile the optimised code with the same workload
	$(PY) -I $(ROOT)/profiling/run_profile.py $(SERVICE) all --variant current

compare:   ## before/after table from the saved profiling results
	$(PY) $(ROOT)/profiling/compare.py $(SERVICE)

plans: install   ## EXPLAIN QUERY PLAN before/after the new indexes
	$(PY) -I $(ROOT)/profiling/explain_plans.py

clean:   ## remove build output, caches and the PyBuilder plugin environment
	rm -rf target .pybuilder .pytest_cache .coverage htmlcov
	find . -name __pycache__ -type d -prune -exec rm -rf {} +
