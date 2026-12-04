# =============================================================================
# Makefile - Security Playbook and Response Automation Service (Service 9, port 5009)
# Owner: Hayam Itani (Sprint 2)
#
# Run every target from THIS folder:   make help
# Needs GNU make (Windows: winget install ezwinports.make) and the project venv (../venv).
# The recipes only call Python, so they work in PowerShell/cmd and in Linux/macOS/WSL shells.
# =============================================================================

SERVICE := playbook_service
NAME    := playbook-service
VERSION := 2.0.0

# Use the project's virtual environment when it exists, otherwise "python"/"pyb" from the PATH.
ifeq ($(OS),Windows_NT)
    VENV_BIN := ../venv/Scripts
else
    VENV_BIN := ../venv/bin
endif
ifneq ($(wildcard $(VENV_BIN)/python*),)
    PYTHON ?= "$(VENV_BIN)/python"
    PYB    ?= "$(VENV_BIN)/pyb"
else
    PYTHON ?= python
    PYB    ?= pyb
endif

.DEFAULT_GOAL := help
.PHONY: help install test coverage build package run clean

help:
	@echo Targets for $(NAME) $(VERSION), run from the $(SERVICE) folder:
	@echo   make install - install the runtime and development dependencies into the venv
	@echo   make test - run the pytest suite against a temporary test database
	@echo   make coverage - tests with coverage, HTML report in target/reports/coverage_html
	@echo   make build - PyBuilder: clean, stage sources, tests + coverage, assemble target/dist
	@echo   make package - PyBuilder build plus the installable wheel and source distribution
	@echo   make run - start the service locally on port 5009 - needs ../.env
	@echo   make clean - delete target/, test caches and coverage data

install:
	$(PYTHON) -m pip install -r ../requirements.txt -r ../requirements-dev.txt

test:
	$(PYTHON) -m pytest

coverage:
	$(PYTHON) -m pytest --cov --cov-config=.coveragerc --cov-report=term-missing --cov-report=html

build:
	$(PYB) --no-venvs clean package

package:
	$(PYB) --no-venvs clean publish

run:
	$(PYTHON) app.py

clean:
	$(PYTHON) -c "import pathlib, shutil; [shutil.rmtree(p, ignore_errors=True) for p in ['target', '.pytest_cache', *pathlib.Path('.').rglob('__pycache__')]]; pathlib.Path('.coverage').unlink(missing_ok=True); print('Removed target/, .pytest_cache, __pycache__ folders and .coverage')"
