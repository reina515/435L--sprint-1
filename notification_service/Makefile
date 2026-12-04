# makefile for the notification service, run "make <target>" from this folder
# on windows use git bash for test, coverage and run, example: make package PY="py -3.10"

SERVICE := notification_service
NAME    := notification-alert-service
VERSION := 2.0.0
PORT    := 5008
PY      ?= python
IMAGE   := reina/$(SERVICE):$(VERSION)

.DEFAULT_GOAL := help

# shows the targets
help:
	@echo Targets: install build test coverage package run clean docker-build docker-run

# installs the packages the service needs
install:
	$(PY) -m pip install -r ../requirements.txt
	$(PY) -m pip install -r ../requirements-dev.txt

# runs the pybuilder build (it also runs the tests)
build:
	pyb

# runs the tests of this service
test:
	cd .. && PYTHONPATH=. $(PY) -m pytest $(SERVICE) -v

# runs the tests with coverage
coverage:
	cd .. && PYTHONPATH=. $(PY) -m pytest $(SERVICE) --cov=$(SERVICE) --cov=shared --cov-report=term-missing --cov-report=html:$(SERVICE)/target/htmlcov

# starts the service
run:
	cd .. && PYTHONPATH=. $(PY) $(SERVICE)/app.py

# makes a zip of the service in target/
package:
	$(PY) ../tools/package_service.py $(SERVICE) $(VERSION)

# deletes the build and test files
clean:
	$(PY) -c "import shutil; [shutil.rmtree(p,ignore_errors=True) for p in ['target','.pybuilder','__pycache__','tests/__pycache__','.pytest_cache']]"
	@echo cleaned

# builds the docker image
docker-build:
	docker build -t $(IMAGE) -f Dockerfile ..

# runs the container with the .env file
docker-run:
	docker run --rm -p $(PORT):$(PORT) --env-file ../.env --name $(SERVICE) $(IMAGE)

.PHONY: help install build test coverage run package clean docker-build docker-run
