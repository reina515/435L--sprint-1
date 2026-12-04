"""
PyBuilder build configuration - Security Playbook and Response Automation Service (Service 9, port 5009)
Owner: Hayam Itani (Sprint 2)

Run from this folder with the project venv active (the Makefile wraps these):
    pyb --no-venvs                    full build: clean, stage sources, pytest + coverage, package, publish
    pyb --no-venvs run_unit_tests     only the pytest suite (with coverage)
    pyb clean                         delete target/

Why "staging": the service imports the project's shared/ package and shared/db.py reads
database/schema.sql, so the build copies exactly those three things into target/staging and packages
that folder. Nothing outside this service folder is modified. database/ gets an empty __init__.py in the
staging copy and schema.sql is named as package data, so the installed wheel has the schema next to
shared/, where shared/db.py looks for it.

Why "--no-venvs": the project already has its own virtual environment (../venv), so PyBuilder reuses it
instead of creating and re-installing two extra ones under target/ on every clean build. PyBuilder then
prints a warning that its *own* coverage plugin may be unreliable; that plugin is not used here
(coverage is measured by pytest-cov in run_unit_tests below).

Generated files (everything goes under target/, which `pyb clean` / `make clean` deletes):
    target/staging/                         sources that get packaged
    target/reports/pytest_junit.xml         test results (JUnit XML)
    target/reports/coverage.xml             coverage (Cobertura XML)
    target/reports/coverage_html/index.html coverage (browsable)
    target/dist/playbook-service-2.0.0/     packaged service with the generated setup.py
    target/dist/playbook-service-2.0.0/dist/*.whl and *.tar.gz   installable artefacts
"""
import os
import shutil
import subprocess
import sys

from pybuilder.core import Author, before, init, task, use_plugin
from pybuilder.errors import BuildFailedException

use_plugin("python.core")         # source layout, the build lifecycle (prepare ... publish)
use_plugin("python.distutils")    # generates setup.py, builds the sdist and the wheel

SERVICE_PACKAGE = "playbook_service"

name = "playbook-service"
version = "2.0.0"                 # 1.x = Sprint 1, 2.x = Sprint 2
summary = "Security Playbook and Response Automation Service - Security Incident Detection and Response Management System"
description = ("Flask microservice that manages incident response playbooks and their ordered response "
               "actions (Pending -> In Progress -> Completed), enforcing step order and notifying the "
               "assigned responders (EECE 435L final project).")
authors = [Author("Hayam Itani", "")]
url = "https://github.com/reina515/435L--sprint-1"
requires_python = ">=3.11"
default_task = ["clean", "publish"]


@init
def set_properties(project):
    """Project metadata, dependencies and folders."""
    project.depends_on_requirements("../requirements.txt")         # Flask, PyJWT, bcrypt, ...
    project.build_depends_on("pytest")
    project.build_depends_on("pytest-cov")

    project.set_property("dir_source_main_python", "target/staging")
    project.set_property("dir_source_unittest_python", "tests")
    # Sprint 2: the recommendation rules are a data file, so they are named here to be packaged too
    project.include_file(SERVICE_PACKAGE, "recommendation_rules.json")
    project.include_file("database", "schema.sql")                 # data file: the tables are created from it
    project.set_property("distutils_commands", ["sdist", "bdist_wheel"])
    project.set_property("distutils_classifiers", [
        "Programming Language :: Python :: 3.11",
        "Framework :: Flask",
        "Private :: Do Not Upload",
    ])


@before("prepare")
def stage_sources(project, logger):
    """Copy this service, shared/ and database/schema.sql into target/staging."""
    root = os.path.abspath(os.path.join(project.basedir, ".."))
    staging = project.expand_path("$dir_source_main_python")
    shutil.rmtree(staging, ignore_errors=True)
    skip = shutil.ignore_patterns("tests", "target", "__pycache__", "*.pyc", ".*", "build.py",
                                  "Makefile", "Dockerfile*", "pytest.ini")
    shutil.copytree(project.basedir, os.path.join(staging, SERVICE_PACKAGE), ignore=skip)
    shutil.copytree(os.path.join(root, "shared"), os.path.join(staging, "shared"), ignore=skip)
    os.makedirs(os.path.join(staging, "database"))
    shutil.copy2(os.path.join(root, "database", "schema.sql"), os.path.join(staging, "database"))
    open(os.path.join(staging, "database", "__init__.py"), "w").close()   # makes database/ a package
    logger.info("Staged %s, shared and database/schema.sql in %s", SERVICE_PACKAGE, staging)


@task("run_unit_tests", description="Run the pytest suite with coverage (controlled test configuration)")
def run_pytest(project, logger):
    """Fails the build if any test fails; writes JUnit and coverage reports to target/reports."""
    reports = project.expand_path("$dir_reports")
    os.makedirs(reports, exist_ok=True)
    command = [sys.executable, "-m", "pytest",
               "--junitxml", os.path.join(reports, "pytest_junit.xml"),
               "--cov", "--cov-config=.coveragerc", "--cov-report=term",
               "--cov-report=xml:" + os.path.join(reports, "coverage.xml"),
               "--cov-report=html:" + os.path.join(reports, "coverage_html")]
    logger.info("Running: %s", " ".join(command))
    result = subprocess.run(command, cwd=project.basedir)
    if result.returncode != 0:
        raise BuildFailedException("pytest reported failures (exit code %d)" % result.returncode)
