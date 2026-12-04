# build file for the Asset Management service, i run it from this folder with "pyb" or "make build"
# order is: clean -> copy the sources -> flake8 -> pytest -> build the package
import os
import shutil
import subprocess
import sys

from pybuilder.core import Author, before, init, task, use_plugin

# plugins: core stuff, flake8 for style and distutils to make the sdist and wheel
use_plugin("python.core")
use_plugin("python.flake8")
use_plugin("python.distutils")

SERVICE = "asset_service"          # the only line that differs between my three build.py files
name = "asset-service"
version = "2.0.0"
summary = "Security Incident Response System - Asset Management service"
authors = [Author("Hamed Bou Saleh", "hamed@example.com")]
license = "MIT"
default_task = ["clean", "analyze", "run_pytest", "publish"]


@init
def initialize(project):
    # PyBuilder packages whatever is in dir_source_main_python. The service imports "shared" from the
    # project root, so the stage_sources task below copies shared/ and this service into target/stage.
    project.set_property("dir_source_main_python", "target/stage")
    project.set_property("dir_source_unittest_python", "tests")
    project.set_property("flake8_max_line_length", 120)
    project.set_property("flake8_break_build", False)  # report style issues but do not fail the build
    project.set_property("flake8_ignore", "E402,E241,E265")  # E402: app.py adds the project root to sys.path first; E241/E265: aligned permission table
    for package, pinned in (("Flask", "3.1.3"), ("PyJWT", "2.10.1"), ("bcrypt", "4.3.0"),
                            ("cryptography", "45.0.7"), ("requests", "2.32.5"), ("python-dotenv", "1.1.1")):
        project.depends_on(package, "==" + pinned)
    for tool in ("pytest", "pytest-cov", "flake8"):
        project.build_depends_on(tool)


@before("prepare", only_once=True)
def stage_sources(project, logger):
    root = os.path.abspath(os.path.join(project.basedir, ".."))
    stage = os.path.join(project.basedir, "target", "stage")
    shutil.rmtree(stage, ignore_errors=True)
    os.makedirs(stage)
    skip = shutil.ignore_patterns("__pycache__", "*.pyc", ".*", "tests", "target", "build.py", "Makefile", "Dockerfile")
    for package in ("shared", SERVICE):
        shutil.copytree(os.path.join(root, package), os.path.join(stage, package), ignore=skip)
    logger.info("Staged shared/ and %s/ into %s", SERVICE, stage)


# i made my own task for pytest so the build uses the same command as "make test"
@task("run_pytest", description="Run this service's pytest suite against a temporary database")
def run_pytest(project, logger):
    command = [sys.executable, "-m", "pytest", "tests", "-q"]
    logger.info("Running: %s", " ".join(command))
    if subprocess.run(command, cwd=project.basedir).returncode != 0:
        raise Exception("pytest failed")
