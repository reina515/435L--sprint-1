# pybuilder build file for the users service, run pyb from this folder
import os

# stops pytest plugins from clashing inside pybuilder
os.environ.setdefault("PYTEST_DISABLE_PLUGIN_AUTOLOAD", "1")

from pybuilder.core import Author, init, use_plugin

# pybuilder plugins we use
use_plugin("python.core")
use_plugin("python.install_dependencies")
use_plugin("pypi:pybuilder_pytest")

# this folder and the project folder
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)

# project info
name = "user-identity-service"
version = "2.0.0"
summary = "Service 1: Users and Identity Management (Sprint II)"
description = "User accounts, authentication (JWT), roles and MFA for the SIDR platform."
authors = [Author("Reina Hani", "reina.hani@mail.aub.edu")]
license = "AUB EECE 435L coursework"
default_task = ["install_dependencies", "run_unit_tests"]


# dependencies and where the code and the tests are
@init
def initialize(project):
    project.depends_on("flask", "==3.1.3")
    project.depends_on("bcrypt")
    project.depends_on("PyJWT")
    project.depends_on("cryptography")
    project.depends_on("requests")
    project.depends_on("python-dotenv")
    # pyotp is for mfa
    project.depends_on("pyotp")
    # only needed for the tests
    project.build_depends_on("pytest")

    # our code is in the project folder and not in src/main/python
    project.set_property("dir_source_main_python", "..")
    project.set_property("dir_source_pytest_python", "tests")
    project.set_property("pytest_extra_args",
                         ["-v", "--confcutdir", ROOT, "-p", "no:cacheprovider"])
