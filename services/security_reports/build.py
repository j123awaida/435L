"""PyBuilder build for Service 6: Security Reports (Mohamad Nasrallah, Sprint II).

Run from this directory (services/security_reports):

    pyb                      # clean, stage sources, install dependencies, pytest + coverage, sdist/wheel
    pyb run_unit_tests       # only the test suite
    pyb clean                # remove target/

The service's code lives in the repository's shared app package, which is the single source of
truth that Services 1-9 import. stage_sources() copies exactly the modules this service needs
into src/main/python/app (generated, git-ignored), so the distribution built here contains
Service 6 and its shared runtime only, not the other eight services.
"""
import shutil
from pathlib import Path
from pybuilder.core import Author, after, init, use_plugin
from pybuilder.errors import BuildFailedException

use_plugin('python.core')
use_plugin('python.install_dependencies')
use_plugin('python.distutils')

SERVICE_DIR = Path(__file__).resolve().parent
REPOSITORY = SERVICE_DIR.parents[1]
STAGED_PACKAGE = SERVICE_DIR / 'src' / 'main' / 'python' / 'app'

# Every schema file db.initialize() loads is staged, so new schema files need no edit here.
# Modules Service 6 imports at runtime, plus the schema files db.initialize() executes.
PYTHON_MODULES = ['__init__.py', 'auth.py', 'common.py', 'db.py', 'errors.py', 'models.py', 'ratelimit.py', 'sprint456_models.py', 'reports.py', 'reporting.py', 'circuit.py']
SCHEMA_FILES = sorted(path.name for path in (REPOSITORY / 'app').glob('*.sql'))

name = 'security-reports-service'
version = '2.0.0'
summary = 'Service 6: Security Reports - Security Incident Detection and Response backend'
description = 'Aggregates live data from six services into security reports behind per-source circuit breakers.'
authors = [Author('Mohamad Nasrallah', '')]
license = 'Coursework - EECE 435L Software Tools Lab, American University of Beirut'
url = 'https://github.com/j123awaida/435L'
requires_python = '>=3.11'
default_task = ['clean', 'run_unit_tests', 'publish']


def stage_sources():
    shutil.rmtree(STAGED_PACKAGE, ignore_errors=True)
    STAGED_PACKAGE.mkdir(parents=True)
    for file_name in PYTHON_MODULES + SCHEMA_FILES:
        shutil.copy2(REPOSITORY / 'app' / file_name, STAGED_PACKAGE / file_name)


@init
def initialize(project, logger):
    stage_sources()
    logger.info('Staged %d modules and %d schema files from app/ into %s', len(PYTHON_MODULES),
                len(SCHEMA_FILES), STAGED_PACKAGE.relative_to(SERVICE_DIR))
    project.set_property('dir_source_main_python', 'src/main/python')
    project.depends_on_requirements('requirements.txt')
    project.build_depends_on_requirements('requirements-dev.txt')
    for schema in SCHEMA_FILES:
        project.include_file('app', schema)  # db.initialize() reads these next to db.py
    project.set_property('distutils_readme_description', False)
    project.set_property('distutils_classifiers', ['Programming Language :: Python :: 3.11',
                                                   'Framework :: FastAPI', 'Topic :: Security'])


@after('run_unit_tests', only_once=True)
def run_pytest(project, logger, reactor):
    """Run this service's pytest suite with branch coverage inside PyBuilder's build environment."""
    environment = reactor.python_env_registry['build']
    reports = Path(project.expand_path('$dir_reports'))
    reports.mkdir(parents=True, exist_ok=True)
    command = environment.executable + ['-m', 'pytest', 'tests', '-q', '-p', 'no:cacheprovider',
                                        '--junitxml', str(reports / 'pytest.xml'),
                                        '--cov=app.reports', '--cov=app.reporting', '--cov=app.circuit', '--cov=app.errors', '--cov=app.ratelimit', '--cov-branch', '--cov-report=term',
                                        '--cov-report', 'xml:' + str(reports / 'coverage.xml')]
    logger.info('Running: pytest %s', ' '.join(command[3:]))
    exit_code = environment.execute_command(command, outfile_name=str(reports / 'pytest.log'),
                                            cwd=str(SERVICE_DIR))
    for line in (reports / 'pytest.log').read_text(errors='replace').splitlines():
        if line.startswith(('Name', 'TOTAL')) or '.py ' in line or ' passed' in line or ' failed' in line:
            logger.info('pytest: %s', line)
    if exit_code != 0:
        raise BuildFailedException('pytest reported failures; see target/reports/pytest.log')
