"""Generate build.py, Makefile, requirements and Dockerfile for Services 1-3 and 7-9 (Sprint II).

    python -m scripts.sprint2.generate_service_builds

Mohamad Nasrallah's Services 4-6 were written first and are kept as they are; this generator
applies the same structure to Hasan Nasrallah's and Joseph Awaida's services so all nine follow
one build, test and deployment layout. Re-running it is idempotent.
"""
from pathlib import Path

COMMON = ['__init__.py', 'auth.py', 'common.py', 'db.py', 'errors.py', 'models.py']

SERVICES = {
    'identity': dict(owner='Hasan Nasrallah', number=1, title='Users and Identity Management', dist='identity-service',
                     module='users', extra=['sprint123_models.py', 'health.py', 'mfa.py'], port=8000, image='identity',
                     probe='/Hassan-Nasrallah/ready', runtime=['fastapi==0.143.5', 'uvicorn==0.54.0'],
                     cov=['users', 'mfa', 'health', 'errors'],
                     blurb='Accounts, roles, opaque bearer sessions and TOTP multi-factor authentication.'),
    'asset_management': dict(owner='Hasan Nasrallah', number=2, title='Asset Management', dist='asset-management-service',
                             module='assets', extra=['sprint123_models.py', 'health.py'], port=8002,
                             image='asset-management', probe='/Hassan-Nasrallah/ready',
                             runtime=['fastapi==0.143.5', 'uvicorn==0.54.0'], cov=['assets', 'health', 'errors'],
                             blurb='Organizational assets with immutable history and relationship-scoped access.'),
    'incident_management': dict(owner='Hasan Nasrallah', number=3, title='Incident Management',
                                dist='incident-management-service', module='incidents',
                                extra=['sprint123_models.py', 'health.py'], port=8003, image='incident-management',
                                probe='/Hassan-Nasrallah/ready', runtime=['fastapi==0.143.5', 'uvicorn==0.54.0'],
                                cov=['incidents', 'health', 'errors'],
                                blurb='Incident lifecycle, assignment, investigation notes and saved investigations.'),
    'vulnerability_management': dict(owner='Joseph Awaida', number=7, title='Vulnerability Management',
                                     dist='vulnerability-management-service', module='vulnerabilities',
                                     extra=['integration.py'], port=8007, image='vulnerability-management',
                                     probe='/Joseph-Awaida/health',
                                     runtime=['fastapi==0.143.5', 'uvicorn==0.54.0', 'httpx==0.28.1'],
                                     cov=['vulnerabilities', 'errors'],
                                     blurb='Vulnerability records and lifecycle, with versioned v1/v2 APIs.'),
    'notification_management': dict(owner='Joseph Awaida', number=8, title='Notification and Alert Management',
                                    dist='notification-management-service', module='notifications',
                                    extra=['integration.py', 'notify_provider.py'], port=8008,
                                    image='notification-management', probe='/Joseph-Awaida/health',
                                    runtime=['fastapi==0.143.5', 'uvicorn==0.54.0', 'httpx==0.28.1'],
                                    cov=['notifications', 'notify_provider', 'errors'],
                                    blurb='User alerts with idempotent delivery and a third-party e-mail provider.'),
    'playbook_management': dict(owner='Joseph Awaida', number=9, title='Security Playbook and Response Automation',
                                dist='playbook-management-service', module='playbooks', extra=['workflow_alerts.py'],
                                port=8009, image='playbook-management', probe='/Joseph-Awaida/health',
                                runtime=['fastapi==0.143.5', 'uvicorn==0.54.0'],
                                cov=['playbooks', 'workflow_alerts', 'errors'],
                                blurb='Response playbooks, ordered actions, execution history and stalled-step alerts.'),
}

BUILD = '''"""PyBuilder build for Service {number}: {title} ({owner}, Sprint II).

Run from this directory (services/{folder}):

    pyb                      # clean, stage sources, install dependencies, pytest + coverage, sdist/wheel
    pyb run_unit_tests       # only the test suite
    pyb clean                # remove target/

The service's code lives in the repository's shared app package, the single source of truth that
Services 1-9 import. stage_sources() copies exactly the modules this service needs, plus every
schema file db.initialize() executes, into src/main/python/app (generated, git-ignored), so the
distribution built here contains Service {number} and its shared runtime only.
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

# Modules Service {number} imports at runtime; every schema file db.initialize() loads.
PYTHON_MODULES = {py}
SCHEMA_FILES = sorted(path.name for path in (REPOSITORY / 'app').glob('*.sql'))

name = '{dist}'
version = '2.0.0'
summary = 'Service {number}: {title} - Security Incident Detection and Response backend'
description = '{blurb}'
authors = [Author('{owner}', '')]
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
                                        {cov_args}, '--cov-branch', '--cov-report=term',
                                        '--cov-report', 'xml:' + str(reports / 'coverage.xml')]
    logger.info('Running: pytest %s', ' '.join(command[3:]))
    exit_code = environment.execute_command(command, outfile_name=str(reports / 'pytest.log'),
                                            cwd=str(SERVICE_DIR))
    for line in (reports / 'pytest.log').read_text(errors='replace').splitlines():
        if line.startswith(('Name', 'TOTAL')) or '.py ' in line or ' passed' in line or ' failed' in line:
            logger.info('pytest: %s', line)
    if exit_code != 0:
        raise BuildFailedException('pytest reported failures; see target/reports/pytest.log')
'''

MAKEFILE = '''# Makefile for Service {number}: {title} ({owner}, Sprint II).
# Run every target from this directory: services/{folder}
#
#   make install       install runtime, build and profiling dependencies into the project venv
#   make build         full PyBuilder build: clean, stage sources, pytest + coverage, sdist and wheel
#   make test          run this service's pytest suite against a throwaway test database
#   make coverage      pytest with line and branch coverage, HTML report in htmlcov/
#   make profile       cProfile, line_profiler and memory_profiler on a repeatable workload
#   make package       build the sdist and wheel only (pyb, tests skipped)
#   make run           serve the service locally on port {port}
#   make docker-build  build this service's Docker image
#   make docker-run    run one container (host port 1{port} -> container port {port})
#   make clean         remove every generated file

APP_MODULE   := app.{module}:app
PORT         := {port}
IMAGE        := team435l/{image}:2.0.0
REPOSITORY   := ../..
COVERAGE     := {cov_make}

# Quoted: cmd.exe would read ../ as a command. ROOT_PYTHON is for recipes that change to the repository root.
ifeq ($(OS),Windows_NT)
PYTHON ?= "$(REPOSITORY)/.venv/Scripts/python.exe"
ROOT_PYTHON ?= ".venv/Scripts/python.exe"
PYB    ?= $(REPOSITORY)/.venv/Scripts/pyb.exe
else
PYTHON ?= "$(REPOSITORY)/.venv/bin/python"
ROOT_PYTHON ?= ".venv/bin/python"
PYB    ?= $(REPOSITORY)/.venv/bin/pyb
endif

.PHONY: help install build test coverage profile package run docker-build docker-run clean

help:
\t@$(PYTHON) -c "[print(l[4:].rstrip()) for l in open('Makefile') if l.startswith('#   ')]"

install:
\t$(PYTHON) -m pip install -r requirements.txt -r requirements-dev.txt -r $(REPOSITORY)/requirements-sprint2.txt

build:
\t$(PYB)

test:
\t$(PYTHON) -m pytest -v

coverage:
\t$(PYTHON) -m pytest -q $(COVERAGE) --cov-branch --cov-report=term-missing --cov-report=html:htmlcov

profile:
\tcd $(REPOSITORY) && $(ROOT_PYTHON) -m scripts.sprint2.profile_services {module}

package:
\t$(PYB) clean package publish -x run_unit_tests

run:
\tcd $(REPOSITORY) && $(ROOT_PYTHON) -m uvicorn $(APP_MODULE) --host 127.0.0.1 --port $(PORT)

docker-build:
\tdocker build -f Dockerfile -t $(IMAGE) $(REPOSITORY)

docker-run:
\tdocker run --rm --name {image} -p 1$(PORT):$(PORT) -v mohammad-security-data:/srv/data $(IMAGE)

clean:
\t$(PYTHON) -c "import shutil; [shutil.rmtree(p, ignore_errors=True) for p in ('target', 'src', 'htmlcov', 'tests/__pycache__', '__pycache__')]"
\t$(PYTHON) -c "import pathlib; [p.unlink() for p in pathlib.Path('.').glob('.coverage*')]"
'''

DOCKERFILE = '''# syntax=docker/dockerfile:1
# Service {number}: {title} ({owner}, Sprint II)
# Build from the repository root (the shared app package lives there):
#   docker build -f services/{folder}/Dockerfile -t team435l/{image}:2.0.0 .
FROM python:3.11-slim

# No secrets are baked into the image: every setting is a non-sensitive default that Compose or
# `docker run -e` overrides, and the database lives on a mounted volume.
ENV PYTHONDONTWRITEBYTECODE=1 \\
    PYTHONUNBUFFERED=1 \\
    SERVICE_PORT={port} \\
    DATABASE_PATH=/srv/data/security.sqlite3

WORKDIR /srv

# Dependencies first so code changes do not invalidate the cached dependency layer.
COPY services/{folder}/requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir -r /tmp/requirements.txt \\
 && useradd --system --uid 10001 --home-dir /srv --shell /usr/sbin/nologin secsvc \\
 && mkdir -p /srv/data && chown secsvc:secsvc /srv/data

# Only the modules Service {number} imports, plus every schema file db.initialize() executes.
COPY {files} /srv/app/
COPY app/*.sql /srv/app/

USER secsvc
VOLUME ["/srv/data"]
EXPOSE {port}

# Sprint II readiness probe: the container is healthy only when its dependencies are usable.
HEALTHCHECK --interval=10s --timeout=3s --start-period=10s --retries=3 \\
  CMD python -c "import os, urllib.request; urllib.request.urlopen('http://127.0.0.1:%s{probe}' % os.environ['SERVICE_PORT'], timeout=2)"

CMD ["sh", "-c", "exec uvicorn app.{module}:app --host 0.0.0.0 --port ${{SERVICE_PORT}}"]
'''


def write(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding='utf-8', newline='\n')


def main():
    for folder, s in SERVICES.items():
        d = Path('services') / folder
        py = COMMON + [s['module'] + '.py'] + [m for m in s['extra'] if m not in COMMON]
        fields = dict(s, folder=folder, py=repr(py),
                      cov_args=', '.join(f"'--cov=app.{m}'" for m in s['cov']),
                      cov_make=' '.join(f'--cov=app.{m}' for m in s['cov']),
                      files=' '.join(f'app/{m}' for m in py))
        write(d / 'build.py', BUILD.format(**fields))
        write(d / 'Makefile', MAKEFILE.format(**fields))
        write(d / 'Dockerfile', DOCKERFILE.format(**fields))
        write(d / 'requirements.txt', f'# Runtime dependencies of Service {s["number"]}: {s["title"]} '
                                      '(pinned for reproducible images).\n' + '\n'.join(s['runtime']) + '\n')
        write(d / 'requirements-dev.txt', '# Build and test dependencies, installed by PyBuilder into its build '
                                          'environment.\npytest==9.1.1\npytest-cov==7.1.0\nhttpx==0.28.1\n')
        print('generated', d)


if __name__ == '__main__':
    main()
