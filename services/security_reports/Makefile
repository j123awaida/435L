# Makefile for Service 6: Security Reports (Mohamad Nasrallah, Sprint II).
# Run every target from this directory: services/security_reports
#
#   make install       install runtime, build and profiling dependencies into the project venv
#   make build         full PyBuilder build: clean, stage sources, pytest + coverage, sdist and wheel
#   make test          run this service's pytest suite against a throwaway test database
#   make coverage      pytest with line and branch coverage, HTML report in htmlcov/
#   make profile       cProfile, line_profiler and memory_profiler on a repeatable workload
#   make package       build the sdist and wheel only (pyb, tests skipped)
#   make run           serve the service locally on port 8006
#   make docker-build  build this service's Docker image
#   make docker-run    run one container (host port 18006 -> container port 8006)
#   make clean         remove every generated file

APP_MODULE   := app.reports:app
PORT         := 8006
IMAGE        := mohammad/security-reports:2.0.0
REPOSITORY   := ../..
COVERAGE     := --cov=app.reports --cov=app.reporting --cov=app.circuit --cov=app.errors --cov=app.ratelimit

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
	@$(PYTHON) -c "[print(l[4:].rstrip()) for l in open('Makefile') if l.startswith('#   ')]"

install:
	$(PYTHON) -m pip install -r requirements.txt -r requirements-dev.txt -r $(REPOSITORY)/requirements-sprint2.txt

build:
	$(PYB)

test:
	$(PYTHON) -m pytest -v

coverage:
	$(PYTHON) -m pytest -q $(COVERAGE) --cov-branch --cov-report=term-missing --cov-report=html:htmlcov

profile:
	cd $(REPOSITORY) && $(ROOT_PYTHON) -m scripts.sprint2.profile_services reports

package:
	$(PYB) clean package publish -x run_unit_tests

run:
	cd $(REPOSITORY) && $(ROOT_PYTHON) -m uvicorn $(APP_MODULE) --host 127.0.0.1 --port $(PORT)

docker-build:
	docker build -f Dockerfile -t $(IMAGE) $(REPOSITORY)

docker-run:
	docker run --rm --name mohammad-security-reports -p 1$(PORT):$(PORT) -v mohammad-security-data:/data $(IMAGE)

clean:
	$(PYTHON) -c "import shutil; [shutil.rmtree(p, ignore_errors=True) for p in ('target', 'src', 'htmlcov', 'tests/__pycache__', '__pycache__')]"
	$(PYTHON) -c "import pathlib; [p.unlink() for p in pathlib.Path('.').glob('.coverage*')]"
