# pqc-interop-lab make surface. The Makefile is a thin wrapper around the
# pqc-check CLI; all logic lives in src/pqc_check/ so it is unit-testable.

PYTHON ?= python3
export PYTHONPATH := src
CLI := $(PYTHON) -m pqc_check.cli

.PHONY: doctor up test matrix report down destroy e2e clean

doctor:
	$(CLI) doctor

up:
	$(CLI) up

test:
	$(PYTHON) -m unittest discover -s tests

matrix:
	$(CLI) matrix

report:
	$(CLI) report

down:
	$(CLI) down

# Refuses to run without the explicit confirmation phrase.
destroy:
	$(CLI) destroy --confirm "destroy pqc-interop-lab"

e2e:
	$(CLI) e2e

clean:
	rm -rf reports/
