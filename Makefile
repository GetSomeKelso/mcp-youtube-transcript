# Thin wrappers: every target just runs a script that works without make.
PY = uv run --frozen python

.PHONY: check mcpb smoke docker

check:
	$(PY) scripts/check.py

mcpb:
	$(PY) scripts/check_mcpb.py

smoke:
	$(PY) scripts/smoke.py

docker:
	$(PY) scripts/docker.py
