# Live demo: Docker stack + Locust benign traffic + directory scan + brute force.
#   make Live demo yippee!
# Alerts go to Telegram (or: docker compose logs agent).

PYTHON = python

.PHONY: demo
demo:
	docker compose up -d --build
	$(PYTHON) src/demo_live.py
