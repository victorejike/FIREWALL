.PHONY: all build test clean serve demo

all: build

build:
	$(MAKE) -C backend all

test: build
	$(MAKE) -C backend test
	PYTHONPATH=. python3 middleware/tests/run_all.py
	PYTHONPATH=. python3 -m unittest discover -s cli/tests -t . -v
	PYTHONPATH=. python3 -m unittest discover -s sdk/python -t . -p "test_*.py" -v
	PYTHONPATH=. python3 -m unittest discover -s tests -t . -v
	node sdk/node/test_firewall_guard.mjs
	node frontend/tests/verify_frontend.mjs
	python3 scripts/verify_scripts.py

serve: build
	bash scripts/start_system.sh --profile home-network --port 8765

demo: build
	bash scripts/start_system.sh --profile home-lab --port 8765 --demo-feed

clean:
	$(MAKE) -C backend clean
	find . -name "__pycache__" -type d -exec rm -rf {} +
	rm -rf .pytest_cache
