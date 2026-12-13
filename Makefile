.PHONY: env up down logs test smoke lint

env:
	python scripts/gen_env.py

up: env
	docker compose up -d --build --wait

down:
	docker compose down

logs:
	docker compose logs -f --tail=100

test:
	python -m pytest -q

lint:
	ruff check .

smoke:
	python scripts/smoke_test.py
