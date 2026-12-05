COMPOSE ?= $(shell docker compose version >/dev/null 2>&1 && echo "docker compose" || echo "docker-compose")

.PHONY: up down restart logs ps build test dev clean

up:            ## build and start the dashboard in Docker (loopback:8090)
	$(COMPOSE) up -d --build

down:          ## stop the container (keeps the state volume)
	$(COMPOSE) down

restart:       ## restart the container
	$(COMPOSE) restart

logs:          ## follow container logs
	$(COMPOSE) logs -f --tail=200

ps:            ## show container status
	$(COMPOSE) ps

build:         ## build the image without starting it
	$(COMPOSE) build

test:          ## offline tests (no router, no Docker required)
	python3 -m unittest discover -s tests -v

dev:           ## run directly on the host (no Docker)
	python3 src/dash.py 8090

clean:         ## stop the container and delete the state volume
	$(COMPOSE) down -v
