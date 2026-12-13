.PHONY: up down test phpstan cs-check cs-fix console

DOCKER_PHP := docker run --rm -u $$(id -u):$$(id -g) -v $$(pwd):/app -w /app php:8.4-cli

up:
	docker compose up -d

down:
	docker compose down

test:
	$(DOCKER_PHP) php bin/phpunit

phpstan:
	$(DOCKER_PHP) vendor/bin/phpstan analyse

cs-check:
	$(DOCKER_PHP) vendor/bin/php-cs-fixer fix --dry-run --diff

cs-fix:
	$(DOCKER_PHP) vendor/bin/php-cs-fixer fix

console:
	$(DOCKER_PHP) php bin/console $(CMD)
