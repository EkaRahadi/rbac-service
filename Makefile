.PHONY: run build migrate seed test test-integration test-all docker-up gen-keys docs

run:
	go run cmd/api/main.go

build:
	go build -o bin/api cmd/api/main.go

migrate:
	migrate -path migrations -database "$(DATABASE_URL)" up

seed:
	go run scripts/seed.go

test:
	go test ./...

test-integration:
	go test -tags=integration -count=1 ./tests/integration/...

test-all: test test-integration

docker-up:
	docker compose up -d

gen-keys:
	chmod +x scripts/gen-keys.sh && ./scripts/gen-keys.sh

docs:
	swag init -g cmd/api/main.go -o docs --parseDependency --parseInternal
