.PHONY: help test build run fmt vet init plan deploy destroy clean

BINARY_NAME := bootstrap
DIST_DIR := dist
INFRA_DIR := infra

help:
	@echo "Etapa 02 - API HTTP de Tokens em AWS Lambda (Go + OpenTofu)"
	@echo "  make test     Executa testes unitarios e de integracao local (-race)"
	@echo "  make build    Compila binario Linux ARM64 e empacota ZIP para Lambda"
	@echo "  make run      Executa API HTTP localmente na porta 8080"
	@echo "  make init     Inicializa OpenTofu em $(INFRA_DIR)/"
	@echo "  make plan     Executa tofu plan"
	@echo "  make deploy   Compila e aplica infraestrutura OpenTofu na AWS"
	@echo "  make destroy  Destroi recursos OpenTofu na AWS"
	@echo "  make clean    Remove binarios e zips de build"

test:
	@if [ ! -f go.mod ]; then echo "Etapa 02 ainda nao implementada (go.mod ausente)."; exit 1; fi
	go test -race -v ./...

build:
	@if [ ! -f go.mod ]; then echo "Etapa 02 ainda nao implementada (go.mod ausente)."; exit 1; fi
	mkdir -p $(DIST_DIR)
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -tags lambda.norpc -trimpath -ldflags="-s -w" -o $(DIST_DIR)/$(BINARY_NAME) ./cmd/api
	cd $(DIST_DIR) && zip -q -j lambda-token-api.zip $(BINARY_NAME)

run:
	@if [ ! -f go.mod ]; then echo "Etapa 02 ainda nao implementada (go.mod ausente)."; exit 1; fi
	go run ./cmd/api

vet:
	@if [ ! -f go.mod ]; then echo "Etapa 02 ainda nao implementada (go.mod ausente)."; exit 1; fi
	go vet ./...

fmt:
	gofmt -w .

init:
	tofu -chdir=$(INFRA_DIR) init

plan: build
	tofu -chdir=$(INFRA_DIR) plan

deploy: build
	tofu -chdir=$(INFRA_DIR) apply

destroy:
	tofu -chdir=$(INFRA_DIR) destroy

clean:
	rm -rf $(DIST_DIR)/ bin/ *.out coverage.txt coverage.html
