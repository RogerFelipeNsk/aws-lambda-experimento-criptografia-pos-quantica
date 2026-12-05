.PHONY: help test build fmt vet init plan deploy destroy clean

DIST_DIR := dist
INFRA_DIR := infra

help:
	@echo "Etapa 03 - API Gateway + Lambda Authorizer + API/DynamoDB (Go + OpenTofu)"
	@echo "  make test     Executa testes do authorizer, issuer e API (-race)"
	@echo "  make build    Compila binarios ARM64 (issuer, authorizer, api) e gera ZIPs"
	@echo "  make init     Inicializa OpenTofu em $(INFRA_DIR)/"
	@echo "  make plan     Executa tofu plan"
	@echo "  make deploy   Compila e aplica infraestrutura OpenTofu na AWS"
	@echo "  make destroy  Destroi recursos OpenTofu na AWS"
	@echo "  make clean    Remove binarios e zips de build"

test:
	@if [ ! -f go.mod ]; then echo "Etapa 03 ainda nao implementada (go.mod ausente)."; exit 1; fi
	go test -race -v ./...

build:
	@if [ ! -f go.mod ]; then echo "Etapa 03 ainda nao implementada (go.mod ausente)."; exit 1; fi
	mkdir -p $(DIST_DIR)/issuer $(DIST_DIR)/authorizer $(DIST_DIR)/api
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -tags lambda.norpc -trimpath -ldflags="-s -w" -o $(DIST_DIR)/issuer/bootstrap ./cmd/issuer
	cd $(DIST_DIR)/issuer && zip -q -j ../lambda-issuer.zip bootstrap
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -tags lambda.norpc -trimpath -ldflags="-s -w" -o $(DIST_DIR)/authorizer/bootstrap ./cmd/authorizer
	cd $(DIST_DIR)/authorizer && zip -q -j ../lambda-authorizer.zip bootstrap
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -tags lambda.norpc -trimpath -ldflags="-s -w" -o $(DIST_DIR)/api/bootstrap ./cmd/api
	cd $(DIST_DIR)/api && zip -q -j ../lambda-api.zip bootstrap

vet:
	@if [ ! -f go.mod ]; then echo "Etapa 03 ainda nao implementada (go.mod ausente)."; exit 1; fi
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
