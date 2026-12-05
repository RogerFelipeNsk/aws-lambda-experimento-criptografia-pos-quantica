.PHONY: help \
	go-01-test go-01-bench go-01-run \
	go-02-test go-02-build go-02-run go-02-plan go-02-deploy go-02-destroy \
	go-03-test go-03-build go-03-plan go-03-deploy go-03-destroy \
	go-04-test go-04-loadtest go-04-collect go-04-report \
	go-test-all go-clean-all

help:
	@echo "==================================================================="
	@echo " Experimento: Criptografia Pos-Quantica em AWS Lambda"
	@echo "==================================================================="
	@echo ""
	@echo "Go - Etapa 01 (Core Criptografico + Benchmarks Locais):"
	@echo "  make go-01-test      Executa testes unitarios e de seguranca"
	@echo "  make go-01-bench     Executa benchmarks locais (256B, 1KB, 4KB)"
	@echo "  make go-01-run       Executa CLI de comparacao e estatisticas"
	@echo ""
	@echo "Go - Etapa 02 (API HTTP de Tokens + AWS Lambda + OpenTofu):"
	@echo "  make go-02-test      Executa testes da API e handlers"
	@echo "  make go-02-build     Compila binario Linux ARM64 (bootstrap.zip)"
	@echo "  make go-02-run       Executa a API localmente"
	@echo "  make go-02-plan      Executa tofu plan"
	@echo "  make go-02-deploy    Compila e faz deploy na AWS com OpenTofu"
	@echo "  make go-02-destroy   Remove recursos da AWS com OpenTofu"
	@echo ""
	@echo "Go - Etapa 03 (API Gateway + Lambda Authorizer + API/DynamoDB):"
	@echo "  make go-03-test      Executa testes do authorizer e da API"
	@echo "  make go-03-build     Compila binarios Linux ARM64"
	@echo "  make go-03-plan      Executa tofu plan"
	@echo "  make go-03-deploy    Compila e faz deploy na AWS com OpenTofu"
	@echo "  make go-03-destroy   Remove recursos da AWS com OpenTofu"
	@echo ""
	@echo "Go - Etapa 04 (Carga AWS, Coleta CloudWatch e Relatorio Final):"
	@echo "  make go-04-test      Executa testes das ferramentas de carga/relatorio"
	@echo "  make go-04-loadtest  Executa testes de carga contra endpoints AWS"
	@echo "  make go-04-collect   Coleta metricas do CloudWatch"
	@echo "  make go-04-report    Gera tabela comparativa e simulacao financeira"
	@echo ""
	@echo "Utilitarios:"
	@echo "  make go-test-all     Executa testes de todas as etapas Go"
	@echo "  make go-clean-all    Limpa artefatos de build de todas as etapas Go"

# --- Delegacao para Go ---
go-01-test:
	$(MAKE) -C go 01-test

go-01-bench:
	$(MAKE) -C go 01-bench

go-01-run:
	$(MAKE) -C go 01-run

go-02-test:
	$(MAKE) -C go 02-test

go-02-build:
	$(MAKE) -C go 02-build

go-02-run:
	$(MAKE) -C go 02-run

go-02-plan:
	$(MAKE) -C go 02-plan

go-02-deploy:
	$(MAKE) -C go 02-deploy

go-02-destroy:
	$(MAKE) -C go 02-destroy

go-03-test:
	$(MAKE) -C go 03-test

go-03-build:
	$(MAKE) -C go 03-build

go-03-plan:
	$(MAKE) -C go 03-plan

go-03-deploy:
	$(MAKE) -C go 03-deploy

go-03-destroy:
	$(MAKE) -C go 03-destroy

go-04-test:
	$(MAKE) -C go 04-test

go-04-loadtest:
	$(MAKE) -C go 04-loadtest

go-04-collect:
	$(MAKE) -C go 04-collect

go-04-report:
	$(MAKE) -C go 04-report

go-test-all:
	$(MAKE) -C go test-all

go-clean-all:
	$(MAKE) -C go clean-all
