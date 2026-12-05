.PHONY: help test loadtest collect report fmt vet clean

help:
	@echo "Etapa 04 - Carga AWS, Coleta CloudWatch, Simulacao Financeira e Relatorio"
	@echo "  make test      Executa testes das ferramentas de carga e calculo de custos"
	@echo "  make loadtest  Executa cenarios de carga controlada (ARGS='-config configs/scenarios.local.json')"
	@echo "  make collect   Coleta metricas reais do CloudWatch Logs Insights"
	@echo "  make report    Gera tabela comparativa e relatorio final em Markdown"
	@echo "  make clean     Remove artefatos temporarios"
	@echo ""
	@echo "Nao execute loadtest/collect contra a AWS ate o Orquestrador autorizar o deploy."
	@echo "Credenciais: export AWS_PROFILE=<perfil> ou -profile. Nenhum perfil e hardcoded."

test:
	@if [ ! -f go.mod ]; then echo "Etapa 04 ainda nao implementada (go.mod ausente)."; exit 1; fi
	go test -race -v ./...

loadtest:
	@if [ ! -f go.mod ]; then echo "Etapa 04 ainda nao implementada (go.mod ausente)."; exit 1; fi
	go run ./cmd/loadtest $(ARGS)

collect:
	@if [ ! -f go.mod ]; then echo "Etapa 04 ainda nao implementada (go.mod ausente)."; exit 1; fi
	go run ./cmd/collect $(ARGS)

report:
	@if [ ! -f go.mod ]; then echo "Etapa 04 ainda nao implementada (go.mod ausente)."; exit 1; fi
	go run ./cmd/report $(ARGS)

vet:
	@if [ ! -f go.mod ]; then echo "Etapa 04 ainda nao implementada (go.mod ausente)."; exit 1; fi
	go vet ./...

fmt:
	gofmt -w .

clean:
	rm -rf bin/ dist/ *.out coverage.txt coverage.html
