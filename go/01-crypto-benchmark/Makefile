.PHONY: help test bench run fmt vet clean

help:
	@echo "Etapa 01 - Core Criptografico e Benchmarks Locais (Go)"
	@echo "  make test   Executa testes unitarios, seguranca e concorrencia (-race)"
	@echo "  make bench  Executa benchmarks Go (256B, 1KB, 4KB)"
	@echo "  make run    Executa CLI de comparacao estatistica"
	@echo "  make vet    Executa go vet"
	@echo "  make fmt    Formata codigo Go"
	@echo "  make clean  Remove artefatos temporarios"

test:
	@if [ ! -f go.mod ]; then echo "Etapa 01 ainda nao implementada (go.mod ausente)."; exit 1; fi
	go test -race -v ./...

bench:
	@if [ ! -f go.mod ]; then echo "Etapa 01 ainda nao implementada (go.mod ausente)."; exit 1; fi
	go test -run='^$$' -bench=. -benchmem -count=5 ./...

run:
	@if [ ! -f go.mod ]; then echo "Etapa 01 ainda nao implementada (go.mod ausente)."; exit 1; fi
	go run ./cmd/bench

vet:
	@if [ ! -f go.mod ]; then echo "Etapa 01 ainda nao implementada (go.mod ausente)."; exit 1; fi
	go vet ./...

fmt:
	gofmt -w .

clean:
	rm -rf bin/ dist/ *.out *.prof coverage.txt coverage.html
