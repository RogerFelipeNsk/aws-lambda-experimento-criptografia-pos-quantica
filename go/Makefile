.PHONY: help \
	01-test 01-bench 01-run \
	02-test 02-build 02-run 02-plan 02-deploy 02-destroy \
	03-test 03-build 03-plan 03-deploy 03-destroy \
	04-test 04-loadtest 04-collect 04-report \
	test-all clean-all

help:
	@echo "Comandos do workspace Go:"
	@echo "  01-test | 01-bench | 01-run"
	@echo "  02-test | 02-build | 02-run | 02-plan | 02-deploy | 02-destroy"
	@echo "  03-test | 03-build | 03-plan | 03-deploy | 03-destroy"
	@echo "  04-test | 04-loadtest | 04-collect | 04-report"
	@echo "  test-all | clean-all"

01-test:
	$(MAKE) -C 01-crypto-benchmark test

01-bench:
	$(MAKE) -C 01-crypto-benchmark bench

01-run:
	$(MAKE) -C 01-crypto-benchmark run

02-test:
	$(MAKE) -C 02-token-api-lambda test

02-build:
	$(MAKE) -C 02-token-api-lambda build

02-run:
	$(MAKE) -C 02-token-api-lambda run

02-plan:
	$(MAKE) -C 02-token-api-lambda plan

02-deploy:
	$(MAKE) -C 02-token-api-lambda deploy

02-destroy:
	$(MAKE) -C 02-token-api-lambda destroy

03-test:
	$(MAKE) -C 03-apigw-lambda-authorizer test

03-build:
	$(MAKE) -C 03-apigw-lambda-authorizer build

03-plan:
	$(MAKE) -C 03-apigw-lambda-authorizer plan

03-deploy:
	$(MAKE) -C 03-apigw-lambda-authorizer deploy

03-destroy:
	$(MAKE) -C 03-apigw-lambda-authorizer destroy

04-test:
	$(MAKE) -C 04-loadtest-analysis-report test

04-loadtest:
	$(MAKE) -C 04-loadtest-analysis-report loadtest

04-collect:
	$(MAKE) -C 04-loadtest-analysis-report collect

04-report:
	$(MAKE) -C 04-loadtest-analysis-report report

test-all: 01-test 02-test 03-test 04-test

clean-all:
	$(MAKE) -C 01-crypto-benchmark clean
	$(MAKE) -C 02-token-api-lambda clean
	$(MAKE) -C 03-apigw-lambda-authorizer clean
	$(MAKE) -C 04-loadtest-analysis-report clean
