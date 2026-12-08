GO ?= go

.PHONY: build test lint frontend package deploy-pi test-pi rollback-pi
build:
	mkdir -p bin
	$(GO) build -o bin/pinet ./cmd/pinet

test:
	$(GO) test -race ./...

lint:
	$(GO) vet ./...

frontend:
	npm --prefix frontend ci
	npm --prefix frontend run build

package deploy-pi test-pi rollback-pi:
	@echo '$@ 尚未实现；不会执行部署或修改真实网络。' >&2
	@exit 1
