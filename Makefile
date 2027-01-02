.PHONY: build vet suite leak-hunt fuzz vnet cluster-up cluster-down chaos apocalypse

build:
	go build -o lk-apocalypse ./cmd/apocalypse

vet: build
	./lk-apocalypse -mode vet

suite: build
	./lk-apocalypse -mode suite -count 2 -workers 4

leak-hunt: build
	./lk-apocalypse -mode leak-hunt

fuzz: build
	./lk-apocalypse -mode fuzz -fuzz-time 10s

vnet: build
	./lk-apocalypse -mode vnet

cluster-up:
	docker compose up -d

cluster-down:
	docker compose down -v

chaos: build
	./lk-apocalypse -mode all -calls 500 -waves 5

apocalypse: build
	./lk-apocalypse -mode all -calls 1200 -waves 8 -fuzz-time 15s
