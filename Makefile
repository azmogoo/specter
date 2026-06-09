.PHONY: build test clean run

BINARY=specter
CMD=./cmd/specter

build:
	go build -o $(BINARY) $(CMD)

test:
	go test ./...

clean:
	rm -f $(BINARY)

run: build
	./$(BINARY) $(PCAP)
