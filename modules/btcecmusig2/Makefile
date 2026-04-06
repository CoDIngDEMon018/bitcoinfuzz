CXXFLAGS += -Wall -Wextra -std=c++20 -I. -I ../../include -I./btcecmusig2_wrapper

SYMBOL_PREFIX ?= btcecmusig2

all: module.a

module.a: module.o btcecmusig2_wrapper/libbtcecmusig2_wrapper.a
	bash ../../merge.sh module.a btcecmusig2_wrapper/libbtcecmusig2_wrapper.a module.o
	ranlib module.a

btcecmusig2_wrapper/libbtcecmusig2_wrapper.a: btcecmusig2_wrapper/wrapper.go
	cd btcecmusig2_wrapper && go build -o libbtcecmusig2_wrapper.a -buildmode=c-archive -tags=libfuzzer -gcflags=all=-d=libfuzzer wrapper.go
	bash ../../rename_cgo_symbols.sh btcecmusig2_wrapper/libbtcecmusig2_wrapper.a $(SYMBOL_PREFIX)

module.o: module.cpp module.h
	$(CXX) $(CXXFLAGS) -fPIC -c module.cpp -o module.o

format:
	clang-format -i ./module.cpp ./module.h
	cd btcecmusig2_wrapper && go fmt

check-format:
	clang-format -Werror --fail-on-incomplete-format -n ./module.cpp ./module.h
	cd btcecmusig2_wrapper && files=$$(gofmt -l .); if [ -n "$$files" ]; then echo "Unformatted files:"; echo "$$files"; exit 1; fi

clean:
	rm -f *.o *.a btcecmusig2_wrapper/*.a

.PHONY: all clean format check-format btcecmusig2_wrapper/libbtcecmusig2_wrapper.a
