CC := g++
OUT := cvechecker
GOFILES := $(shell ls | grep -iE ".go")
CFILES := $(shell ls | grep -iE ".cc")
HAS_CC := $(shell command -v g++)
HAS_GO := $(shell command -v go)
GO_LIB := libparser.a

check:
ifeq ($(strip $(HAS_CC)),)
	@echo "G++ is not install, please install gcc"
endif
ifeq ($(strip $(HAS_GO)),)
	@echo "go is not install, please install gcc"
endif
ifeq ($(strip $(GOFILES)),)
	@echo "No go files found"
endif
ifeq ($(strip $(CFILES)),)
	@echo "No c++ files found"
endif
build: check
	go build -buildmode=c-archive -o $(GO_LIB) $(GOFILES)
	g++ -std=c++20 -O2 -Wall -Wextra $(CFILES) $(GO_LIB) -o $(OUT) -lcurl -lcrypto $$(pkg-config --cflags --libs libgit2) -lpthread
clean:
	rm -rf $(OUT) $(GO_LIB) *.a *.o
	
.PHONY: clean check build
