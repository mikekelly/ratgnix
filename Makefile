# `make check` proves and optimizes. `make dev` and `make fast` skip every
# proof: use them to iterate, never as evidence, and never on untrusted input.
RATTLE ?= ../rattle/rattle
OUT ?= build
BAZEL ?= bazel

.PHONY: all check dev fast
all: check

check:
	$(BAZEL) build //:ratgnix

libs := $(RATTLE)/library
inputs := core=$(libs)/core/src/lib.rt \
          os=$(libs)/os/src/lib.rt,core \
          access=$(libs)/access/src/lib.rt,core,os \
          heap=$(libs)/heap/src/lib.rt,core,access,os \
          global=$(libs)/global/src/lib.rt,core \
          alloc=$(libs)/alloc/src/lib.rt,core,global \
          std=$(libs)/std/src/lib.rt,core,access,alloc,global,heap,os

fast: flags = -O3 --whole-program
dev fast:
	mkdir -p $(OUT)
	$(RATTLE)/build/rattle build --unproved $(flags) --crate-name ratgnix \
		--library-crates core,os,access,heap,global,alloc,std \
		--output $(OUT)/ratgnix-$@ $(inputs) ratgnix=src/main.rt,core,std
