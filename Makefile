# `make check` proves and optimizes. `make dev` and `make fast` skip every
# proof: use them to iterate, never as evidence, and never on untrusted input.
RATTLE ?= ../rattle/rattle
OUT ?= build
BAZEL ?= bazel

.PHONY: all check dev fast h1check test loadgen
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

crates := http=crates/http/src/lib.rt,core,std

fast: flags = -O3 --whole-program
dev fast:
	mkdir -p $(OUT)
	$(RATTLE)/build/rattle build --unproved $(flags) --crate-name ratgnix \
		--library-crates core,os,access,heap,global,alloc,std \
		--output $(OUT)/ratgnix-$@ $(inputs) $(crates) ratgnix=src/main.rt,core,std,http

# The harness that tests drive: see tools/h1check/src/main.rt.
h1check:
	mkdir -p $(OUT)
	$(RATTLE)/build/rattle build --unproved --crate-name h1check \
		--library-crates core,os,access,heap,global,alloc,std \
		--output $(OUT)/h1check $(inputs) $(crates) h1check=tools/h1check/src/main.rt,core,std,http

# Runs the suite against the unproved build. Set RATGNIX and H1CHECK to test
# other executables, such as the ones `make check` leaves in bazel-bin.
test: dev h1check
	RATGNIX=$(abspath $(OUT))/ratgnix-dev H1CHECK=$(abspath $(OUT))/h1check \
		python3 -m unittest discover -s tests $(TESTFLAGS)

# A small load generator for tools/bench.py. See its first lines.
loadgen:
	mkdir -p $(OUT)
	$(CC) -O2 -Wall -o $(OUT)/loadgen tools/loadgen/loadgen.c
