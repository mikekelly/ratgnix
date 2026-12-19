# `make check` proves and optimizes. `make dev` and `make fast` skip every
# proof: use them to iterate, never as evidence, and never on untrusted input.
RATTLE ?= ../rattle/rattle
OUT ?= build
BAZEL ?= bazel

.PHONY: all check dev fast h1check h2check tlscheck quiccheck test loadgen
all: check

check:
	$(BAZEL) build //:ratgnix //tools/h1check //tools/h2check //tools/tlscheck //tools/quiccheck

libs := $(RATTLE)/library
inputs := core=$(libs)/core/src/lib.rt \
          os=$(libs)/os/src/lib.rt,core \
          access=$(libs)/access/src/lib.rt,core,os \
          heap=$(libs)/heap/src/lib.rt,core,access,os \
          global=$(libs)/global/src/lib.rt,core \
          alloc=$(libs)/alloc/src/lib.rt,core,global \
          std=$(libs)/std/src/lib.rt,core,access,alloc,global,heap,os

crates := http=crates/http/src/lib.rt,core,std \
          h2=crates/h2/src/lib.rt,core,std,http
secure := tls=crates/tls/src/lib.rt,core,std
quic := quic=crates/quic/src/lib.rt,core,std,tls

fast: flags = -O3 --whole-program
dev fast:
	mkdir -p $(OUT)
	$(RATTLE)/build/rattle build --unproved $(flags) --crate-name ratgnix \
		--library-crates core,os,access,heap,global,alloc,std \
		--output $(OUT)/ratgnix-$@ $(inputs) $(crates) $(secure) ratgnix=src/main.rt,core,std,http,h2,tls

# The harnesses that tests drive: see tools/h1check and tools/h2check.
h1check:
	mkdir -p $(OUT)
	$(RATTLE)/build/rattle build --unproved --crate-name h1check \
		--library-crates core,os,access,heap,global,alloc,std \
		--output $(OUT)/h1check $(inputs) $(crates) h1check=tools/h1check/src/main.rt,core,std,http

h2check:
	mkdir -p $(OUT)
	$(RATTLE)/build/rattle build --unproved --crate-name h2check \
		--library-crates core,os,access,heap,global,alloc,std \
		--output $(OUT)/h2check $(inputs) $(crates) h2check=tools/h2check/src/main.rt,core,std,http,h2

tlscheck:
	mkdir -p $(OUT)
	$(RATTLE)/build/rattle build --unproved $(TLSFLAGS) --crate-name tlscheck \
		--library-crates core,os,access,heap,global,alloc,std \
		--output $(OUT)/tlscheck $(inputs) $(secure) tlscheck=tools/tlscheck/src/main.rt,core,std,tls

quiccheck:
	mkdir -p $(OUT)
	$(RATTLE)/build/rattle build --unproved $(QUICFLAGS) --crate-name quiccheck \
		--library-crates core,os,access,heap,global,alloc,std \
		--output $(OUT)/quiccheck $(inputs) $(secure) $(quic) quiccheck=tools/quiccheck/src/main.rt,core,std,tls,quic

# Runs the suite against the unproved build. Set RATGNIX, H1CHECK, H2CHECK,
# TLSCHECK and QUICCHECK to test other executables, such as the ones
# `make check` leaves in bazel-bin.
test: dev h1check h2check tlscheck quiccheck
	RATGNIX=$(abspath $(OUT))/ratgnix-dev H1CHECK=$(abspath $(OUT))/h1check H2CHECK=$(abspath $(OUT))/h2check \
		TLSCHECK=$(abspath $(OUT))/tlscheck QUICCHECK=$(abspath $(OUT))/quiccheck \
		python3 -m unittest discover -s tests $(TESTFLAGS)

# A small load generator for tools/bench.py. See its first lines.
loadgen:
	mkdir -p $(OUT)
	$(CC) -O2 -Wall -o $(OUT)/loadgen tools/loadgen/loadgen.c
