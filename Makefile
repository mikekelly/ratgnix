# `make check` proves and optimizes. `make dev` and `make fast` skip every
# proof: use them to iterate, never as evidence, and never on untrusted input.
RATTLE ?= ../rattle/rattle
OUT ?= build
BAZEL ?= bazel

.PHONY: all check dev fast h1check h2check h3check tlscheck quiccheck test loadgen
all: check

check:
	$(BAZEL) build //:ratgnix //tools/h1check //tools/h2check //tools/h3check //tools/tlscheck //tools/quiccheck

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
# The post-quantum libraries that crates/tls uses, as Bazel fetched them at
# the commits MODULE.bazel pins (`bazel fetch //:ratgnix` does that alone).
EXTERNAL ?= $(shell $(BAZEL) info output_base 2>/dev/null)/external
pq := fips202=$(EXTERNAL)/rattle_sha3+/fips202/src/lib.rt,core,std \
      keccak=$(EXTERNAL)/rattle_sha3+/keccak/src/lib.rt,core,std,fips202 \
      sha3=$(EXTERNAL)/rattle_sha3+/sha3/src/lib.rt,core,std,fips202,keccak \
      fips203=$(EXTERNAL)/rattle_mlkem+/fips203/src/lib.rt,core,std,fips202 \
      mlkem=$(EXTERNAL)/rattle_mlkem+/mlkem/src/lib.rt,core,std,fips202,fips203,sha3 \
      rfc7748=$(EXTERNAL)/rattle_x25519+/rfc7748/src/lib.rt,core,std \
      x25519=$(EXTERNAL)/rattle_x25519+/x25519/src/lib.rt,core,std,rfc7748 \
      x25519mlkem768=$(EXTERNAL)/rattle_x25519mlkem768+/x25519mlkem768/src/lib.rt,core,std,mlkem,rfc7748,x25519 \
      fips204=$(EXTERNAL)/rattle_mldsa+/fips204/src/lib.rt,core,std,fips202 \
      mldsa=$(EXTERNAL)/rattle_mldsa+/mldsa/src/lib.rt,core,std,fips202,fips204,sha3 \
      p384spec=$(EXTERNAL)/rattle_p384+/p384spec/src/lib.rt,core,std \
      p384=$(EXTERNAL)/rattle_p384+/p384/src/lib.rt,core,std,p384spec \
      secp384r1mlkem1024=$(EXTERNAL)/rattle_secp384r1mlkem1024+/secp384r1mlkem1024/src/lib.rt,core,std,mlkem,p384,p384spec
secure := $(pq) tls=crates/tls/src/lib.rt,core,std,mldsa,x25519mlkem768,secp384r1mlkem1024
quic := quic=crates/quic/src/lib.rt,core,std,tls
h3 := h3=crates/h3/src/lib.rt,core,std,http,h2

fast: flags = -O3 --whole-program
dev fast:
	mkdir -p $(OUT)
	$(RATTLE)/build/rattle build --unproved $(flags) --crate-name ratgnix \
		--library-crates core,os,access,heap,global,alloc,std \
		--output $(OUT)/ratgnix-$@ $(inputs) $(crates) $(h3) $(secure) $(quic) \
		ratgnix=src/main.rt,core,std,http,h2,h3,tls,quic

# The harnesses that tests drive: see each one's first lines under tools.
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

h3check:
	mkdir -p $(OUT)
	$(RATTLE)/build/rattle build --unproved --crate-name h3check \
		--library-crates core,os,access,heap,global,alloc,std \
		--output $(OUT)/h3check $(inputs) $(crates) $(h3) h3check=tools/h3check/src/main.rt,core,std,http,h2,h3

tlscheck:
	mkdir -p $(OUT)
	$(RATTLE)/build/rattle build --unproved $(TLSFLAGS) --crate-name tlscheck \
		--library-crates core,os,access,heap,global,alloc,std \
		--output $(OUT)/tlscheck $(inputs) $(secure) tlscheck=tools/tlscheck/src/main.rt,core,std,tls

quiccheck:
	mkdir -p $(OUT)
	$(RATTLE)/build/rattle build --unproved $(QUICFLAGS) --crate-name quiccheck \
		--library-crates core,os,access,heap,global,alloc,std \
		--output $(OUT)/quiccheck $(inputs) $(crates) $(h3) $(secure) $(quic) \
		quiccheck=tools/quiccheck/src/main.rt,core,std,http,h2,h3,tls,quic

# Runs the suite against the unproved build. Set RATGNIX, H1CHECK, H2CHECK,
# H3CHECK, TLSCHECK and QUICCHECK to test other executables, such as the
# ones `make check` leaves in bazel-bin.
test: dev h1check h2check h3check tlscheck quiccheck
	RATGNIX=$(abspath $(OUT))/ratgnix-dev H1CHECK=$(abspath $(OUT))/h1check H2CHECK=$(abspath $(OUT))/h2check \
		H3CHECK=$(abspath $(OUT))/h3check TLSCHECK=$(abspath $(OUT))/tlscheck QUICCHECK=$(abspath $(OUT))/quiccheck \
		python3 -m unittest discover -s tests $(TESTFLAGS)

# A small load generator for tools/bench.py. See its first lines.
loadgen:
	mkdir -p $(OUT)
	$(CC) -O2 -Wall -o $(OUT)/loadgen tools/loadgen/loadgen.c
