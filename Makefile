# k15-arm: PLAT=virt (default: QEMU -M virt), hz (an ARM64 cloud server such as Hetzner CAX:
# QEMU's virt under KVM, EL1, virtio over PCI, UEFI or kexec; tools/hz.sh), or rpi4
# (Raspberry Pi 4, BCM2711: untested on hardware). V=1 shows per-routine byte sizes.
PLAT ?= virt
B    ?= $(if $(filter hz,$(PLAT)),build-hz,$(if $(filter virt,$(PLAT)),build-virt,build))
T    := toolchain/usr
export LD_LIBRARY_PATH := $(CURDIR)/$(T)/lib/x86_64-linux-gnu
# (toolchain/usr: binutils unpacked here; otherwise the system's aarch64-linux-gnu-*)
X    ?= $(if $(wildcard $(T)/bin),$(T)/bin/,)aarch64-linux-gnu-
SRC  := $(wildcard src/*.s) $(wildcard src/*.inc) $(wildcard test/*.s)

# Strict ARMv8.0-A (BCM2711 Cortex-A72 has no AES, PMULL64, SHA2 or LSE).
# TEST=1 (make test): test/drv.s stands at `_start` and runs routines one by one.
TEST ?= 0
# DEBUG=1: src/debug.s (`dbg`, `dbgx`: the serial line) and what the sources say .ifdef DEBUG.
ASFLAGS := -march=armv8-a --fatal-warnings --defsym TEST=$(TEST) \
	--defsym VIRT=$(if $(filter virt hz,$(PLAT)),1,0) --defsym HZ=$(if $(filter hz,$(PLAT)),1,0) \
	-I src -I $(B) -I test
# make CAP=n: no more than n slots in each connection table (to test full ones). TSHARE=n:
# the TLS table gets 1/2^n of the tables' memory (3). IDLE=n: see os.s. DEBUG=1: see above. RACE=n (tests): the
# timer stops in the middle of a connection it has in hand (timer.s, tools/racetest.sh). NOTSO=1 (virt, hz): the
# card is never asked to cut frames into segments, and the image has nothing of that (os.s: TSO); BIGSH=n (tests):
# a processor has 2^n frames for it to cut (3); KEYLIFE, WIN, DHMAX: see os.s. (Said to make, not found in the
# environment; $(B)/opts changes when they do, or when PLAT or TEST does: a directory's image is made anew.)
OPTS := $(strip $(foreach v,CAP TSHARE IDLE DEBUG RACE NOTSO BIGSH KEYLIFE WIN DHMAX,$(if $(filter command line,$(origin $(v))),--defsym $(v)=$($(v)))))
# CRYPTO=1: AES, GHASH and SHA-256 by the instructions of ARMv8's Cryptography Extension (aese, the 64-bit pmull,
# sha256h: src/aesgcm.s, sha.s), and nothing of the S-box and the tables they replace. PLAT=hz has it unless
# CRYPTO=0 is said (a Neoverse-N1 has them), virt only if CRYPTO=1 is. No image for a Pi 4: its cores have none of
# them (`make test CRYPTO=1`, which says PLAT to the makes it starts, is every test image with it but the Pi's two).
ifneq ($(filter-out 0,$(if $(filter command line,$(origin CRYPTO)),$(CRYPTO),$(if $(filter hz,$(PLAT)),1,0))),)
ifeq ($(filter virt hz,$(PLAT)),)
ifneq ($(filter-out test bench clean,$(or $(MAKECMDGOALS),all)),)
$(error CRYPTO=1: a Raspberry Pi 4 has no AES, PMULL or SHA2 instructions (PLAT=virt or hz))
endif
endif
OPTS := $(strip $(OPTS) --defsym CRYPTO=1)
endif
ASFLAGS += $(OPTS)

all: $(B)/kernel8.img

# (the object, its listing and the image hold the private key: for their owner's eyes only
# from the moment they are made (umask 077), and if they were there before (chmod))
$(B)/os.o: $(SRC) Makefile
	@mkdir -p $(B)
	umask 077; $(X)as $(ASFLAGS) -alms=$(B)/os.lst -o $@ src/os.s
	@chmod go= $@ $(B)/os.lst

$(B)/os.elf: $(B)/os.o link.ld
	umask 077; $(X)ld -nostdlib --no-warn-rwx-segments -T link.ld -Map=$(B)/os.map -o $@ $<
	@chmod go= $@

$(B)/kernel8.img: $(B)/os.elf
	umask 077; $(X)objcopy -O binary $< $@
	@chmod go= $@
	@python3 tools/sizes.py $(X)nm $< $@ $(if $(V),-v,)

# ---- Generated: the certificate and the site, by k15's tools as they are -----------------
# K15: where k15 is. Its tools/gen.py and tools/pack.py write into $(B)/k15, in NASM's
# syntax. What os.s includes of that (GEN) tools/inc.py says to GNU as: $(B)/conf.inc,
# gen.inc, site.inc. What it takes as it is, and what tests read, is copied to where k15
# has it: $(B)/site.bin, site.json, page80.bin, ca.pem (what clients must trust), name.
# ($(B)/k15 also has gen.py's ec.inc, step.inc and regs.inc: the private key, its owner's.)
#
# CERT: the server's identity, $(CERT)/server.key and server.pem. Made on the first build
#   (a private CA and a leaf) for NAME (default 127.0.0.1) and the further names of
#   SAN='a b'; or a real certificate's two files, put there.
# IP: the address the image answers on, built in: then it asks nobody, and has nothing of
#   DHCP. Without one (the default) it asks a DHCP server for its address (src/dhcp.s).
# IP6: an IPv6 address it answers on as well (default: none, and no IPv6 in the image).
# SITE: the folder that is served. P80=redirect: port 80 sends everybody to https://NAME/
#   (default: it serves the page at /). HSTS=seconds, CACHE=seconds, HEADERS='Name: value':
#   headers for every file. COMPRESS=0: no file is also packed compressed.
K15  ?= ../k15
CERT ?= cert
IP   ?=
SITE ?= www
P80  ?= page
HSTS ?=
CACHE ?= 600
HEADERS ?=
COMPRESS ?= 1
# (a NAME from the environment that is this machine's own name is not meant for us: WSL
# exports that to every shell)
ifeq ($(origin NAME),environment)
ifeq ($(NAME),$(shell hostname))
NAME :=
endif
endif
# (they reach the tools by way of the environment, as they are: no shell reads them)
export CERT NAME SAN P80 HSTS CACHE HEADERS COMPRESS

# OURIP: the address as a number, as it is in a packet when loaded little-endian
OURIP := $(if $(IP),$(or $(shell python3 -c 'import ipaddress; print("0x" + ipaddress.IPv4Address("$(IP)").packed[::-1].hex())' 2>/dev/null),$(error IP=$(IP) is not an IPv4 address)),)
ASFLAGS += --defsym GEN=1 $(OURIP:%=--defsym OURIP=%)
# IP6: an IPv6 address for the image as well (nobody is asked for it: a host says which one
# a machine has). Without it the image has no IPv6 in it. OURIP6: its two halves as they
# are in a packet when loaded little-endian (IP6A, IP6B).
IP6  ?=
OURIP6 := $(if $(IP6),$(or $(shell python3 -c 'import ipaddress; b = ipaddress.IPv6Address("$(IP6)").packed; print("--defsym OURIP6=1 --defsym IP6A=0x%016x --defsym IP6B=0x%016x" % (int.from_bytes(b[:8], "little"), int.from_bytes(b[8:], "little")))' 2>/dev/null),$(error IP6=$(IP6) is not an IPv6 address)),)
ASFLAGS += $(OURIP6)

N    := $(B)/k15
GEN  := $(addprefix $(N)/,conf.inc gen.inc ec.inc step.inc regs.inc ca.pem name)
PACK := $(addprefix $(N)/,site.inc site.bin site.json page80.bin)
INCS := $(addprefix $(B)/,conf.inc gen.inc site.inc)
ASIS := $(addprefix $(B)/,site.bin site.json page80.bin ca.pem name)
ID   := $(CERT)/server.key $(CERT)/server.pem
$(B)/os.o: $(INCS) $(ASIS) $(B)/ip $(B)/ip6 $(B)/opts

# $(B)/ip, ip6, opts, names.conf, site.conf change when the addresses, the options, the names, or
# the site's settings and files (names, sizes, times) do
$(B)/ip: FORCE
	@mkdir -p $(B)
	@printf '%s' '$(IP)' > $@.$$$$; if cmp -s $@.$$$$ $@; then rm $@.$$$$; else mv $@.$$$$ $@; fi
$(B)/ip6: FORCE
	@mkdir -p $(B)
	@printf '%s' '$(IP6)' > $@.$$$$; if cmp -s $@.$$$$ $@; then rm $@.$$$$; else mv $@.$$$$ $@; fi
$(B)/opts: FORCE
	@mkdir -p $(B)
	@printf '%s' 'PLAT=$(PLAT) TEST=$(TEST) $(OPTS)' > $@.$$$$; if cmp -s $@.$$$$ $@; then rm $@.$$$$; else mv $@.$$$$ $@; fi
$(B)/names.conf: FORCE
	@mkdir -p $(B)
	@echo '$(NAME) $(SAN)' > $@.$$$$; if cmp -s $@.$$$$ $@; then rm $@.$$$$; else mv $@.$$$$ $@; fi
$(B)/site.conf: FORCE
	@mkdir -p $(B)
	@{ printf '%s\n' '$(SITE)' "$$P80" "$$HSTS" "$$CACHE" "$$HEADERS" "$$COMPRESS"; find $(SITE) -type f -printf '%p %s %T@\n' | sort; } > $@.$$$$; \
	 if cmp -s $@.$$$$ $@; then rm $@.$$$$; else mv $@.$$$$ $@; fi
FORCE:

# (an identity that is not there, or not all of it, is made by gen.py before the rest)
$(ID) &: ;
$(GEN) &: $(K15)/tools/gen.py $(K15)/tools/ec.py $(ID) $(B)/names.conf
	@mkdir -p $(N)
	python3 -B $(K15)/tools/gen.py $(N)
$(PACK) &: $(K15)/tools/pack.py $(B)/site.conf $(GEN)
	python3 -B $(K15)/tools/pack.py $(SITE) $(N)
$(INCS): $(B)/%: $(N)/% tools/inc.py
	@python3 tools/inc.py $< $@
$(ASIS): $(B)/%: $(N)/%
	@cp $< $@
# The curves' read-only data (src/curves.s): tools/ecgen.py writes $(B)/ec.inc (the curve
# machine's programs, from k15's tools/ec.py) and $(B)/regs.inc (curve constants and the
# PRIVATE KEY, from what gen.py wrote).
$(B)/ec.inc $(B)/regs.inc &: tools/ecgen.py $(K15)/tools/ec.py $(N)/regs.inc
	@umask 077; python3 -B tools/ecgen.py $(K15) $(B) $(N)/regs.inc
$(B)/os.o: $(B)/ec.inc $(B)/regs.inc
# ---- end of the generated files ----------------------------------------------------------

sizes: $(B)/kernel8.img
	@python3 tools/sizes.py $(X)nm $(B)/os.elf $< -v

dis: all
	$(X)objdump -d $(B)/os.elf

# The routines against pyca/cryptography, one by one, in QEMU (test/unit.py; ARGS: which).
# (The image they are in serves test/www: files of every kind the packer tells apart.)
# Twice: the smallest image (an address of its own, no IPv6), and the one that has
# everything (no address: DHCP; and an IPv6 address), where the same must hold and more.
# Those two are for a card that cuts frames into segments (TSO). The Pi's is none, so the
# groups whose code is another without it run in two images more, built with NOTSO=1.
# And two with CRYPTO=1 (QEMU's Cortex-A72 has the instructions): everything in the smallest
# image, and in the one that has everything the groups that reach AES or SHA-256.
# The Pi's own card (src/genet.s) has one group, genet, and that runs in two images made for
# the Pi, the smallest and the one with everything: its registers are RAM there (plat.inc).
TESTIP := 10.0.2.15
NOTSOG := virtio seg send tcp tcpnet ip6
CRYPTOG := sha setup aes tls send request conn timer tcp tcpnet ip6 ring pair
test:
ifneq ($(filter-out genet,$(or $(ARGS),all)),)
	@$(MAKE) --no-print-directory B=build-test PLAT=virt TEST=1 SITE=test/www IP=$(TESTIP)
	python3 test/unit.py build-test $(ARGS)
	@$(MAKE) --no-print-directory B=build-testx PLAT=virt TEST=1 SITE=test/www IP= IP6=fd00:15::15
	python3 test/unit.py build-testx $(ARGS)
	@$(MAKE) --no-print-directory B=build-testn PLAT=virt TEST=1 SITE=test/www IP=$(TESTIP) NOTSO=1
	python3 test/unit.py build-testn $(or $(ARGS),$(NOTSOG))
	@$(MAKE) --no-print-directory B=build-testnx PLAT=virt TEST=1 SITE=test/www IP= IP6=fd00:15::15 NOTSO=1
	python3 test/unit.py build-testnx $(or $(ARGS),$(NOTSOG))
	@$(MAKE) --no-print-directory B=build-testc PLAT=virt TEST=1 SITE=test/www IP=$(TESTIP) CRYPTO=1
	python3 test/unit.py build-testc $(ARGS)
	@$(MAKE) --no-print-directory B=build-testcx PLAT=virt TEST=1 SITE=test/www IP= IP6=fd00:15::15 CRYPTO=1
	python3 test/unit.py build-testcx $(or $(ARGS),$(CRYPTOG))
endif
ifneq ($(filter genet,$(or $(ARGS),genet)),)
	@$(MAKE) --no-print-directory B=build-testg PLAT=rpi4 TEST=1 SITE=test/www IP=$(TESTIP) CRYPTO=0
	python3 test/unit.py build-testg genet
	@$(MAKE) --no-print-directory B=build-testgx PLAT=rpi4 TEST=1 SITE=test/www IP= IP6=fd00:15::15 CRYPTO=0
	python3 test/unit.py build-testgx genet
endif

# Instructions the hot routines take (test/bench.py: QEMU counts them), in the image `make test` makes,
# and in the one it makes with CRYPTO=1.
bench:
	@$(MAKE) --no-print-directory B=build-test PLAT=virt TEST=1 SITE=test/www IP=$(TESTIP)
	python3 -B test/bench.py build-test
	@$(MAKE) --no-print-directory B=build-testc PLAT=virt TEST=1 SITE=test/www IP=$(TESTIP) CRYPTO=1
	python3 -B test/bench.py build-testc

clean:
	rm -rf build*

.PHONY: all sizes dis test bench clean FORCE
