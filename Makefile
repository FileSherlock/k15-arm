# k15-arm: PLAT=virt (default: QEMU -M virt), hz (an ARM64 cloud server such as Hetzner CAX:
# QEMU's virt under KVM, EL1, virtio over PCI, UEFI or kexec; tools/hz.sh), or rpi4
# (Raspberry Pi 4, BCM2711). V=1 shows per-routine byte sizes.
PLAT ?= virt
B    ?= $(if $(filter hz,$(PLAT)),build-hz,$(if $(filter virt,$(PLAT)),build-virt,build))
T    := toolchain/usr
export LD_LIBRARY_PATH := $(CURDIR)/$(T)/lib/x86_64-linux-gnu
# (toolchain/usr: binutils unpacked here; otherwise the system's aarch64-linux-gnu-*)
X    ?= $(if $(wildcard $(T)/bin),$(T)/bin/,)aarch64-linux-gnu-
SRC  := $(wildcard src/*.s) $(wildcard src/*.inc) $(wildcard test/*.s)
# K15: where k15 is. Its tools are used here as they are: ec.py for the system; gen.py, pack.py,
# mkimage.py and made.py for an image; verifytest.py for `make test`.
K15  ?= ../k15
export K15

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
# LIFE=1 (tests): `setup` notes when we booted. NAPQ=0 (to measure against): no processor ever rests (poll.s).
# DRBG=0 (the Pi, to measure against): every random bit is the machine's generator's; DRBG=1 (virt, for the tests):
# a generator of each processor's own, as the Pi has it (curves.s: `rand`).
# Any of them, or TEST=1, marks the system as one for tests (os.s:
# VFLAGS), which no system k15-studio ships is; a value said empty is none (`make systems` says them all so).
OPTVARS := CAP TSHARE IDLE DEBUG RACE NOTSO BIGSH KEYLIFE WIN DHMAX LIFE NAPQ DRBG
OPTS := $(strip $(foreach v,$(OPTVARS),$(if $(and $(filter command line,$(origin $(v))),$($(v))),--defsym $(v)=$($(v)))))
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
# The variant: an IPv4 address of its own (OURIP), or DHCP; IPv6 (OURIP6), or none. Said by
# IP and IP6 (below), whose values go only into the image; for a system alone (make system,
# make systems), by FIXIP=1 and V6=1.
FIXIP ?= $(if $(IP),1,0)
V6    ?= $(if $(IP6),1,0)
# MON=1: the variant that shows what the machine is doing (src/mon.s): seconds up, a Pi's temperature and
# throttling, each processor's naps, handshakes, requests, frames lost, in hex at the end of what port 80 says
# to everyone, in a line k15's tools/pack.py leaves room for there (P80=redirect; mkimage.py sees that it has).
# tools/mon.py HOST reads them.
MON   ?= 0
OPTS := $(strip $(OPTS) $(if $(filter 1,$(FIXIP)),--defsym OURIP=1) $(if $(filter 1,$(V6)),--defsym OURIP6=1) \
          $(if $(filter 1,$(MON)),--defsym MON=1))
ASFLAGS += $(OPTS)

all: $(B)/kernel8.img

# ---- The system: everything but the site, the certificate, the key and the addresses ------
# The same bytes for every site (src/os.s says how the image's own part is found: DESC). It
# holds no secret: the curves' constants (tools/ecgen.py, from k15's tools/ec.py) are public.
$(B)/os.o: $(SRC) Makefile $(B)/ec.inc $(B)/opts
	@mkdir -p $(B)
	$(X)as $(ASFLAGS) -alms=$(B)/os.lst -o $@ src/os.s

$(B)/os.elf: $(B)/os.o link.ld
	$(X)ld -nostdlib --no-warn-rwx-segments -T link.ld -Map=$(B)/os.map -o $@ $<

$(B)/system.bin: $(B)/os.elf
	$(X)objcopy -O binary $< $@

$(B)/ec.inc: tools/ecgen.py $(K15)/tools/ec.py
	@mkdir -p $(B)
	python3 -B tools/ecgen.py $(K15) $(B)

system: $(B)/system.bin

# ---- The image: the system, and behind it the descriptor, the key, the chain, the site ---
# (k15's tools/mkimage.py: what k15-studio does too. The image holds the private key: its owner's.
# What else it is made of: below, where gen.py's and pack.py's files are.)
$(B)/kernel8.img: $(B)/system.bin $(K15)/tools/mkimage.py $(K15)/tools/made.py $(B)/ip $(B)/ip6
	umask 077; python3 -B $(K15)/tools/mkimage.py $< $(N) $@ $(if $(IP),-4 $(IP)) $(if $(IP6),-6 $(IP6))
	@chmod go= $@
	@python3 -B $(K15)/tools/made.py $(B) '$(X)as' $(ASFLAGS)
	@python3 tools/sizes.py $(X)nm $(B)/os.elf $@ $(if $(V),-v,)

# The systems k15-studio ships: every variant of PLAT=hz and rpi4 (an address of its own or
# DHCP, IPv6 or none; the Pi's also with MON=1), each in systems/ as
# PLAT-{dhcp,fixed}[-v6][-mon].bin, with SHA256SUMS. Made
# with the defaults alone, whatever the environment or the command line says: TEST=0, CRYPTO
# as PLAT has it, every option empty (none). Each must say it is that variant and no other,
# with no option of a test (k15's tools/mkimage.py shipped), before its sum is written.
SYSTEMS := $(foreach p,hz rpi4,$(p)-dhcp $(p)-dhcp-v6 $(p)-fixed $(p)-fixed-v6) \
           $(foreach v,dhcp dhcp-v6 fixed fixed-v6,rpi4-$(v)-mon)
systems:
	@rm -rf systems; set -e; for s in $(SYSTEMS); do \
	  p=$${s%%-*}; f=0; v=0; m=0; case $$s in *-fixed*) f=1;; esac; case $$s in *-v6*) v=1;; esac; \
	  case $$s in *-mon) m=1;; esac; c=0; case $$p in hz) c=1;; esac; \
	  $(MAKE) --no-print-directory B=build-sys/$$s PLAT=$$p FIXIP=$$f V6=$$v MON=$$m IP= IP6= TEST=0 CRYPTO=$$c $(OPTVARS:%=%=) system; \
	  python3 -B $(K15)/tools/mkimage.py shipped $$s build-sys/$$s/system.bin; \
	  mkdir -p systems; cp build-sys/$$s/system.bin systems/$$s.bin; done
	@cd systems && sha256sum $(SYSTEMS:%=%.bin) > SHA256SUMS && cat SHA256SUMS && du -cb $(SYSTEMS:%=%.bin) | tail -1

# ---- Generated: the certificate and the site, by k15's tools as they are -----------------
# K15 (above): where k15 is. Its tools/gen.py and tools/pack.py write into $(B)/k15, in
# NASM's syntax; its tools/mkimage.py takes from there what goes behind the system: gen.inc
# (EECERT), regs.inc (the key: EDC), site.bin and site.inc. What tests and tools read is
# copied to where k15 has it: $(B)/site.bin, site.json, page80.bin, ca.pem (what clients
# must trust), name. ($(B)/k15 holds the private key: its owner's.)
#
# CERT: the server's identity, $(CERT)/server.key and server.pem. Made on the first build
#   (a private CA and a leaf) for NAME (default 127.0.0.1) and the further names of
#   SAN='a b'; or a real certificate's two files, put there.
# IP: the address the image answers on, its own: then it asks nobody, and its system has
#   nothing of DHCP. Without one (the default) it asks a DHCP server for its address
#   (src/dhcp.s).
# IP6: an IPv6 address it answers on as well (nobody is asked for it: a host says which one
#   a machine has). Default: none, and its system has no IPv6.
# SITE: the folder that is served. P80=redirect: port 80 sends everybody to https://NAME/
#   (default: it serves the page at /). HSTS=seconds, CACHE=seconds, HEADERS='Name: value':
#   headers for every file. COMPRESS=0: no file is also packed compressed.
CERT ?= cert
SITE ?= www
P80  ?= $(if $(filter 1,$(MON)),redirect,page)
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
export CERT NAME SAN P80 HSTS CACHE HEADERS COMPRESS MON

N    := $(B)/k15
GEN  := $(addprefix $(N)/,conf.inc gen.inc ec.inc step.inc regs.inc ca.pem name)
PACK := $(addprefix $(N)/,site.inc site.bin site.json page80.bin)
ASIS := $(addprefix $(B)/,site.bin site.json page80.bin ca.pem name)
ID   := $(CERT)/server.key $(CERT)/server.pem
$(B)/kernel8.img: $(N)/gen.inc $(N)/regs.inc $(N)/site.inc $(N)/site.bin $(ASIS)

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
	@{ printf '%s\n' '$(SITE)' "$$P80" "$$HSTS" "$$CACHE" "$$HEADERS" "$$COMPRESS" "$$MON"; find $(SITE) -type f -printf '%p %s %T@\n' | sort; } > $@.$$$$; \
	 if cmp -s $@.$$$$ $@; then rm $@.$$$$; else mv $@.$$$$ $@; fi
FORCE:

# (an identity that is not there, or not all of it, is made by gen.py before the rest)
$(ID) &: ;
$(GEN) &: $(K15)/tools/gen.py $(K15)/tools/ec.py $(ID) $(B)/names.conf
	@mkdir -p $(N)
	umask 077; python3 -B $(K15)/tools/gen.py $(N)
$(PACK) &: $(K15)/tools/pack.py $(B)/site.conf $(GEN)
	python3 -B $(K15)/tools/pack.py $(SITE) $(N)
$(ASIS): $(B)/%: $(N)/%
	@cp $< $@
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
# Before them, mkimage.py's `verify`: the first image passes, and changed in 24 ways none does.
# The Pi's own card (src/genet.s) has one group, genet, and that runs in two images made for
# the Pi, the smallest and the one with everything: its registers are RAM there (plat.inc).
TESTIP := 10.0.2.15
NOTSOG := virtio seg send tcp tcpnet ip6
CRYPTOG := sha setup aes tls send request conn timer tcp tcpnet ip6 ring pair
test:
ifneq ($(filter-out genet mon,$(or $(ARGS),all)),)
	@$(MAKE) --no-print-directory B=build-test PLAT=virt TEST=1 SITE=test/www IP=$(TESTIP) DRBG=1
	python3 -B $(K15)/tools/verifytest.py build-test/system.bin build-test/kernel8.img
	python3 test/unit.py build-test $(ARGS)
	@$(MAKE) --no-print-directory B=build-testx PLAT=virt TEST=1 SITE=test/www IP= IP6=fd00:15::15 DRBG=1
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
ifneq ($(filter genet mon,$(or $(ARGS),genet)),)
	@$(MAKE) --no-print-directory B=build-testg PLAT=rpi4 TEST=1 SITE=test/www IP=$(TESTIP) CRYPTO=0 MON=0
	python3 test/unit.py build-testg genet
	@$(MAKE) --no-print-directory B=build-testgx PLAT=rpi4 TEST=1 SITE=test/www IP= IP6=fd00:15::15 CRYPTO=0 MON=1 P80=redirect
	python3 -B $(K15)/tools/verifytest.py build-testgx/system.bin build-testgx/kernel8.img
	python3 test/unit.py build-testgx genet mon
endif

# Instructions the hot routines take (test/bench.py: QEMU counts them), in the image `make test` makes,
# and in the one it makes with CRYPTO=1.
bench:
	@$(MAKE) --no-print-directory B=build-test PLAT=virt TEST=1 SITE=test/www IP=$(TESTIP) DRBG=1
	python3 -B test/bench.py build-test
	@$(MAKE) --no-print-directory B=build-testc PLAT=virt TEST=1 SITE=test/www IP=$(TESTIP) CRYPTO=1
	python3 -B test/bench.py build-testc

clean:
	rm -rf build* systems

.PHONY: all system systems sizes dis test bench clean FORCE
