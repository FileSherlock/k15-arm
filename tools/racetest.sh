#!/usr/bin/env bash
# The test of what happens when a slot changes hands while its connection's timer has it
# in hand (k15's tools/racetest.py has the story, and is run as it is): an image with 32
# slots in which "long quiet" is two minutes and the timer stops at the point in question
# (make RACE=N IDLE=1 CAP=32: timer.s), with k15's tools/mksite.py's site in it, over tap,
# on two processors or more (SMP, default 2).
#   unshare -Urn tools/racetest.sh 1     the slot is taken before the timer says "in use"
#   unshare -Urn tools/racetest.sh 2     and after
# (k15 has a third: its `find` counts a bucket's free slots and then walks to one, which may
# be gone by then. Here `find` looks at each slot once, and a new connection asks for the
# one it saw, as it saw it: test_pair and test_tcp in test/unit.py.)
cd "$(dirname "$0")/.." || exit 1
N=${1:-1}
export SMP=${SMP:-2}
if [[ $SMP == 1 ]]; then echo "ok: (one processor: nobody to take a slot from under its timer)"; exit 0; fi
export B=${B:-build-race$N}
mkdir -p "$B"
python3 -B ../k15/tools/mksite.py "$B/www" >/dev/null || exit 1
make -s PLAT=virt B="$B" SITE="$B/www" RACE="$N" IDLE=1 CAP=32 >/dev/null || { echo "BUILD FAILED"; exit 1; }
exec env DELAY=20 tools/tap.sh python3 -B ../k15/tools/racetest.py "$N"
