#!/bin/bash
# generic re-census roll: junk shuffle + holder + analyze X + parity/craft check
# usage: recensus_roll_gen.sh <bootlogprefix e.g. b57> <mincraft_hex> <sfx1> [sfx2 ...]
set -u
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO" || exit 9
PFX=$1; MINCRAFT_HEX=$2; MINCRAFT=$(( $2 ))
shift 2

for SFX in "$@"; do
  LOGDEV=/data/local/tmp/gl-home/x-census-${PFX}${SFX}.log
  LOGHOST=data/x-census-${PFX}${SFX}.log
  echo "=== ROLL ${PFX}${SFX} (mincraft=$(printf '0x%x' $MINCRAFT)) ==="
  adb shell "cd /data/local/tmp/gl-home && pkill -x x_census_hold3; sleep 1; rm -f census.data .junk.tmp; N=\$((4 + \$(od -An -N1 -tu1 /dev/urandom) % 45)); echo SHUFFLE_N=\$N; head -c \$((N*1024)) /dev/urandom > .junk.tmp; head -c 16384 /dev/urandom > census.data; sync"
  timeout 8 adb shell "cd /data/local/tmp/gl-home && setsid nohup env HOLD_SEC=1800 ./x_census_hold3 > x-census-${PFX}${SFX}.log 2>&1 < /dev/null &" >/dev/null 2>&1
  sleep 2
  PID=$(adb shell "pgrep -x x_census_hold3" | tr -dc 0-9)
  echo "holder pid=$PID"
  if [ -z "$PID" ]; then echo "HOLDER LAUNCH FAILED"; continue; fi
  OK=0
  for i in $(seq 1 40); do
    if adb shell "tail -1 $LOGDEV 2>/dev/null" | grep -q "# HOLD start"; then OK=1; break; fi
    sleep 4
  done
  if [ "$OK" != "1" ]; then echo "NO HOLD START after 160s"; continue; fi
  adb pull "$LOGDEV" "$LOGHOST" >/dev/null 2>&1 || { echo "PULL FAILED"; continue; }
  grep -a "# PHYS " "$LOGHOST"
  CRAFT=$(grep -a "# PHYS off=0 phys=" "$LOGHOST" | head -1 | sed 's/.*phys=//' | tr -dc '0-9a-f')
  TGT=$(grep -a "# PHYS off=1000 phys=" "$LOGHOST" | head -1 | sed 's/.*phys=//' | tr -dc '0-9a-f')
  P2=$(grep -a "# PHYS2 stable=" "$LOGHOST" | head -1)
  ANALYZE_OUT=$(python3 analyze_x.py "$LOGHOST" --auto 2>&1)
  ARC=$?
  VERD=$(echo "$ANALYZE_OUT" | tail -1)
  echo "$ANALYZE_OUT" | grep -E "cand X=|VERDICT|AMBIGUOUS|NO CANDIDATE" | tail -3
  python3 - "$CRAFT" "$TGT" "$MINCRAFT_HEX" "$ARC" "$VERD" "$P2" <<'PY'
import sys
craft=int(sys.argv[1],16); tgt=int(sys.argv[2],16)
mincraft=int(sys.argv[3],16); arc=int(sys.argv[4])
verd=sys.argv[5]; p2=sys.argv[6]
odd=((craft>>16)&1)==1
x=None
if verd.startswith("VERDICT X="):
    x=int(verd.split("VERDICT X=")[1].split()[0],16)
print(f"craft={craft:#x} tgt={tgt:#x} bit16={(craft>>16)&1} parity={'IMPAR' if odd else 'PAR'} craft>=mincraft({mincraft:#x})={craft>=mincraft} craft>=0x80080000={craft>=0x80080000} aligned={craft%0x1000==0} distinct={craft!=tgt} p2='{p2}' analyze_rc={arc} X={x if x is None else hex(x)}")
ok = odd and craft>=mincraft and craft>=0x80080000 and craft%0x1000==0 and craft!=tgt and arc==0 and x is not None and ('stable=3/3' in p2)
print("RESULT=" + ("GOOD" if ok else "REJECT"))
sys.exit(0 if ok else 1)
PY
  if [ $? -eq 0 ]; then echo ">>> GOOD ROLL: ${PFX}${SFX} craft=${CRAFT} (holder pid=$PID alive)"; exit 0; fi
done
echo "NO GOOD ROLL in this batch"
exit 1
