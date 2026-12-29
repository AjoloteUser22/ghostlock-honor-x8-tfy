#!/bin/bash
set -u
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO" || exit 9
ROLL_TMP="${TMPDIR:-/tmp}/tfy_roll_last.log"
for IDX in $(seq 1 200); do
  adb shell "cd /data/local/tmp/gl-home && pkill -x x_census_hold3; pkill -x x_census_hold4; sleep 0.5; rm -f census.data .junk.tmp; N=\$((4 + \$(od -An -N1 -tu1 /dev/urandom) % 45)); head -c \$((N*1024)) /dev/urandom > .junk.tmp; head -c 16384 /dev/urandom > census.data; sync" >/dev/null 2>&1
  LOGDEV=/data/local/tmp/gl-home/x-census-ksu-roll.log
  timeout 8 adb shell "cd /data/local/tmp/gl-home && setsid nohup env HOLD_SEC=3600 KREG_ITERS=0 ./x_census_hold4 > x-census-ksu-roll.log 2>&1 < /dev/null &" >/dev/null 2>&1
  OK=0
  for i in $(seq 1 25); do
    if adb shell "tail -1 $LOGDEV 2>/dev/null" | grep -q "# HOLD start"; then OK=1; break; fi
    sleep 1
  done
  if [ "$OK" != "1" ]; then echo "roll $IDX NO HOLD START"; continue; fi
  adb shell "cat $LOGDEV" > "$ROLL_TMP" 2>/dev/null
  P0=$(grep -a "# PHYS off=0 phys=" $ROLL_TMP | head -1 | sed 's/.*phys=//' | tr -dc '0-9a-f')
  P1=$(grep -a "# PHYS off=1000 phys=" $ROLL_TMP | head -1 | sed 's/.*phys=//' | tr -dc '0-9a-f')
  P2=$(grep -a "# PHYS off=2000 phys=" $ROLL_TMP | head -1 | sed 's/.*phys=//' | tr -dc '0-9a-f')
  P2S=$(grep -a "# PHYS2 stable=" $ROLL_TMP | head -1)
  PID=$(adb shell "pgrep -x x_census_hold4 | head -1" | tr -dc '0-9')
  RES=$(python3 - "$P0" "$P1" "$P2" "$P2S" "$PID" <<'PY'
import sys
try:
    p0=int(sys.argv[1],16); p1=int(sys.argv[2],16); p2=int(sys.argv[3],16)
except Exception as e:
    print('PARSE_ERR'); sys.exit(1)
p2s=sys.argv[4]; pid=sys.argv[5]
def goodv(p):
    return (p & 0xffff)==0 and ((p>>24)&1)==1
cands=[]
for name,p in [('1000',p1),('2000',p2)]:
    if goodv(p): cands.append((name,p))
if pid and 'stable=3/3' in p2s and p0>=0x40000000 and p0<0x200000000 and p0%0x1000==0 and ((p0>>16)&1)==1 and p0!=p1 and p0!=p2 and cands:
    name,p=cands[0]
    print(f"GOOD craft={p0:#x} vpage={name} vphys={p:#x} pid={pid} p1={p1:#x} p2={p2:#x}")
    sys.exit(0)
print(f"try craft={p0:#x} p1={p1:#x} p2={p2:#x} p2s='{p2s}' pid='{pid}' cands={cands}")
sys.exit(1)
PY
)
  RC=$?
  echo "roll $IDX $RES"
  if [ "$RC" = "0" ]; then exit 0; fi
done
exit 1
