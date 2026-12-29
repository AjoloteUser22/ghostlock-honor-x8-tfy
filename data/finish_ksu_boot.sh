#!/bin/bash
# Finish a fresh-boot KernelSU-Next run after recensus + roll_v obtained craft/V.
# usage: finish_ksu_boot.sh <pfx> <craft_hex> <vphys_hex> <x_hex>
set -u
PFX=${1:?pfx}; CRAFT_IN=${2:?craft}; VPHYS_IN=${3:?vphys}; X_IN=${4:?x}
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO" || exit 9
DEVGL=/data/local/tmp/gl-home
# Optional: TFY_KERNEL_ELF=/path/to/kernel_tfy.elf overrides the bundled
# firmware/tfy-symbols.txt.gz table.
[ -n "${TFY_KERNEL_ELF:-}" ] && export TFY_KERNEL_ELF
PROFILE="data/tfy-profile-ksu-${PFX}.bin"
GENOUT="data/gen-ksu-${PFX}.txt"
PARSECHK="data/parse-ksu-${PFX}.txt"
CENSUS_LOG="data/x-census-${PFX}a.log"

python3 solve_slide.py "$CENSUS_LOG" | tee "data/slide-${PFX}.txt" >/dev/null || exit 9
S=$(grep -m1 '^SLIDE S=' "data/slide-${PFX}.txt" | sed -E 's/.*S=(0x[0-9a-f]+).*/\1/')
[ -n "$S" ] || { echo "FATAL: no S"; exit 9; }
X=$((X_IN)); CRAFT=$((CRAFT_IN)); VPHYS=$((VPHYS_IN))
LKH=$((X - 0x40000000))
ALIAS=$(python3 -c "print(hex((0xFFFFFFC000000000 + ($LKH) + ($VPHYS - 0x40000000)) & 0xFFFFFFFFFFFFFFFF))")
python3 - "$ALIAS" "$CRAFT" "$LKH" <<'PY' || { echo "FATAL alias/craft check"; exit 9; }
import sys
a=int(sys.argv[1],0); c=int(sys.argv[2],0); l=int(sys.argv[3],0)
assert (a & 0xffff)==0, f"alias low16 {a:#x}"
assert ((a>>24)&1)==1, f"alias byte3 parity {a:#x}"
assert (c>>16)&1==1, f"craft parity {c:#x}"
assert c >= 0x40000000 and c < (1<<33) and c%0x1000==0, f"craft range {c:#x}"
print(f"LKH={l:#x} craft={c:#x} alias={a:#x}")
PY
printf 'S=%s LKH=%s CRAFT=%s VPHYS=%s ALIAS=%s\n' "$S" "$LKH" "$CRAFT" "$VPHYS" "$ALIAS"
sed -i "s/CRAFT_PAGE_PHYS = 0x[0-9a-fA-F]*/CRAFT_PAGE_PHYS = $(printf '0x%x' $CRAFT)/" gen_tfy_profile.py
sed -i "s/\"linear_kaslr\": 0x[0-9a-fA-F]*/\"linear_kaslr\": $(printf '0x%x' $LKH)/" gen_tfy_profile.py
sed -i "s/\"kernel_phys_load\": 0x[0-9a-fA-F]*/\"kernel_phys_load\": 0x40000000/" gen_tfy_profile.py
IMAGE_SLIDE_S=$S SIG_ENFORCE_ZERO=1 W1_RESTORE_VALUE=$ALIAS python3 gen_tfy_profile.py "$PROFILE" > "$GENOUT" 2>&1 || { echo "FATAL gen"; tail -20 "$GENOUT"; exit 9; }
grep -q '^# IMAGE-VA sig_enforce zero target=' "$GENOUT" || { echo "FATAL no sig target"; exit 9; }
W1=$(grep -m1 '^# IMAGE-VA raw:' "$GENOUT" | sed -E 's/.*w1_target_raw=(0x[0-9a-f]+).*/\1/')
W2=$(grep -m1 '^# IMAGE-VA raw:' "$GENOUT" | sed -E 's/.*w2_cred_raw=(0x[0-9a-f]+).*/\1/')
./data/parse_check_w2va "$PROFILE" "$W1" "$W2" | tee "$PARSECHK" || { echo "FATAL parse_check"; exit 9; }
BT=$(adb shell 'grep btime /proc/stat | tr -dc 0-9')
HOLDER=$(adb shell 'pgrep -x x_census_hold4 | head -1' | tr -dc 0-9)
echo "btime=$BT holder=$HOLDER profile=$PROFILE"
[ -n "$HOLDER" ] || { echo "FATAL holder not alive"; exit 9; }
adb push "$PROFILE" "$DEVGL/tfy-profile-select.bin" >/dev/null || exit 9
adb shell "chmod 755 $DEVGL/ghostlock-select; rm -f $DEVGL/.ghostlock_iomem $DEVGL/.ghostlock_ksu.log" >/dev/null 2>&1
GLOG="data/gate-ksu-${PFX}.log"
timeout 120 adb shell "cd $DEVGL && rm -f .ghostlock_gate_run.log && GHOSTLOCK_HOME=$DEVGL ./ghostlock-select --load-prebuilt-profile tfy-profile-select.bin </dev/null > .ghostlock_gate_run.log 2>&1"
RC=$?
adb pull "$DEVGL/.ghostlock_gate_run.log" "$GLOG" >/dev/null 2>&1 || true
echo "gate_rc=$RC"
sed 's/\x1b\[[0-9;]*m//g' "$GLOG" | tail -40
adb pull "$DEVGL/.ghostlock_ksu.log" "data/root-script-log-${PFX}.txt" >/dev/null 2>&1 || true
echo "--- root script log ---"
cat "data/root-script-log-${PFX}.txt" 2>/dev/null || true
echo "--- device status ---"
adb shell 'getenforce; cat /sys/module/module/parameters/sig_enforce 2>&1; grep -c "^kernelsu " /proc/modules 2>/dev/null; ps -A -o PID,PPID,NAME,USER | grep -E "ksunext|ksud" | head -10' 2>&1
