#!/bin/bash
# Re-root an Honor X8 TFY-LX3 after a reboot with KernelSU Next (runtime late-load).
# Usage: bash data/root_again.sh [label]
# Requires: adb connected/authorized, phone unlocked, GhostLock/KSU artifacts on host/device.
set -u
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO" || exit 9
PFX=${1:-"auto$(date +%H%M%S)"}
DEVGL=/data/local/tmp/gl-home
echo "=== root_again $PFX ==="
adb get-state >/dev/null 2>&1 || { echo "FATAL: adb no conectado/autorizado"; exit 9; }
# Compatibilidad: solo Honor X8 TFY-LX3 con kernel vendor 4.19.157-perf+
KREL=$(adb shell uname -r 2>/dev/null | tr -d '\r')
MODEL=$(adb shell getprop ro.product.model 2>/dev/null | tr -d '\r')
echo "device: model=$MODEL kernel=$KREL"
if [ "$KREL" != "4.19.157-perf+" ]; then
  echo "FATAL: kernel '$KREL' no soportado; este repo es solo para Honor X8 TFY-LX3 (4.19.157-perf+)."
  exit 9
fi
if [ "${SKIP_MODEL_CHECK:-0}" != "1" ]; then
  case "$MODEL" in
    *TFY-LX3*|*TFY-L33CQ*) ;;
    *) echo "FATAL: modelo '$MODEL' no coincide con Honor X8 TFY-LX3. Abortando (SKIP_MODEL_CHECK=1 solo si estás seguro)."; exit 9;;
  esac
fi
BT=$(adb shell 'grep btime /proc/stat | tr -dc 0-9')
GE=$(adb shell getenforce 2>/dev/null | tr -d '\r')
printf 'btime=%s getenforce=%s\n' "$BT" "$GE"
if [ "$GE" = "Enforcing" ] && adb shell 'grep -q "^kernelsu " /proc/modules' 2>/dev/null; then
  echo "KernelSU ya está cargado en este boot; nada que hacer."
  exit 0
fi
if [ "$GE" = "Permissive" ]; then
  echo "AVISO: SELinux ya está Permissive; quizá haya un intento previo. Revisar antes de continuar."
fi

adb shell "mkdir -p $DEVGL; chmod 777 $DEVGL"
# Auto-reparar binarios del device si faltan (persisten tras reboot normal).
push_if_missing() {
  local dev="$1" host="$2" mode="${3:-755}"
  if ! adb shell "[ -f '$dev' ]" 2>/dev/null; then
    [ -f "$host" ] || { echo "FATAL: falta $dev en device y $host en host"; exit 9; }
    adb push "$host" "$dev" >/dev/null || exit 9
    adb shell "chmod $mode '$dev'" >/dev/null 2>&1
  fi
}
push_if_missing "$DEVGL/ghostlock-select" "$REPO/artifacts/ghostlock-select" 755
push_if_missing "$DEVGL/x_census_hold3" "$REPO/data/x_census_hold3" 755
push_if_missing "$DEVGL/x_census_hold4" "$REPO/data/x_census_hold4" 755
push_if_missing "/data/local/tmp/kernelsu.ko" "$REPO/artifacts/kernelsu.ko" 644
push_if_missing "/data/local/tmp/ksud" "$REPO/artifacts/ksud-3.4.0" 755

echo "[1/3] censo + slide (puede tardar unos minutos)..."
bash data/recensus_roll_gen.sh "$PFX" 0x40000000 a > "data/recensus-${PFX}.out" 2>&1
RC=$?
tail -12 "data/recensus-${PFX}.out"
X=$(grep -m1 'VERDICT X=' "data/recensus-${PFX}.out" | sed -E 's/.*VERDICT X=(0x[0-9a-f]+).*/\1/')
[ -n "$X" ] || { echo "FATAL: no se obtuvo VERDICT X (rc=$RC)"; exit 9; }
echo "X=$X"

echo "[2/3] buscando craft/V page válidos (roll de páginas; máximo ~200 intentos)..."
bash data/roll_v_ksu.sh > "data/roll-${PFX}.out" 2>&1
RC=$?
tail -8 "data/roll-${PFX}.out"
GOOD=$(grep -m1 '^roll .* GOOD ' "data/roll-${PFX}.out" || true)
[ -n "$GOOD" ] || { echo "FATAL: no GOOD roll (rc=$RC)"; exit 9; }
CRAFT=$(echo "$GOOD" | sed -E 's/.*craft=(0x[0-9a-f]+).*/\1/')
VPHYS=$(echo "$GOOD" | sed -E 's/.*vphys=(0x[0-9a-f]+).*/\1/')
[ -n "$CRAFT" ] && [ -n "$VPHYS" ] || { echo "FATAL: no pude parsear GOOD: $GOOD"; exit 9; }
echo "craft=$CRAFT vphys=$VPHYS"

echo "[3/3] generando perfil + ejecutando exploit/late-load + Enforcing..."
bash data/finish_ksu_boot.sh "$PFX" "$CRAFT" "$VPHYS" "$X" | tee "data/finish-${PFX}.out"
FRC=${PIPESTATUS[0]}
[ "$FRC" -eq 0 ] || { echo "FATAL: finish rc=$FRC"; exit 9; }
GE2=$(adb shell getenforce 2>/dev/null | tr -d '\r')
BT2=$(adb shell 'grep btime /proc/stat | tr -dc 0-9')
echo "FINAL: btime=$BT2 getenforce=$GE2 (inicial=$BT:$GE)"
if [ "$GE2" = "Enforcing" ] && adb shell 'grep -q "^kernelsu " /proc/modules' 2>/dev/null; then
  echo ">>> ROOT + KERNELSU NEXT LISTOS"
  exit 0
fi
echo ">>> ATENCIÓN: revisar data/gate-ksu-${PFX}.log y data/root-script-log-${PFX}.txt"
exit 4
