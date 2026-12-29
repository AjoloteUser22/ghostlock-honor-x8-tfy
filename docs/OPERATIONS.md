# OPERACIONES — Runbook TFY-LX3 (GhostLock + KernelSU Next)

## 1. Re-root tras reinicio (flujo principal)

Requisitos:

- Honor X8 **TFY-LX3** conectado por USB con **ADB autorizado**.
- Kernel vendor stock `4.19.157-perf+`. Comprobar antes:
  `adb shell getprop ro.product.model` (debe ser `TFY-LX3`) y
  `adb shell uname -r` (debe ser `4.19.157-perf+`). Si no coincide, no
  continuar.
- Teléfono arrancado (desbloquear la pantalla si hiciera falta).
- Host con `adb`, `python3`, `nm` y los artefactos de `artifacts/`.

Primera vez: instalar el manager KernelSU Next.

```bash
adb install -r artifacts/KernelSU_Next_v3.4.0_33294-release.apk
```

Comando único (repetir tras cada reinicio):

```bash
cd <repo>
bash data/root_again.sh               # opcional: bash data/root_again.sh b112
```

El script comprueba modelo y kernel al inicio y aborta si no coinciden
(`SKIP_MODEL_CHECK=1` omite solo la comprobación de modelo).

Qué hace:

1. Verifica `adb`, `btime` y `getenforce`. Si `kernelsu` ya está cargado en este
   boot y Enforcing, sale sin tocar nada.
2. Asegura en `/data/local/tmp` y `/data/local/tmp/gl-home`:
   `ghostlock-select`, `x_census_hold3`, `x_census_hold4`, `kernelsu.ko` y
   `ksud` (auto-push desde `artifacts/` y `data/` si faltan).
3. `recensus_roll_gen.sh <pfx> 0x40000000 a`: censo completo → `X` + log
   `data/x-census-<pfx>a.log`.
4. `roll_v_ksu.sh`: roll de holder `x_census_hold4` hasta encontrar craft
   válido + V page alias.
5. `finish_ksu_boot.sh`: `solve_slide.py` → `S`; calcula alias V; ajusta
   `gen_tfy_profile.py`; genera perfil; valida con `parse_check_w2va`; push;
   ejecuta GhostLock con logs a archivo en device; late-load; verifica estado.

Salida esperada al final:

```text
>>> ROOT + KERNELSU NEXT LISTOS
```

Luego abrir KernelSU Next: debe decir **Working** (`v3.4.0 (33294-4)`).
**Superuser 0** es normal si no autorizaste apps todavía.

### 1.1 Pasos manuales equivalentes (si se quiere diagnosticar)

```bash
PFX=b112
bash data/recensus_roll_gen.sh "$PFX" 0x40000000 a | tee /tmp/recensus-$PFX.out
# extraer X del VERDICT
bash data/roll_v_ksu.sh | tee /tmp/roll-$PFX.out
# extraer GOOD craft y vphys
bash data/finish_ksu_boot.sh "$PFX" <craft> <vphys> <X>
```

Reglas críticas:

- `X` es per-boot; no reutilizar perfiles de otro boot.
- `S` se obtiene del mismo log de censo del boot.
- Craft: `phys >= 0x40000000`, `< 8GB`, alineado, `((phys>>16)&1)==1`.
- V page: `(phys & 0xffff)==0`, `((phys>>24)&1)==1`, distinta del craft.
- Antes del gate se borran `.ghostlock_iomem` y `.ghostlock_ksu.log`.
- El gate se lanza con stdin/stdout/stderr redirigidos en el dispositivo a
  `.ghostlock_gate_run.log` para que adb no quede colgado por el hijo victim
  parkeado.

## 2. Compilar

### 2.1 `kernelsu.ko` (TFY adaptado)

El repo incluye la fuente adaptada y el módulo ya compilado
(`artifacts/kernelsu.ko`), pero no el árbol de build del kernel Honor. El árbol
de código fuente 4.19.157 para TFY-LX3 está en
[honor-x8-tfy-kernel-4.19.157](https://github.com/AjoloteUser22/honor-x8-tfy-kernel-4.19.157).
Clónalo como `kernel/kernel_tfy_build` para compilar `kernelsu.ko` (o apunta
`TFY_KERNEL_BUILD` a otro árbol equivalente):

```bash
cd <repo>
git clone https://github.com/AjoloteUser22/honor-x8-tfy-kernel-4.19.157.git kernel/kernel_tfy_build
bash scripts/build_kernelsu.sh
```

Usa:

- `TFY_KERNEL_BUILD` (default `kernel/kernel_tfy_build`): árbol externo con
  headers/config Honor.
- `kernel/ksunext_tfy/kernel`: fuente adaptada.
- `kernel/tools/tfy-clang`: wrapper a `PROTON_CLANG` (default
  `$HOME/proton-clang/bin`).
- `CONFIG_KSU=m CONFIG_KSU_SYSCALL_TABLE_HOOK=y KSU_VERSION_OVERRIDE=33294
  KSU_VERSION_TAG_OVERRIDE=v3.4.0`.
- El resultado se copia a `artifacts/kernelsu.ko`.

Nota: durante el build `KBUILD_MODPOST_WARN=1` muestra warnings de símbolos
indefinidos; es normal en este port porque no hay `Module.symvers` completo y el
kernel los resuelve por kallsyms. El módulo final debe conservar vermagic
`4.19.157-perf+ SMP preempt mod_unload modversions aarch64`.

### 2.2 `ghostlock-select`

```bash
cd <repo>
NDK_ROOT=$HOME/android-ndk/android-ndk-r28b \
  make -C ghostlock-app/src ghostlock -j4
cp ghostlock-app/build/native/ghostlock artifacts/ghostlock-select
# o: bash scripts/build_ghostlock.sh
```

### 2.3 `ksud` / manager

- Manager APK 3.4.0: `artifacts/KernelSU_Next_v3.4.0_33294-release.apk`
  (instalar con `adb install -r`).
- `ksud` 3.4.0: `artifacts/ksud-3.4.0` (md5
  `9d27259c6c6c2a1b77683b197a0bd0aa`), se copia a `/data/local/tmp/ksud` y
  late-load lo instala en `/data/adb/ksud`.

## 3. Verificación rápida

```bash
adb shell 'getenforce'                       # Enforcing
adb shell 'grep "^kernelsu " /proc/modules'  # kernelsu ...
adb shell 'ps -A -o PID,PPID,NAME,USER | grep -i rifsxd'
adb logcat -d -v brief | grep -E 'KernelSU Next|ksud::' | tail -20
```

## 4. Diagnóstico de fallos comunes

| Síntoma | Causa probable / acción |
|---|---|
| `NO HOLD START` / holder muerto | Relanzar el roll; verificar que `x_census_hold4` corre y `HOLD_SEC` no expiró. |
| `no GOOD roll` tras 200 intentos | Volver a correr `roll_v_ksu.sh`/`root_again.sh`; es probabilístico (craft parity + V alias). |
| `FATAL holder not alive` | El roll terminó pero el holder murió; repetir desde el paso 2. |
| Gate `Write 1 failed` sin crash | Revisar log completo: si `route done calls=1 success=1` el walk corrió; verificar target/verify/parity. |
| Gate con `heap spray failed` ×12 y “even byte over initialized” | Parity burn: craft con bit16 par; re-roll (junk shuffle). |
| `W1 ... outside the direct map` | Perfil/S inválido; recalcular `S` del censo vigente y regenerar perfil. |
| Sin `kernelsu` tras late-load | Revisar root script log: `sig_enforce` debe ser `N`, `insmod exit=0`, `ksud_installed=yes`. |
| Manager muestra `Superuser 0` | Normal si no hay apps autorizadas. |
| `adb shell` no retorna al final del gate | El hijo victim parkeado hereda fds; usar redirección en device (ya aplicada) y `timeout`. |
| `getenforce=Permissive` tras el gate | Revisar si el root script murió antes de `echo 1`; el script debe tener `trap '' TERM HUP INT QUIT` y `late-load wait done`. Re-ejecutar; si persiste, revisar log. |
| `cmd: Can't find service` / adb raro tras bite | Esperar reboot; verificar `btime`; no confiar en `boot_id` vacío. |

## 5. Reglas de seguridad del proyecto

- Ejecutar solo sobre el Honor X8 propio del dueño.
- No modificar `boot.img` ni particiones; el método es runtime.
- No usar comandos externos de `/system/bin` después de activar Enforcing en el
  root script; usar builtins y `ksud`.
- No dejar logs/printk de depuración masivos en el módulo final.

## 6. App Android (TFY Root)

La app `tfy-root-app/` replica este runbook desde el teléfono usando Shizuku
(uid shell 2000, sin seccomp), sin PC. Su interfaz y logs están localizados en
inglés, portugués, chino, japonés, coreano y francés (fallback a inglés):

1. Instalar una vez Shizuku y KernelSU Next (`artifacts/KernelSU_Next...apk`).
2. Tras cada reinicio: activar **Depuración inalámbrica** en Opciones de
   desarrollador (misma red Wi-Fi), abrir Shizuku -> **Start**. Si se queda
   buscando el servicio, desactivar y reactivar Depuración inalámbrica y pulsar
   Start de nuevo.
3. Abrir **TFY Root**, conceder permiso a Shizuku y pulsar **Rootear este boot**
   (en builds debug hay además **Diagnóstico**, que valida censo/roll/perfil sin
   ejecutar el exploit). Si se ejecuta **Diagnóstico**, se conserva el holder
   del roll y se guarda X/S + craft/vphys en
   `/data/local/tmp/gl-home/tfy-session-cache.txt`; el siguiente **Rootear**
   del mismo boot lo reutiliza si el holder sigue vivo (ligado a `boot_id`).
   El manager KernelSU Next se cierra antes y después del root y la app abre
   una instancia nueva 3 s después de completar. La app detecta tanto el
   manager Main (`com.rifsxd.ksunext`) como el Spoofed (etiqueta
   `KernelSU-Next`, paquete aleatorio).

   Nota de versiones: el manager 3.4.2 normal funciona con el módulo TFY
   3.4.0 (muestra Working + aviso "Kernel update required"); el APK 3.4.2
   Spoofed muestra "Unsupported / Not integrated" con el módulo TFY 3.4.0
   actual, así que no debe instalarse hasta adaptar el módulo.

Compilar e instalar:

```bash
cd tfy-root-app
./gradlew :app:assembleDebug
adb install -r app/build/outputs/apk/debug/app-debug.apk
```

Comprobación de que funciona: mismo resultado que `root_again.sh` (SELinux
Enforcing, `kernelsu` en `/proc/modules`, `ksud` instalado y manager Working).

Tras alcanzar root, la app guarda una marca ligada al `boot_id` actual y
muestra **Rooteado en este boot** aunque se apague Shizuku o se cierre la app;
la marca se borra sola al cambiar el `boot_id` tras un reinicio.
