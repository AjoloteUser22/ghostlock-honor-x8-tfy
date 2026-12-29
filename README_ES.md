# GhostLock + KernelSU Next — Honor X8 TFY-LX3

[English](README.md) | **Español**

Root runtime y KernelSU Next v3.4.0 (33294-4) en el Honor X8 TFY-LX3
(kernel `4.19.157-perf+`), usando GhostLock (`CVE-2026-43499`) y un
`kernelsu.ko` adaptado a TFY.

No parchea `boot.img` ni particiones. El root se pierde al reiniciar; vuelve a
ejecutar `bash data/root_again.sh` después de cada boot.

> Trabajo experimental para tu propio Honor X8 TFY-LX3. Los offsets y perfiles
> son específicos de este dispositivo/build de kernel; no lo ejecutes en otros
> modelos.

## Requisitos y compatibilidad

- **Dispositivo exacto:** Honor X8 **TFY-LX3** (`HNTFY-Q`). Otras variantes del
  Honor X8 (X8a, X8b, X8 5G, etc.) no son compatibles.
- **Kernel exacto:** vendor stock `4.19.157-perf+` que coincide con la tabla de
  símbolos de `firmware/tfy-symbols.txt.gz`. Un firmware actualizado con otro
  build de kernel no coincidirá con estos offsets.
- Depuración USB activa y ADB autorizado.
- Host Linux con `adb`, `python3` y `nm` (`binutils`) en `PATH`.
- Binarios precompilados de `artifacts/` (incluidos).

Antes de ejecutar, confirma ambos valores:

```bash
adb shell getprop ro.product.model   # TFY-LX3
adb shell uname -r                   # 4.19.157-perf+
```

Si alguno no coincide, **no lo ejecutes**. `data/root_again.sh` también los
comprueba y se detiene si no coinciden (`SKIP_MODEL_CHECK=1` omite solo la
comprobación de modelo).

## Primera vez y re-root tras reinicio

```bash
git clone https://github.com/AjoloteUser22/ghostlock-honor-x8-tfy.git
cd ghostlock-honor-x8-tfy

# Una vez: instalar el manager KernelSU Next
adb install -r artifacts/KernelSU_Next_v3.4.0_33294-release.apk

# Root del boot actual (repetir tras cada reinicio)
bash data/root_again.sh
```

El script mide los valores KASLR del boot, busca páginas válidas, genera el
perfil, ejecuta GhostLock, carga `kernelsu.ko` con `ksud late-load` y vuelve a
dejar SELinux en Enforcing. Si termina bien imprime:

```text
>>> ROOT + KERNELSU NEXT LISTOS
```

Comprobación:

```bash
adb shell getenforce                              # Enforcing
adb shell 'grep "^kernelsu " /proc/modules'       # kernelsu ...
adb shell 'ps -A -o PID,PPID,NAME,USER | grep -i rifsxd'
```

Abre KernelSU Next (`com.rifsxd.ksunext`): debe mostrar **Working**
(`v3.4.0 (33294-4)`). `Superuser 0` es normal hasta que autorices una app.

## App Android (TFY Root)

`tfy-root-app/` es una app Android 13+ (minSdk 31, arm64) con interfaz
Material 3 Expressive que ejecuta todo el flujo de root en el teléfono a través
de Shizuku:

1. Instala **Shizuku** y **KernelSU Next** (APK en `artifacts/`).
2. Tras cada reinicio, activa **Depuración inalámbrica** en Opciones de
   desarrollador, abre Shizuku y pulsa **Start** (sin PC). Si Shizuku se queda
   en "Searching for wireless debugging service", desactiva y vuelve a activar
   la depuración inalámbrica y pulsa Start otra vez.
3. Abre **TFY Root**, concede el permiso de Shizuku la primera vez y pulsa
   **Rootear este boot**. El botón debug **Diagnóstico** conserva vivo el holder
   del roll y guarda X/S + craft/vphys para el boot actual, de modo que el
   siguiente **Rootear** los reutiliza sin repetir censo/roll. El manager de
   KernelSU Next se cierra antes/después del root y se abre una instancia
   fresca 3 s después del éxito. La detección del manager soporta tanto el
   paquete Main (`com.rifsxd.ksunext`) como el build Spoofed (etiqueta
   `KernelSU-Next`, paquete aleatorio); si ambos están instalados prefiere
   Spoofed.

La interfaz y los logs del servicio están traducidos a inglés, portugués,
chino, japonés, coreano y francés, siguiendo el idioma del dispositivo/aplicación
y usando inglés como fallback para idiomas no soportados. La app copia en
tiempo de compilación los binarios de `artifacts/` y `data/`, ejecuta la misma
cadena censo → slide → roll → perfil GLK1 → GhostLock → `ksud late-load` →
Enforcing y muestra el progreso/logs en la interfaz. Al
alcanzar root recuerda **Rooteado en este boot** (ligado al `boot_id` del
kernel) aunque Shizuku esté cerrado; la marca se limpia automáticamente al
reiniciar el teléfono. El
módulo de la app solo guarda el código, la plantilla de perfil estática y el
wrapper de Gradle; los binarios se toman del repositorio padre al compilar.

Hay un APK firmado en debug en el release [`app-v0.1.0`](../../releases/tag/app-v0.1.0).

Compilar e instalar:

```bash
cd tfy-root-app
./gradlew :app:assembleDebug        # necesita Android SDK + JDK 21
adb install -r app/build/outputs/apk/debug/app-debug.apk
```

## Contenido del repositorio

```text
artifacts/          Binarios runtime precompilados y md5sums
  ghostlock-select      Binario GhostLock parcheado
  kernelsu.ko           Módulo KernelSU Next para TFY 4.19.157
  ksud-3.4.0            ksud userspace (UAPI 4)
  KernelSU_Next_v3.4.0_33294-release.apk
data/               Scripts runtime y binarios auxiliares
  root_again.sh         Script principal de re-root
  recensus_roll_gen.sh  Paso de censo KASLR
  roll_v_ksu.sh         Paso de selección de páginas
  finish_ksu_boot.sh    Generación de perfil, exploit y late-load
  x_census_hold3/4      Binarios de censo/holder (+ x_census_fast.c)
  parse_check_w2va      Comprobador de perfil (+ fuentes)
firmware/
  tfy-symbols.txt.gz    Tabla de símbolos del kernel para calcular offsets
docs/
  OPERATIONS.md         Runbook, notas de build y diagnóstico
  LLM_METHOD.md         Explicación técnica del método completo
  HISTORY.md            Historia del proyecto y enfoques descartados
ghostlock-app/      Fuente parcheada de GhostLock (Apache-2.0)
kernel/
  ksunext_tfy/          Fuente del módulo KernelSU Next adaptado a TFY (GPL-2.0)
  ksunext-userspace/    Fuente userspace / ksud de KernelSU Next (GPL-3.0)
scripts/
  build_ghostlock.sh    Compila ghostlock-select con Android NDK
  build_kernelsu.sh     Compila kernelsu.ko con un árbol kernel externo
tfy-root-app/       App Android (TFY Root) con Shizuku y Material 3 Expressive
analyze_x.py, gen_tfy_profile.py, solve_slide.py
```

## Firmware y builds

No se incluyen imágenes de firmware vendor. El árbol de código fuente del
kernel Linux 4.19.157 para el Honor X8 TFY-LX3 está publicado aparte en
[honor-x8-tfy-kernel-4.19.157](https://github.com/AjoloteUser22/honor-x8-tfy-kernel-4.19.157).
Clónalo como `kernel/kernel_tfy_build` para compilar `kernelsu.ko`:

```bash
git clone https://github.com/AjoloteUser22/honor-x8-tfy-kernel-4.19.157.git kernel/kernel_tfy_build
# necesita proton-clang en $PROTON_CLANG (default ~/proton-clang/bin)
bash scripts/build_kernelsu.sh
```

También puedes apuntar `TFY_KERNEL_BUILD` a otro árbol equivalente.
`solve_slide.py` y `gen_tfy_profile.py` funcionan directamente con
`firmware/tfy-symbols.txt.gz`; si prefieres usar un ELF extraído de tu propia
OTA, define `TFY_KERNEL_ELF=/ruta/kernel_tfy.elf`.
`build_ghostlock.sh` necesita Android NDK r28b (`NDK_ROOT`).

## Documentación

- [`docs/OPERATIONS.md`](docs/OPERATIONS.md) — pasos de re-root, flujo manual, builds y fallos comunes.
- [`docs/LLM_METHOD.md`](docs/LLM_METHOD.md) — cómo funcionan la cadena de exploit, el perfil y el módulo.
- [`docs/HISTORY.md`](docs/HISTORY.md) — historia del proyecto y enfoques descartados.
- [`CREDITS.md`](CREDITS.md) — proyectos upstream y licencias.

## Alcance y seguridad

- Solo para el Honor X8 TFY-LX3 del dueño, con el kernel vendor stock
  `4.19.157-perf+`.
- Sin cambios permanentes: `boot.img` y particiones no se tocan.
- Hacer root puede anular la garantía o dejar el dispositivo sin arrancar si se
  usa mal. Úsalo bajo tu responsabilidad.
- En el root script no uses binarios externos de `/system/bin` después de
  restaurar Enforcing; usa builtins del shell y `ksud`.

## Créditos y licencia

La documentación, scripts y código original de la raíz están bajo
[Apache-2.0](LICENSE). Los componentes incluidos mantienen sus licencias; ver
[CREDITS.md](CREDITS.md).
