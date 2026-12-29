# EXPLICACIÓN PARA LLM — Método de extremo a extremo (TFY-LX3)

> Guía técnica para que un LLM/agente futuro entienda el método completo sin
> re-descubrir la historia. Complementa `docs/OPERATIONS.md` (operación) y
> `docs/HISTORY.md` (historia). Todo el trabajo es sobre el dispositivo propio
> del dueño, no sobre terceros.

## 0. Modelo mental en una frase

Se usa **GhostLock** (CVE-2026-43499, `rt_mutex` PI UAF) para ejecutar tres
escrituras kernel controladas (`W1`: SELinux permissive; `W1-post`: `sig_enforce=0`;
`W2`: `child->cred = init_cred`) y luego un script root carga un `kernelsu.ko`
adaptado con `ksud`, deja que KernelSU Next haga `late-load` y finalmente
reactiva `Enforcing`. Todo se recalcula **por boot** porque KASLR mueve el mapa
lineal (`X`) y la imagen (`S`). Es **runtime**, no modifica `boot.img`.

## 1. Constantes y geometría del dispositivo

Kernel: `4.19.157-perf+` (Honor X8 TFY-LX3, AArch64, 8 CPUs, `HNTFY-Q`).

| Dato | Valor |
|---|---|
| `_text` link | `0xffffff8008080000` |
| `_etext - _text` | `0x17f0000` |
| `PAGE_OFFSET` / base mapa lineal | `0xffffffc000000000` |
| `off(selinux_state)` | `0x3001000` (`.bss`, RW) |
| `selinux_state` layout | `disabled@0`, `enforcing@1`, `checkreqprot@2`, `initialized@3`, `policycap[6]@4..9`, `avc@0x10`, `ss@0x18` |
| `off(init_cred)` | `0x269a750` (`.data`) |
| `off(sig_enforce)` | `0x26a8ce0` |
| `task_struct.cred` | `0x870` (`real_cred=0x868`) |
| `task_struct.mm` | `0x610` |
| `task_struct.pi_lock` | `0x94c` |
| `task_struct.pi_waiters` | `0x958` |
| `task_struct.pi_top_task` | `0x968` |
| `task_struct.pi_blocked_on` | `0x970` |
| `task_struct.prio` | `0x144` (`normal_prio=0x14c`) |
| `security_hook_heads` | `0x2195f48` |
| `cred.copy_size` | `0xA8` (168 B), caps full `0x3FFFFFFFFF` |
| futex hash table | `T=2048` (2^11), hash = familia A upstream, key `{mm, page, offset}` |
| `Module.symvers.module_layout` CRC | `0x37b2749a` |

Valores **per boot**:

- **`X`**: slide del mapa lineal. Se mide con el censo. `linear_kaslr = X - 0x40000000`.
- **`S`**: slide de la imagen kernel (texto/datos). 2MB-alineado en
  `[64GiB,192GiB)`; se obtiene de los `# KREG ip=` del censo con `solve_slide.py`
  (criterio: todos los IPs únicos dentro de `[0, 0x17f0000)`).
- `alias(phys) = 0xffffffc000000000 + linear_kaslr + (phys - 0x40000000)`.

## 2. Perfil GLK1 y sus campos de ataque

`gen_tfy_profile.py` genera un perfil binario GLK1 v2 (`sections`: `meta`,
`task_struct`, `cred`, `offset`, `kernel`, etc.). Para la ruta final:

- `offset.selinux_enforcing` = `0x3001001` (histórico; W1 final usa
  `w1_target_raw`).
- `offset.init_cred`, `offset.init_task`, `offset.security_hook_heads`.
- `kernel.linear_kaslr = X - 0x40000000`.
- `kernel.kernel_phys_load = 0x40000000` (dummy para la guardia de craft;
  no se usa para traducir W1/W2 en modo image-VA).
- `kernel.craft_page_phys`: phys real de la página de `census.data` usada para
  el craft (debe ser `>= 0x40000000`, `< 8GB`, página alineada, bit16 impar).
- `kernel.w1_target_raw = _text + S + off(selinux_state)` (VA runtime imagen).
- `kernel.w1_restore_target_raw = w1_target_raw`.
- `kernel.w1_restore_value_raw = alias(V_phys)` (V es una página pinned no-craft
  con `low16==0` y `byte3` impar). El backend interpreta la presencia de
  `w1_restore_target_raw`+`w1_restore_value_raw` sin `w1_leaf_zero` como
  **W1 single-credential**: un store Credential de 8 bytes en `selinux_state`.
  El valor `alias(V)` en LE deja `disabled=0`, `enforcing=0`, `checkreqprot=b2`,
  `initialized=b3!=0`, `policycap=b4..b7`; `avc/ss` no se tocan.
- `kernel.w2_cred_raw = _text + S + off(init_cred)` (VA imagen de `init_cred`).
- `kernel.w1_post_zero_target_raw = _text + S + off(sig_enforce)` (leaf-zero
  posterior que deja `sig_enforce=0`; el sysfs lee `N`).

Variables de entorno del generador:

- `IMAGE_SLIDE_S=0x...` activa los raw image-VA (`w1_target_raw`, `w2_cred_raw`).
- `SIG_ENFORCE_ZERO=1` emite `w1_post_zero_target_raw`.
- `W1_RESTORE_VALUE=0x...` emite `w1_restore_target_raw`/`w1_restore_value_raw`.
- `W1_LEAF_ZERO=1` se usa en otras variantes (no en el single-credential final).

El `CRAFT_PAGE_PHYS` y `linear_kaslr` se actualizan en `gen_tfy_profile.py`
(por `data/finish_ksu_boot.sh`), y el perfil se valida con
`data/parse_check_w2va` (checks de rutas, linear_kaslr, craft, w1/w2, etc.).

## 3. La primitiva GhostLock (CVE-2026-43499) en TFY

GhostLock explota un UAF / inconsistencia en la cadena de espera PI de futex
(`FUTEX_WAIT_REQUEUE_PI` / `CMP_REQUEUE_PI`) para obtener una escritura kernel
arbitraria de 8 bytes.

### 3.1 Route final: Design M (iovstack)

1. Un hilo waiter ejecuta el ghost de futex: `WAIT_REQUEUE_PI` + requeue que
   produce `EDEADLK`/`ETIMEDOUT` y deja `waiter->pi_blocked_on` colgante.
2. Antes del walk, el hilo waiter ejecuta `recvmsg` con 3 iovecs; el kernel copia
   el array al stack (`iovstack` en `___sys_recvmsg`) y falla con `EFAULT` tras
   la copia, dejando **poison** en el `rt_waiter` del stack:
   - `iov[0].iov_len` → campo `task` del rt_waiter = `init_task` (para el
     early-bail de `rt_mutex_setprio`).
   - `iov[1].iov_base` → `lock` = `craft_alias` (alias lineal de la página
     craft).
   - `iov[1].iov_len` → `prio` = 140 (distinto de 121..139).
   - `iov[2]` → deadline/relleno.
   - El hilo waiter queda en spin user-space (sin más syscalls) para no pisar
     el stack.
3. El hilo main dispara el walk de PI (`sched_setattr`/prio chain). El walk
   lee el waiter colgante, el lock falsificado y el craft:
   - El craft (página page-cache de `census.data`, mlockeada por el holder)
     contiene: `LOCK` en `+0` (0 = trylock éxito), `FOPS` en `+0x100` (valor
     store), `CRED` en `+0x200`, `W0` en `+0x300` (waiter falso; `tree_entry`
     con `pc=2` = raíz negra), `RIGHT/LEFT` en `+0x3c0/0x3e0`, `fake_task` en
     `+0x400` (prio/normal_prio 120, `pi_lock` 0, etc.).
   - `rt_mutex_dequeue_pi(fake_task, W0)` ejecuta un `rb_erase` sobre el nodo
     `W0.pi_tree_entry`; el campo `rb_left` del nodo = target de escritura, y
     el valor escrito es `craft_alias+0x100`. Es un **store ciego** que no lee
     el target.
4. El target de W1 es la VA runtime de imagen de `selinux_state`; W2 apunta a
   `child_task+0x870` (la task del hijo, leakada por perf desde dentro del
   proceso hijo).

**Por qué Design L + M:** la entrega clásica por frag/SLUB (leak de `mm`,
`order-3`, churn) era frágil y produjo decenas de watchdog bites; Design L
elimina el fragment/page-cache stealing usando una página propia mlockeada y su
alias lineal. Design M reemplaza el fd_set de pselect (que no llegaba a la
ventana del `rt_waiter`) por el `iovstack` de `recvmsg`, que cae exactamente
sobre `task/lock/prio`.

### 3.2 Modos de escritura relevantes

- **Credential (`mode=2`)**: el valor escrito es un puntero de 8 bytes
  tomado de `layout.right` (normalmente `init_cred_alias` o, en W1
  single-credential, `w1_restore_value_raw`).
- **Leaf-zero (`leaf=1`)**: escribe 0 (cero) en 8 bytes al target; usado en
  `W1-post` para `sig_enforce`. En W3 se usaría para TIF_SECCOMP/mode, pero en
  flujo adb/shell no hay seccomp de app: `W3` se salta.

### 3.3 Verificaciones de seguridad del pipeline

- `selinux_enforce_readable()`: si `/sys/fs/selinux/enforce` ya es 0, no corre
  W1 normal.
- W1 verifica que `selinux_state.initialized` sea correcto; W1-post verifica
  `sig_enforce` vía sysfs `N`.
- W2 verifica `getuid()==0` en el hijo vía pipe `C`; solo entonces se dispara
  el handoff `G`.
- El `child_main` del hijo se parkea con `oom_score_adj=-1000`; el worker root
  hace `setsid()` y `execl("/system/bin/sh", script)`.
- En un gate, éxito = `SELinux permissive` + `getenforce=Permissive`; luego
  W2 `child is root!`; luego handoff.

## 4. Flujo completo por boot (comandos y salidas esperadas)

### 4.1 Condiciones previas

- Teléfono conectado por ADB autorizado, sin PIN (o accesible), Enforcing y sin
  `kernelsu` cargado al inicio (boot frío).
- En el dispositivo persisten (o se auto-pushean por `root_again.sh`):
  `/data/local/tmp/gl-home/{ghostlock-select,x_census_hold3,x_census_hold4,ghostlock_root.sh}`,
  `/data/local/tmp/{kernelsu.ko,ksud}`.
- Manager `com.rifsxd.ksunext` v3.4.0 instalado en `/data/app/...`.

### 4.2 Ejecución automatizada

```bash
cd <repo>
bash data/root_again.sh            # etiqueta opcional: bash data/root_again.sh b112
```

Pasos internos y logs:

1. `data/recensus_roll_gen.sh <pfx> 0x40000000 a`:
   - Hace junk shuffle de `census.data`/`.junk.tmp`, lanza `x_census_hold3`.
   - Espera `# HOLD start`, pull `data/x-census-<pfx>a.log`, `analyze_x.py`
     imprime `VERDICT X=0x...`.
   - Debe haber un `X` único/fuerte.
2. `data/roll_v_ksu.sh`:
   - Itera holder `x_census_hold4` (`KREG_ITERS=0`) con junk shuffle hasta que
     `craft` cumpla rango+parity y alguna página `p1/p2` cumpla `goodv`.
   - Salida: `roll N GOOD craft=0x... vpage=... vphys=0x... pid=...`.
3. `data/finish_ksu_boot.sh <pfx> <craft> <vphys> <X>`:
   - `solve_slide.py data/x-census-<pfx>a.log` → `data/slide-<pfx>.txt`
     (`SLIDE S=0x... XIMG=0x... in_text=...`).
   - Calcula `LKH=X-0x40000000`, `alias(V)` y valida `low16/byte3` y craft.
   - Edita `gen_tfy_profile.py` (craft, linear_kaslr, kernel_phys_load) y
     ejecuta `IMAGE_SLIDE_S=$S SIG_ENFORCE_ZERO=1 W1_RESTORE_VALUE=$ALIAS`.
   - `parse_check_w2va` debe dar `checks = ... OK`.
   - Push del perfil, limpia `.ghostlock_iomem`/`.ghostlock_ksu.log`, ejecuta
     GhostLock en el dispositivo con stdin/stdout/stderr redirigidos al archivo
     `.ghostlock_gate_run.log` (evita que el hijo parkeado cuelgue adb).
   - Esperado en gate log: W1 single-credential → `W1-post ... sig_enforce
     cleared (sysfs reads N)` → W2 `child is root!` → handoff root script →
     `late-load launcher exit=0` → `enforce=1 (enforcing)` → `KernelSU ready`.
   - El root script en dispositivo registra `policy fixup rc=0`,
     `sig_enforce=N`, `insmod exit=0`, `late-load wait done; ksud_installed=yes`.
4. Estado final a verificar:
   - `adb shell getenforce` → `Enforcing`.
   - `adb shell grep '^kernelsu ' /proc/modules` → presente.
   - Abrir KernelSU Next → **Working**, `v3.4.0 (33294-4)`, Jailbreak mode.
   - (Opcional) logcat `KernelSU Next` / `ksud::cli` con comandos OK.

## 5. KernelSU Next — detalles de implementación TFY

### 5.1 Build y carga

- Fuente adaptada: `kernel/ksunext_tfy/kernel/`. El build necesita un árbol
  externo Honor 4.19.157 con headers/config (no incluido en este repo; ver
  `docs/OPERATIONS.md`). El compilador es `kernel/tools/tfy-clang` (wrapper a
  `proton-clang`).
- Comando exacto en `scripts/build_kernelsu.sh` (`CONFIG_KSU=m`,
  `CONFIG_KSU_SYSCALL_TABLE_HOOK=y`, `KSU_VERSION_OVERRIDE=33294`,
  `KSU_VERSION_TAG_OVERRIDE=v3.4.0`, `KBUILD_MODPOST_WARN=1`).
- `kernelsu.ko` final: `artifacts/kernelsu.ko` (md5
  `8205d82ce3a8ad5cb8fe106b83ff2545`), vermagic
  `4.19.157-perf+ SMP preempt mod_unload modversions aarch64`, 191 símbolos
  indefinidos que el kernel resuelve por kallsyms Honor.
- El módulo no está firmado; `module.sig_enforce` debe estar en `0` antes del
  `insmod` (lo hace W1-post).

### 5.2 Hook de LSM (4.19 TFY)

- No se puede usar `security_add_hooks()` porque está en `.init.text` liberado.
- `security_hook_heads` está en `.ro_after_init`; se parchea el primer slot de
  `inode_rename` y `task_fix_setuid` con `ksu_patch_text(...FLUSH_DCACHE)`:
  - wrapper `ksu_inode_rename_wrapper` → llama al hook original + `ksu_inode_rename`.
  - wrapper `ksu_task_fix_setuid_wrapper` → hook original + `ksu_task_fix_setuid`
    (`ksu_handle_setresuid`).
- `struct security_hook_list` slot offset se obtiene con
  `offsetof(..., hook)`.

### 5.3 Syscall-table hook

- `ksu_syscall_table_hook_init()` resuelve `sys_call_table` con
  `ksu_resolve_symbol_for_functable_hook` y parchea wrappers:
  `execve`, `execveat`, `faccessat`, `newfstatat`, **`reboot`**.
- El wrapper de `reboot` intercepta `reboot(0xDEADBEEF, 0xCAFEBABE, 0, &fd)`:
  llama `ksu_handle_sys_reboot(...)` (entrega el fd anon-inode de `ksud` vía
  task_work) y devuelve el resultado del syscall real (`-EINVAL` esperado).
- `execve` wrapper hace el tracking/escape cuando init ejecuta `ksud`, necesario
  para el modo late-load.

### 5.4 Reglas SELinux y deadlock

- `apply_kernelsu_rules()` (en `kernel/ksunext_tfy/kernel/selinux/rules.c`)
  añade reglas KSU al `policydb` en memoria (dominio `ksu`, permisos de files,
  binder, etc.).
- En TFY 4.19 el `policy_rwlock` es un rwlock real; tomar `write_lock` con
  preemption habilitada y luego llamar `sched_setscheduler_nocheck()` provoca
  self-deadlock (el security hook toma el mismo lock en lectura). Solución:
  1. Fijar CPU actual (`set_cpus_allowed_ptr`).
  2. Subir a SCHED_FIFO 50 con `sched_setscheduler_nocheck` **antes** del lock.
  3. `write_lock(lock); preempt_enable();` aplicar reglas; `preempt_disable();
     write_unlock(lock);` restaurar scheduler/afinidad.
- `reset_avc_cache()` limpia AVC y notifica policyload.

### 5.5 Late-load, `tfy_skip_enforce` y script raíz

- El módulo se carga desde un proceso userspace (`ksud insmod`), por lo que
  `ksu_late_loaded = (current->pid != 1)` es true.
- En `kernelsu_init()`: aplica reglas, `cache_sid`, `setup_ksu_cred`,
  `escape_to_root_for_init`, allowlist, syscall hook, throne tracker, etc.
- Con `tfy_skip_enforce=true` **no** llama `setenforce(true)` en init; deja
  SELinux permissive para que `ksud late-load` pueda:
  - cambiar al mount namespace de init, limpiar configs temporales,
    `utils::install(None)` (copia `/data/adb/ksud`), inicializar dirs de
    módulos, `restorecon`, cargar `sepolicy.rule`, aplicar policies de perfiles,
    features, scripts de stages y reiniciar manager (`am force-stop/start`).
- El script raíz (`data/`/`ghostlock-app` `ops.cpp` `write_root_script`):
  - `trap '' TERM HUP INT QUIT` al inicio.
  - Hace `prepare_policy` (dump `/sys/fs/selinux/policy`, restaura bits 30/31
    del byte 23 del header porque Android netlink flags faltan en el dump) y
    `load_policy "$POLICY"` con timeout.
  - Verifica `sig_enforce=N`.
  - `ksud insmod /data/local/tmp/kernelsu.ko`.
  - `ksud late-load` (daemoniza; launcher retorna 0 antes de que termine el
    trabajo real), espera `/data/adb/ksud`, `sleep 12`.
  - `trap - 0` (limpia EXIT), `echo 1 > /sys/fs/selinux/enforce`.
- Tras enforcing, evitar binarios externos `/system/bin` (dominio kernel no
  puede ejecutarlos); solo builtins/`ksud`.

## 6. Diagnóstico y reglas para no romper lo que funciona

1. **Nunca confundir `btime` con `boot_id`:** `btime` de `/proc/stat` es
   siempre legible; `boot_id`/`uptime` pueden dar Permission denied tras
   crash-boot y no significan bite.
2. **Parity se computa:** `((craft_phys >> 16) & 1) == 1`. Mirar hex a ojo
   causó misclasificaciones.
3. **`S` se mide de KREG IPs**, no de `analyze_slide.py` viejo. Si `S` está mal,
   W1 escribe en VA no mapeada → fault/bite.
4. **`X` se mide per-boot con censo**; `linear_kaslr = X-0x40000000`. Si el
   alias craft/V está mal, el walk lee basura.
5. **Craft guard real:** `craft_page_phys >= kernel_phys_load` (0x40000000) y
   `< 8GB`. No usar el filtro viejo `>=0x80080000`/`<4GB`.
6. **V page:** baja 16 bits 0 y byte 3 impar; debe ser una página pinned
   distinta de la craft.
7. **Si el gate falla:**
   - `Write 1 failed` limpio tras `route done calls=1 success=1`: el walk
     corrió; revisar target/verify/parity.
   - `heap spray failed` / 12 attempts con "even byte over initialized":
     parity burn; re-roll del craft (junk shuffle).
   - `route failed` / `W1 target outside direct map`: perfil/S/alias mal.
   - No confiar en logs truncados: el gate se clasifica con log completo y
     estado `getenforce`.
8. **No tocar módulos después de Enforcing sin necesidad:** manager Working y
   `ksud` deben quedar instalados; si se reinicia, repetir `root_again.sh`.
9. **Root script en b111 no imprime la última línea tras enforce** (el write a
   log puede ser denegado al cambiar de contexto); no es fallo si
   `getenforce=Enforcing` y el manager está Working.
10. **`adb shell` del gate puede colgarse** por el hijo victim parkeado que
    hereda stdout/stderr; redirigir en el dispositivo y usar timeout, como hace
    `finish_ksu_boot.sh`.
11. **No usar diagnósticos ruidosos** (`pr_info("TFY...")`, `ksu_tfy_mark`,
    `dmesg -w` infinito, loop `sync`) en builds finales; fueron eliminados.
12. **Respetar el modelo de amenaza:** solo el dispositivo del dueño; los
    proyectos externos de referencia (DFRoot, DFReroot, dirtyfrag, LSPromise)
    no forman parte del pipeline verificado ni se incluyen en este repo.

## 7. Archivos que un LLM debe leer primero

1. `docs/OPERATIONS.md` (comandos/runbook).
2. `docs/HISTORY.md` (por qué se llegó a esta ruta; evita repetir descartes).
3. Este archivo (`docs/LLM_METHOD.md`).
4. `artifacts/md5sums.txt` (binarios runtime finales).
5. Implementación:
   - `ghostlock-app/src/core/session/backend/cve_2026_43499_backend.cpp`
   - `ghostlock-app/src/core/support/util.cpp`
   - `ghostlock-app/src/core/memory/payload_builder.cpp`
   - `ghostlock-app/src/core/attack/ops.cpp` (script raíz)
   - `kernel/ksunext_tfy/kernel/{core/init.c,hook/lsm_hooks.c,hook/syscall_table_hook.c,selinux/rules.c}`
   - `gen_tfy_profile.py`, `solve_slide.py`, `data/root_again.sh`,
     `data/finish_ksu_boot.sh`.
