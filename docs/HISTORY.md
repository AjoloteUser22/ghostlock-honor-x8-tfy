# HISTORIA COMPLETA DEL PROYECTO — TFY-LX3 GhostLock + KernelSU Next

> Documento narrativo del proyecto completo: cómo nació, qué hipótesis se
> plantearon, qué métodos se usaron y cuáles se descartaron, por qué se
> descartaron, y cuál fue la ruta que finalmente funcionó.
> Esta copia pública no incluye logs crudos de campañas antiguas ni el
> firmware vendor; se centra en el código, el runbook y esta narrativa.

## 1. Nacimiento y contexto

El proyecto nació en noviembre de 2026 como el **port de GhostLock**
(`github.com/YuKongA/ghostlock-app`, exploit público **CVE-2026-43499**) a un
**Honor X8 TFY-LX3** propio (kernel vendor
**4.19.157-perf+**, HiSilicon/Honor `HNTFY-Q`, base DRAM `0x40000000`).

Objetivos iniciales:

- Conseguir **root temporal** en el dispositivo propio mediante la cadena
  GhostLock (`select/pselect` + `rt_mutex` PI UAF).
- Entender y adaptar la geometría específica del kernel Honor 4.19 (offsets,
  hash de futex, mapa lineal, KASLR, SELinux, layout de credenciales).
- Como objetivo final, cargar **KernelSU Next** (`com.rifsxd.ksunext`) y dejar
  el dispositivo con root + manager funcional + SELinux Enforcing.

Marco de legitimidad: hardware propio, autorización explícita del dueño, sin
víctimas ni terceros. El root es **runtime**: no se desbloquea bootloader ni se
parchean particiones; al reiniciar se pierde hasta repetir el exploit.

El primer gran obstáculo fue que GhostLock trae perfiles para kernels
conocidos, pero el Honor TFY-LX3 es un kernel vendor Huawei/HiSilicon 4.19 con
particularidades que rompían las suposiciones del exploit upstream.

## 2. Fase I — Geometría del kernel y la “paradoja del mm” (nov–dic 2026)

### 2.1 Reconocimiento y verdades tempranas

Se trabajó con:

- ELF simbolizado del kernel: `kernel_tfy.elf` (`_text=0xffffff8008080000`,
  `_etext-_text=0x17f0000`).
- Config y kallsyms del OTA/firmware.
- Fuente vanilla Linux 4.19.157 para comparar y ELF vendor para verificar
  instrucción por instrucción.

Hallazgos tempranos que quedaron firmes:

- **Tabla futex `T=2048` (2^11)**, no `2^18`: el primer “1 collider cada
  262k” fue un artefacto del umbral del probe. Verificado por disasm de
  `futex_init`, densidad runtime y el propio hash.
- **Hash vendor = familia A = upstream exacto**: la teoría de que Huawei había
  quitado el término `length` del `jhash2` era falsa; el compilador había
  plegado `(4<<2)=16` dentro de la constante `0xdeadbeff`.
- Layout de la key de futex: `mm@0`, `address@8` page-maskeado, `offset@16`;
  `task_struct.mm` en `+0x610` (confirmado contra `copy_mm`/`copy_process`).
- `PAGE_OFFSET` del mapa lineal = `0xffffffc000000000`, separado de `_text`
  (`0xffffff80...`): no se podía inferir desde la fórmula upstream.
- `mm_struct` en slab con objeto efectivo 960 bytes (64-alineado).
- Estructura `selinux_state`: `disabled@0, enforcing@1, checkreqprot@2,
  initialized@3, policycap[6]@4..9, avc@0x10, ss@0x18`,
  `off(selinux_state)=0x3001000`.

### 2.2 La paradoja

Durante noches seguidas el equipo midió con probes (`table_probe`,
`page_probe`, `x_census`, `oracle`, `tc2/tc3`) colisiones causales del hash de
futex y usando solvers (`mini_check`, `oracle_fit`, `oracle_fit2`) intentó
encontrar un valor de `mm` que las reprodujera. La situación era paradójica:

1. **Dispositivo causal:** las colisiones medidas con drain/repile existían y
   eran dependientes del `mm` real (P6-sound con mm nuevo dio 0/13).
2. **Modelo = kernel:** el hash/key/geometría del modelo coincidía con el ELF
   vendor (auditorías repetidas de `futex_wake`, `futex_wait_setup`, walk).
3. **Solver UNSAT:** no aparecía ningún `mm` que satisficiera las igualdades en
   la ventana de búsqueda.

Hipótesis que se construyeron y murieron en esta fase:

- **Ventana de búsqueda cerrada (creencia inicial):** el `mm_real` caía fuera
  de la ventana del solver. Se cerró midiendo `mm_struct` real y ampliando el
  análisis; en v14 se descubrió que el mapa lineal KASLR de este kernel se
  desplaza **por boot** hasta ~248 GB por encima de `PAGE_OFFSET`, y el solver
  resolvía `tc3` fuera de la ventana [PAGE_OFFSET, +8GB). El fix de ventana
  (v14/v15) y el modelo de direcciones fue el primer gran desbloqueo.
- **“Vendor cambió el hash” / “T gigante”:** falsas, explicadas por compilador
  y por artefacto de threshold.
- **Path shared / transformación de mm:** descartadas; private path guarda
  `mm` raw.
- **Tag-sweep `0xf2` / pass-2:** el valor raro del leak era el pass-2 con tag
  2, armado por un bug de accesor (`symbol_u64` colapsaba 0 explícito al
  default 1). Se corrigió el accesor/parser; pass-1 quedó como único pass útil.
- **Contaminación de mediciones (B):** descartada con LOO 104/104 UNSAT y
  pair/triple drops 0/272.
- **Geometría/stride (A), memstart (C), implementación del sweep vs simulación,
  S0 no uniforme entre syscalls:** todas auditadas/medidas y descartadas.
- **“Igualdades page-only”:** muertas por P6 al repetir MAP_FIXED con mm nuevo.
- **hasta que la ventana correcta + `X` per-boot cerró la paradoja.**

### 2.3 Censo y KASLR per-boot

Se construyó `x_census` + `analyze_x.py`:

- `x_census` usa watchpoints HW (`PERF_TYPE_BREAKPOINT`) con
  `PERF_SAMPLE_PHYS_ADDR` sobre páginas de `census.data` para medir su
  dirección física real y la del alias lineal; fase A mide páginas, fase B
  muestrea IPs de registros (`# KREG ip=`).
- El slide lineal **`X`** cambia cada boot. El perfil guarda
  `linear_kaslr = X - 0x40000000`.
- La conversión `alias(phys) = 0xFFFFFFC000000000 + linear_kaslr +
  (phys - 0x40000000)` quedó verificada end-to-end.
- Para evitar que la página craft cambie, se mantiene viva con un holder
  (`x_census_hold3`/`x_census_hold4`, HOLD_SEC) que mlockea `census.data`.
- Nació el **junk shuffle** para romper sesgos de parity (bit 16 de la página
  craft); el simple churn no basta porque el buddy re-sirve las mismas páginas.

## 3. Fase II — De la lectura a la escritura kernel (dic 23–24)

Con `X` medido per-boot se retomó la cadena GhostLock real:

- `W1`: escribir en `selinux_state` para poner SELinux permissive.
- `W2`: escribir `init_cred` en `task->cred` del hijo (root).
- `W3`: quitar seccomp del hijo (en adb/shell no aplica: no hay filtro).
- Después: root script → `ksud` → late-load de KernelSU.

### 3.1 La primitiva de escritura y el walk

GhostLock arma un `rt_mutex` PI con un lock falsificado y ejecuta un walk sobre
el rbtree de waiters. El walk termina en un store ciego
`str x10,[x8]` con `x8 = node->rb_left`, que escribe el valor de la página
craft (`craft_alias + 0x100`) en un target controlado.

Se necesitó resolver **cómo entregar el poison** al stack del waiter y **cómo
sobrevivir al walk**:

- **select_stack (fd_set de pselect):** el poison no aterrizaba en el
  `rt_waiter`; la geodesia del ELF mostró que el fd_set queda en
  `S0-0x210..S0-0x198`, mientras el waiter está en `S0-0x1a0` (faltan 0x70
  bytes). Estructuralmente roto en TFY 4.19. Descartado.
- **multicast / tcp_zerocopy:** también fuera de la ventana por geodesia
  (S0-0x210 / S0-0x1c0). Descartados.
- **Design G (churn SLUB) y fixes de send length:** se estudió el ciclo de vida
  de páginas `mm_struct` en SLUB (`cpu_partial`, order-3, `UNIX_SKB_FRAGS_SZ`)
  y se corrigió `PAYLOAD_SEND_LEN` a `0x8E80` para que el frag fuera order-3.
  El churn size (A/B 8/4 vs 64/32) no fue el discriminador; el craft nunca
  aterrizó de forma confiable.
- **Experimento target benigno (H1 vs H2):** escribir en una página page-cache
  propia en vez de `selinux_state` produjo los mismos bites 6/6 ⇒ el problema
  no era la semántica de `selinux_state`, sino la maquinaria de entrega/armado.
- **Design L — alias-delivery:** eliminar el buddy/frag/leak: escribir el craft
  en una página page-cache propia (`census.data`), mlockeada por el holder, y
  usar directamente su alias lineal como `fake_lock`. Esto eliminó la clase
  entera de fallos de entrega. En gate #16 se confirmó LANDED del craft, pero
  el walk aún moría antes del store por un problema de árbol/color.
- **Design M — iovstack por recvmsg:** el vector que finalmente aterrizó el
  poison en la ventana correcta. `___sys_recvmsg` tiene un array `iovstack` de
  3 iovecs en `S0-0x178..-0xf8`; `copy_from_user` copia el array antes de
  validar y el `EFAULT` deja el poison en el stack del waiter. Los campos del
  `rt_waiter` (`task`, `lock`, `prio`) quedan controlados.
  - Se necesitó el fix de color del rbtree: en v18.18d se encontró que `pc=2`
    era raíz roja (bug de convención) y se pasó a `pc=1`; en Design M el
    dequeue del unwind es no-op, W0 queda en el árbol y el reinsert exige padre
    negro ⇒ el fix α vuelve a `pc=2`.
  - El fix β fija `iov[0].iov_len = init_task` para el early-bail de
    `rt_mutex_setprio` (`pi_top_task == pi_task`).
- **Probes S0/S1/S1B/S1C/S2:** aislaron la firma de los bites (~44.6–46 s,
  fault instantáneo + latencia), probaron que el ghost limpio es inofensivo y
  que el ghost corrompido/poison es el killer. Permitió encontrar la causa
  raíz: `kernel_phys_load=0x80080000` era **falso in vivo**; los punteros
  `init_task`/`init_cred` derivados de la imagen física caían en DRAM random.
- **Fix v18.21 (`fake_task`):** en el craft se usan `waiter_task`,
  `pi_top_task`, `task_group` = `craft_alias + kAliasFakeTaskPageOff` (la
  propia página craft), no `init_task`. El early-bail de `rt_mutex_setprio`
  dispara (prio 120 plantado) y el walk completa.
- **Gate #24 (2026-12-24): primer gate sobreviviente**: `route done success=1`,
  `LANDED page=1` con valor `CA+0x100`, store persistido en F2FS, sin bite.
  Quedó demostrada la primitiva de escritura kernel.

### 3.2 De W1 real al ladder físico

- Se resolvió el layout real de `selinux_state` y el mecanismo W1 real
  (`w1_target = selinux_state + 1` con store `CA+0x100`, parity impar).
- Se descendió a la **ladder W1 real por phys**: buscar `kernel_phys_load`
  real probando candidatos 2MB-alineados en DRAM. Fue una campaña larga:
  - Rangos [0x40080000..0x42680000], [0x46080000..0x47a80000],
    [0x55880000..0x58e80000] (gap GPU→cont_splash) y luego rango alto
    [0x80080000..0xc7e80000] (576 candidatos), más gap DTB
    [0x63c80000..0x7fe80000] (226 candidatos).
  - Resultado: **802 candidatos agotados** (rango alto 576 + gap 226) sin
    encontrar la imagen; **81 bites** en total, con zonas vivas (reservas DT,
    modem, pools CMA, tramos letales, etc.).
  - La geología de reservas DT se documentó; se encontró que el gap
    [0x63b00000..0x80000000) no se había barrido inicialmente por asumir mal
    las tallas `removed_region`/`rainbow_mem`.
  - Se descartaron rangos por bite directo (stores a locks vivas) y por
    geometría (sin cabida de 48MB).
  - La ruta **image-VA** se construyó y probó en gates #27/#28, pero los bites
    se atribuyeron a que el target usaba un `S` falso. Se descartó
    temporalmente y se siguió con el ladder físico.

### 3.3 El replan que abrió la recta final

En la sesión v18.34 (2026-12-28, sin teléfono) se analizaron los `# KREG ip=`
del censo: son IPs reales de texto kernel. Se creó `solve_slide.py` buscando
el slide `S` que mete **todos** los IPs únicos dentro de `.text`
(`[0, 0x17f0000)`), 2MB-alineado en `[64GiB,192GiB)`. Resultado:

- **`S` es aleatorio por boot**, no constante (`0x1173A00000` era un falso pico
  de `analyze_slide.py` por labels locales densos).
- Con `S` exacto, `&selinux_state` (`.bss` RW, offset `0x3001000`) es un target
  válido de VA de imagen. Los bites #27/#28 no refutaban la ruta image-VA.
- Se implementó W1 image-VA (`w1_target_raw`) y W2 cred image-VA
  (`w2_cred_raw = _text + S + off(init_cred)`), usando el `init_cred` real
  (`.data`, offset `0x269a750`) como valor en `task->cred`.
- Se añadieron al generador de perfiles las variables `IMAGE_SLIDE_S`,
  `SIG_ENFORCE_ZERO`, `W1_RESTORE_VALUE`, `W1_LEAF_ZERO`, y el campo
  `w1_post_zero_target_raw`.
- Se comprobó que W1 single-credential necesita un **V page alias** con
  `low16==0` y byte3 impar para dejar `selinux_state` en un estado consistente
  (`enforcing=0`, `initialized!=0`); nació el roll de craft + V page.

## 4. Fase III — KernelSU Next en TFY (diciembre 28)

Paralelamente/después del replan se integró **KernelSU Next**:

1. **Versionado UAPI:** el manager v3.2.0 era incompatible con el kernel UAPI 4;
   se pasó a **KernelSU Next v3.4.0 (33294)** y `ksud` 3.4.0.
2. **Headers Honor exactos:** se extrajo `/sys/kernel/kheaders.tar.xz` del
   dispositivo y se reconstruyó un árbol de build externo local con config
   Honor y headers SELinux adaptados de la fuente Huawei GOT-W29 4.19.157
   (no redistribuidos en este repo). Se añadieron campos/headers
   faltantes (`android_netlink_getneigh`, `flask.h`, `av_permissions.h`,
   helpers `selinux_inode`/`selinux_cred`, stubs de vendor).
3. **Build de módulo externo:** vermagic
   `4.19.157-perf+ SMP preempt mod_unload modversions aarch64`; CRC de
   `module_layout` `0x37b2749a`; todos los símbolos indefinidos se resuelven en
   kallsyms Honor (ninguno en init-text). El módulo no está firmado; GhostLock
   limpia `module.c sig_enforce` con W1-post leaf-zero (`sysfs` lee `N`).
4. **Syscall-table hook:** al no usar kprobes en este kernel, se parchea la
   tabla de syscalls con `ksu_patch_text` (`execve`, `execveat`, `faccessat`,
   `newfstatat`). Se añadió el hook de **`reboot`** para que `ksud` instale su
   fd de driver (`reboot(0xDEADBEEF,0xCAFEBABE,0,&fd)`).
5. **LSM hooks:** `security_add_hooks()` en 4.19 TFY vive en init-text que se
   libera; `security_hook_heads` es ro_after_init. Se secuestran los primeros
   slots de `inode_rename` y `task_fix_setuid` con `ksu_patch_text`, guardando
   el callback original en wrappers.
6. **Deadlock de `policy_rwlock`:** al aplicar reglas SELinux con
   `write_lock(policy_rwlock)` se llamaba `sched_setscheduler_nocheck()`, que
   entra en `security_task_setscheduler()` -> `avc_has_perm()` y toma el mismo
   lock en lectura: autodeadlock. Se fijó CPU y se subió a SCHED_FIFO **antes**
   de tomar el lock; se eliminó la llamada dentro del lock.
7. **Late-load y SELinux:** el módulo se carga en modo late-load; su init deja
   SELinux permissive (`tfy_skip_enforce=true`) para que el daemon userspace
   termine de instalar `ksud`, aplicar reglas y reiniciar el manager. El script
   raíz hace el `echo 1 > /sys/fs/selinux/enforce` final.
8. **Script raíz y fallos de integración:**
   - El script hace fixup de policy (`load_policy`, restaurando bits netlink
     30/31 en byte 23), verifica `sig_enforce=N`, carga `kernelsu.ko` con
     `ksud insmod`, lanza `ksud late-load`, espera y activa Enforcing.
   - En b110 el late-load funcionó y el manager quedó Working, pero el shell
     del script raíz murió por un `SIGTERM` (quedó zombie, exit 0 por el
     `trap EXIT`) antes de reactivar enforce. **Fix final:** `trap '' TERM HUP
     INT QUIT` al inicio del script. En b111 el script sobrevivió, completó
     late-load y activó `Enforcing`.
   - Tras enforcing no se deben usar binarios externos de `/system/bin` desde
     el dominio kernel; los pasos finales usan builtins y `ksud`.
9. **Limpieza final:** se eliminó `ksu_tfy_mark` y los `pr_info("TFY...")` de
   `rules.c`/`sepolicy.c`; se quitaron `dmesg -w` y loop `sync` del script
   raíz; se limpiaron prints de debug de `victim_process.cpp`.
10. **b111 (estado final):** `getenforce=Enforcing`, `kernelsu` cargado,
    manager **Working v3.4.0 (33294-4)**, `ksud` comandos OK, root activo.
    Se agregó `data/root_again.sh` para repetir todo tras reinicio.

## 5. Métodos e hipótesis descartados (resumen)

| Método/hipótesis | Cómo funcionaba / qué se probó | Por qué se descartó |
|---|---|---|
| `T = 2^18` y “hash vendor modificado” | Se creyó que la tabla futex era gigante y que Huawei quitó `length` del `jhash2` | Disasm de `futex_init`/`futex_wake` + densidad: `T=2048`, hash = familia A upstream con `(4<<2)` plegado en `0xdeadbeff` |
| Ventana de solver de `mm` | Buscar `mm` solo en `[PAGE_OFFSET, +8GB)` | El mapa lineal KASLR se desplaza por boot hasta ~248GB; v14/v15 descubrieron la ventana real |
| Contaminación de mediciones / stride / memstart / implementación | LOO, pair/triple drops, auditorías de wake/wait/walk, P6-sound | LOO 104/104 UNSAT, PD 0/272, P6 0/13 con mm nuevo; todo cerrado |
| Tag-sweep pass-2 `0xf2` | Ejecutar pass-2 y aceptar tags del leak | Bug de accesor `0→1`; pass-2 era veneno; pass-1 corregido |
| `select_stack` fd_set poison | Poison en stack del waiter vía pselect fd_set | Geodesia: fd_set en `S0-0x210..-0x198`, waiter en `S0-0x1a0` (no llega) |
| multicast / tcp_zerocopy | Otros syscalls con estructuras en stack | Fuera de la ventana por 0x50/0x20 bytes; auditado contra ELF |
| Design G / churn SLUB / send length | Reutilizar página `mm_struct` vía SLUB order-3 | Churn size no fue discriminador; entrega frágil; se reemplazó por Design L/M |
| Target benigno H1 (semántica `selinux_state`) | Escribir en página propia en vez de `selinux_state` | 6/6 bites también con target benigno: el fallo era la maquinaria de entrega, no el target |
| `kernel_phys_load=0x80080000` | Cargar imagen en dirección física asumida | Refutado in vivo 2/2 boots; causaba punteros fake a DRAM random y 22 bites |
| Ladder físico W1-real | Barrer candidatos 2MB en DRAM para `kernel_phys_load` | 802 candidatos agotados (rango alto 576 + gap 226) y 81 bites; la imagen no estaba en la grilla asumida |
| W1 image-VA “fatal” (gates #27/#28) | Declarar que la VA de imagen no acepta stores | Era un `S` falso (`0x1173A00000` constante); con `solve_slide.py` exacto, image-VA sí funciona |
| DirtyFrag / DFRoot / DFReroot / LSPromise | Cadenas alternativas de page-cache/root persistente (repos de referencia) | Material de referencia externo conservado en `third_party/`; no se usó en la cadena final ni hay evidencia de gate en este proyecto |
| `security_add_hooks` en LSM | Registrar hooks nuevos con la API estándar | En TFY 4.19 la función vive en init-text liberado; `security_hook_heads` es ro_after_init |
| `sched_setscheduler_nocheck` dentro de `policy_rwlock` | Boost de prioridad al aplicar reglas | Autodeadlock con `security_task_setscheduler` -> `avc_has_perm` -> read lock del mismo policy lock |
| Manager KernelSU v3.2.0 | Usar manager más viejo | Incompatible con kernel UAPI 4 (perfil v3 / sin versión UAPI) |
| Root script sin `trap` de señales | Script normal bash/mksh | b110: SIGTERM lo mata tras late-load antes de `echo 1 > enforce` |
| Comandos externos tras enforcing | `ls`, `grep`, `chmod`, etc. en el script | Dominio kernel sin permiso de ejecución de `/system/bin`; usar builtins/`ksud` |

## 6. Ruta final que funcionó (resumen)

```
Boot nuevo (Enforcing, sin kernelsu)
  │
  ├─ 1. Censo x_census_hold3 → X (linear map) + KREG IPs
  │     solve_slide.py → S (image slide per boot)
  │
  ├─ 2. Roll x_census_hold4 → craft phys (parity impar) + V page
  │     (alias low16=0, byte3 impar)
  │
  ├─ 3. gen_tfy_profile.py con:
  │     linear_kaslr=X-0x40000000, craft_page_phys,
  │     w1_target_raw=selinux_state, w1_restore_value_raw=alias(V),
  │     w2_cred_raw=init_cred, w1_post_zero_target_raw=sig_enforce
  │
  ├─ 4. GhostLock: W1 Credential → SELinux Permissive
  │             W1-post zero → sig_enforce=0
  │             W2 Credential → child cred=init_cred (uid 0)
  │             (W3 skip en adb/shell)
  │
  ├─ 5. Root script: policy fixup → ksud insmod kernelsu.ko
  │                 → ksud late-load (instala /data/adb/ksud, manager)
  │                 → echo 1 > /sys/fs/selinux/enforce
  │
  └─ 6. KernelSU Next manager Working + root + SELinux Enforcing
```

## 7. Cronología compacta

| Fecha / versión | Hito |
|---|---|
| 2026-11-14..16 (v2–v11) | Port inicial; T=2048; hash familia A; paradoja del mm; probes/solvers; fix accessor `0xf2`; P6-sound |
| 2026-12-07..08 (v12–v13) | PD 0/272; boot #6; ventana del mapa lineal bajo revisión |
| 2026-12-23 (v14–v18) | Hallazgo ventana/mapa lineal; `X` per-boot medido con `x_census`; gates #6–#9; EDEADLK/requeue; watchdog bites iniciales |
| 2026-12-24 (v18.2–v18.24) | Target benigno; Design G/L/M; probes S0/S1/S2; fix `fake_task`; **gate #24 primera escritura kernel**; W1 real; image-VA inicial; ladder físico con bites #25–#35 |
| 2026-12-26..28 (v18.25–v18.34) | Rango alto y gap DTB agotados (bites #36–#81); `solve_slide.py` exacto; `S` per-boot; W1/W2 image-VA; perfil final; pronto gate_w2va |
| 2026-12-28 (b106–b111) | Integración KernelSU Next v3.4.0/33294; headers Honor/SELinux; LSM/syscall hooks; fix policy lock; b109 manager Working; b110 late-load OK pero script mata por SIGTERM; **b111 final: Enforcing + Working + root + root_again.sh** |

## 8. Qué queda en el repositorio público

- Código del exploit parcheado (`ghostlock-app/`) y del módulo/userspace de
  KernelSU Next (`kernel/`).
- Binarios runtime finales en `artifacts/` y scripts operativos en `data/`.
- Runbook (`docs/OPERATIONS.md`) y explicación técnica (`docs/LLM_METHOD.md`).
- Los logs de campañas antiguas, handoffs internos y planes se conservan solo
  en el archivo local del autor, no en este repositorio.
