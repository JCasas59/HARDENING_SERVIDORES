# Scripts de análisis de hardening (Windows y Linux)

Análisis de **solo lectura**: no modifican nada del equipo. Generan un informe `.txt` fácil de leer y un `.csv` de hallazgos para Excel. Cada hallazgo lleva su criticidad (ALTO / MEDIO / BAJO / INFO), la medida del ENS (RD 311/2022) y una recomendación.

| Archivo | Uso |
|---|---|
| `Hardening-Windows.ps1` | Windows Server 2016+ y Windows 10/11 (PowerShell 5.1) |
| `Ejecutar_Hardening_Windows.bat` | Lanzador con doble clic (pide elevación) |
| `Hardening-Linux.sh` | Debian/Ubuntu y RHEL/CentOS/Rocky/Alma/Oracle |

## Ejecución

**Windows** (como administrador). Muestra una ventana con: cliente, usuario responsable, tipo de equipo y, si es servidor, sus funciones (marca `[detectado]` las que encuentra).

```powershell
powershell -ExecutionPolicy Bypass -File .\Hardening-Windows.ps1
```

Opciones: `-SinVentana` (cuestionario en consola, p. ej. Server Core) · ejecución desatendida para RMM/GPO:

```powershell
powershell -ExecutionPolicy Bypass -File .\Hardening-Windows.ps1 -Tipo SERVIDOR -Roles "DC,DNS,DHCP" -Cliente "ACME" -Responsable "Dpto. IT"
```

Roles: `WEB, BD, DC, CORREO, ARCHIVOS, IMPRESION, DNS, DHCP, APP, VIRT, RDS, BACKUP, VPN, MONITOR, FTP, CA, WSUS`. `-SinElevar` evita pedir UAC (informe incompleto).

**Linux** (con sudo; se relanza solo si hace falta). Usa whiptail/dialog si existen; si no, preguntas en consola.

```bash
sudo bash Hardening-Linux.sh            # o: sudo bash Hardening-Linux.sh --consola
```

## Registro del equipo (el cuestionario sale solo una vez)

La primera ejecución manual guarda las respuestas junto con la **huella del equipo**:

| | Windows | Linux |
|---|---|---|
| Archivo | `C:\Hardening\equipo.json` | `/etc/hardening/equipo.conf` (root, 600) |
| Huella | nombre + MachineGuid + nº de serie BIOS | nombre + `/etc/machine-id` + UUID de placa |

En las siguientes ejecuciones:

| Situación | Con alguien delante | Desatendido (tarea programada / cron) |
|---|---|---|
| Mismo equipo, mismas funciones detectadas | No pregunta | No pregunta |
| Equipo distinto (clonado, renombrado, otra placa) o funciones nuevas/desaparecidas | Pregunta con los datos anteriores precargados y actualiza el registro | No pregunta: usa el registro y añade un hallazgo MEDIO «El equipo ha cambiado desde que se registró» |
| Sin registro | Pregunta y registra | Deduce tipo y funciones y añade un hallazgo INFO «Equipo sin registrar» |

- Volver a preguntar a propósito: `-Reconfigurar` (Windows) / `--reconfigurar` (Linux).
- Forzar modo desatendido: `-Desatendido` / `--desatendido`. En Windows se activa solo si se ejecuta como SYSTEM o sin sesión, y en Linux si no hay terminal.
- `-Tipo ... -Roles ...` (Windows) también registra el equipo: sirve para dar de alta equipos por RMM o GPO.
- La cabecera del informe indica el estado del registro, y el apartado 10 lo detalla.
- En Linux, las ejecuciones desde cron guardan el informe en la carpeta del usuario que registró el equipo (`REG_SALIDA`).

## Ejecución programada

Antes de programarla, **registra el equipo con una ejecución manual**. Guarda el script en una carpeta en la que **solo puedan escribir administradores** (o root): si un usuario pudiera modificarlo, su código se ejecutaría como SYSTEM o root.

**Windows** (PowerShell como administrador; semanal, lunes 07:00, como SYSTEM):

```powershell
$a = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument '-NoProfile -ExecutionPolicy Bypass -File "C:\Scripts\Hardening\Hardening-Windows.ps1" -Desatendido'
$t = New-ScheduledTaskTrigger -Weekly -DaysOfWeek Monday -At 7am
Register-ScheduledTask -TaskName 'Hardening semanal' -Action $a -Trigger $t -User 'SYSTEM' -RunLevel Highest
```

**Linux** (`/etc/cron.d/hardening`, script en `/usr/local/sbin` con propietario root y permisos 700):

```
0 7 * * 1 root /bin/bash /usr/local/sbin/Hardening-Linux.sh --desatendido >/dev/null 2>&1
```

Cada ejecución crea un informe nuevo (`EQUIPO_AAAA-MM-DD_HHMM`) en la misma carpeta; los anteriores no se borran.

## Salida

- Windows: `C:\Hardening\<EQUIPO>_<AAAA-MM-DD_HHMM>.txt` y `..._hallazgos.csv` (carpeta con acceso solo para Administradores, SYSTEM y quien lo ejecuta).
- Linux: `/home/<usuario>/Hardening/` del usuario que lanza `sudo` (`/root/Hardening` si se ejecuta directamente como root). Permisos 700/600.

## Qué analiza

1. Sistema operativo, versión/compilación, fin de soporte y actualizaciones.
2. Características de Windows / componentes heredados, resaltando los vulnerables (SMBv1, Telnet, TFTP, PowerShell 1.0/2.0, IE11, SNMP, LPD...). En Linux: telnet, rsh, TFTP, NIS, Samba con SMBv1, TLS 1.0/1.1 en servidores web.
3. Hardware y rendimiento: CPU, RAM, tarjeta de vídeo y memoria de vídeo, discos y cifrado.
4. Top 10 de procesos por CPU y RAM, y procesos en ubicaciones sospechosas.
5. Puertos en escucha con proceso y servicio, valorados según la función declarada.
6. Servicios de riesgo, servicios que no corresponden a la función, rutas sin comillas, cuentas de servicio y versiones de componentes clave.
7. Software: versiones obsoletas o vulnerables (lista offline), aplicaciones de ocio/streaming/juegos/noticias y herramientas de acceso remoto.
8. Usuarios y privilegios (en un controlador de dominio: grupos críticos de AD, cuentas sin caducidad o inactivas, AS-REP/Kerberoasting, krbtgt y directiva de contraseñas del dominio).
9. Configuración de seguridad: firewall, antimalware/EDR, UAC, RDP/NLA, firma SMB, LLMNR/NetBIOS, NTLM, WDigest, LSA, TLS, directivas de contraseña, auditoría, SSH, SELinux/AppArmor, sysctl, SUID, comparticiones y cron.
10. Coherencia entre la función declarada y lo detectado.

## Mantenimiento

- Las listas de versiones vulnerables y fechas de fin de soporte están al principio de cada script (`$SoftwareRiesgo`, tabla de ciclo de vida, `puerto_info`...). **Revisarlas cada 6 meses** (última revisión: 2026-11-23).
- En Linux, los avisos de CVE de sudo y OpenSSH se descartan solos si el changelog del paquete de la distribución recoge el parche.
- El `.ps1` debe guardarse en **UTF-8 con BOM**; si no, PowerShell 5.1 muestra mal las tildes. El `.sh` debe tener finales de línea **LF**.

## Pruebas realizadas

**2026-11-24 (v1.1, registro del equipo):** probado en Windows 10 y en Ubuntu (WSL): ejecución desatendida sin registro, primer registro, segunda ejecución sin cuestionario, desatendida con registro, cambio de funciones y cambio de huella. Todo correcto. Pendiente: la ventana gráfica con datos precargados y whiptail.

**2026-11-23 (v1.0):**

- Windows 10 Pro 22H2 (PC, sin elevar): completo en unos 35 s, sin errores. Pendiente: ejecución como administrador, servidor y controlador de dominio, y la ventana del cuestionario.
- Ubuntu 24.04 en WSL (como root, cuestionario en consola): completo en unos 8 s. Pendiente: RHEL/Rocky y el cuestionario con whiptail.
