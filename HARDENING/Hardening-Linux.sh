#!/usr/bin/env bash
# =====================================================================================
#  Hardening-Linux.sh  -  Análisis de hardening de SOLO LECTURA
#  Debian / Ubuntu  y  RHEL / CentOS / Rocky / Alma / Oracle Linux
#
#  Pregunta el tipo de equipo (PC, servidor, almacenamiento) y, si es servidor, sus
#  funciones. Analiza sistema operativo, componentes heredados, hardware y rendimiento,
#  procesos, puertos, servicios, software, usuarios y privilegios y configuración de
#  seguridad. Genera:
#
#     /home/<usuario>/Hardening/<EQUIPO>_<AAAA-MM-DD_HHMM>.txt            (informe legible)
#     /home/<usuario>/Hardening/<EQUIPO>_<AAAA-MM-DD_HHMM>_hallazgos.csv  (para Excel)
#
#  NO MODIFICA NADA DEL SISTEMA (no instala, no actualiza la caché de paquetes, no cambia
#  configuraciones). Solo crea la carpeta Hardening del usuario que lo ejecuta (permisos 700).
#
#  Uso:   sudo bash Hardening-Linux.sh                 (cuestionario con whiptail/dialog si existen)
#         sudo bash Hardening-Linux.sh --consola       (cuestionario en texto)
#         sudo bash Hardening-Linux.sh --reconfigurar  (vuelve a preguntar los datos del equipo)
#         bash Hardening-Linux.sh --desatendido        (nunca pregunta; para cron, como root)
#
#  REGISTRO DEL EQUIPO: la primera vez se guardan las respuestas en /etc/hardening/equipo.conf
#  (root, permisos 600) con la huella del equipo (nombre, /etc/machine-id y UUID de placa) y la
#  carpeta de salida. Las siguientes veces, si la huella coincide y las funciones detectadas no
#  han cambiado, NO se pregunta. Si algo cambia, se pregunta de nuevo con los datos anteriores
#  precargados; desde cron no se pregunta y se avisa en el informe.
# =====================================================================================

VERSION_SCRIPT="1.1"
MODO_CONSOLA=0; RECONFIGURAR=0; DESATENDIDO=0
for a in "$@"; do
    case "$a" in
        --consola) MODO_CONSOLA=1;;
        --reconfigurar) RECONFIGURAR=1;;
        --desatendido) DESATENDIDO=1;;
    esac
done
INTERACTIVO=0
[ $DESATENDIDO -eq 0 ] && [ -t 0 ] && [ -t 1 ] && INTERACTIVO=1

# ---------- Privilegios ----------
if [ "$(id -u)" -ne 0 ]; then
    if [ $INTERACTIVO -eq 1 ] && command -v sudo >/dev/null 2>&1; then
        echo "Se necesitan privilegios de root. Relanzando con sudo..."
        exec sudo bash "$0" "$@"
    fi
    echo "AVISO: se ejecuta sin root; el informe saldrá incompleto."
fi
ES_ROOT=0; [ "$(id -u)" -eq 0 ] && ES_ROOT=1

if locale -a 2>/dev/null | grep -qiE '^c\.utf-?8$'; then export LC_ALL=C.UTF-8; else export LC_ALL=C; fi
export PATH="$PATH:/usr/sbin:/sbin"

INICIO_TXT=$(date '+%Y-%m-%d %H:%M')
INICIO_TS=$(date +%s)
FECHA_ARCH=$(date '+%Y-%m-%d_%H%M')
HOY_TS=$(date -d "$(date +%Y-%m-%d)" +%s)
HOST=$(hostname -s 2>/dev/null || hostname)
FQDN=$(hostname -f 2>/dev/null || echo "$HOST")
REAL_USER="${SUDO_USER:-$(logname 2>/dev/null || id -un)}"
HOME_REAL=$(getent passwd "$REAL_USER" | cut -d: -f6)
[ -z "$HOME_REAL" ] && HOME_REAL="/home/$REAL_USER"
OUTDIR="$HOME_REAL/Hardening"
NPROC=$(nproc 2>/dev/null || grep -c ^processor /proc/cpuinfo)

TMPD=$(mktemp -d /tmp/hardening.XXXXXX)
trap 'rm -rf "$TMPD"' EXIT
BODY="$TMPD/cuerpo"; FIND="$TMPD/hallazgos"; ANEXO="$TMPD/anexo"
: > "$BODY"; : > "$FIND"; : > "$ANEXO"

# =====================================================================================
#  UTILIDADES
# =====================================================================================
SEP=$(printf '=%.0s' $(seq 1 110))
linea()     { printf '%s\n' "$*" >> "$BODY"; }
titulo()    { linea ""; linea "$SEP"; linea " $*"; linea "$SEP"; }
subtitulo() { linea ""; linea "--- $* ---"; }
# El relleno se calcula con ${#var} (cuenta caracteres, no bytes) para que las tildes no desalineen
dato()      { local n=$((36 - ${#1})); [ $n -lt 0 ] && n=0; printf '  %s%*s: %s\n' "$1" "$n" '' "$2" >> "$BODY"; }
cab()       { local n=$((28 - ${#1})); [ $n -lt 0 ] && n=0; printf '  %s%*s: %s\n' "$1" "$n" '' "$2"; }
US=$'\037'   # separador de campos de la lista de hallazgos (admite campos vacíos)
ok()        { linea "  [ OK] $*"; }
bloque()    { sed 's/^/   /' >> "$BODY"; }
paso()      { printf '  > %s\n' "$*"; }
tabla() {   # TSV por stdin (primera línea = cabecera)
    local d; d=$(cat)
    if [ -z "$d" ] || [ "$(printf '%s\n' "$d" | wc -l)" -le 1 ]; then linea "   (sin datos)"; return; fi
    if command -v column >/dev/null 2>&1; then
        printf '%s\n' "$d" | awk -F'\t' 'BEGIN{OFS="\t"}{for(i=1;i<=NF;i++) if($i=="") $i="-"; print}' | column -t -s "$(printf '\t')" | sed 's/^/   /' >> "$BODY"
    else
        printf '%s\n' "$d" | tr '\t' '|' | sed 's/^/   /' >> "$BODY"
    fi
}
limpiar() { printf '%s' "$1" | tr '\t\r\n' '   ' | sed 's/  */ /g; s/^ //; s/ $//'; }
hallazgo() {   # sev  categoría  título  detalle  medidaENS  recomendación
    local sev="$1" cat="$2" tit det ens="$5" reco="$6" m
    tit=$(limpiar "$3"); det=$(limpiar "$4")
    case "$sev" in ALTO) m='[!!!]';; MEDIO) m='[!! ]';; BAJO) m='[!  ]';; *) m='[ i ]';; esac
    if [ -n "$det" ]; then linea "  $m $tit -> $det"; else linea "  $m $tit"; fi
    printf '%s\037%s\037%s\037%s\037%s\037%s\n' "$sev" "$cat" "$tit" "$det" "$ens" "$reco" >> "$FIND"
}
ver_lt() { [ "$1" = "$2" ] && return 1; [ "$(printf '%s\n%s\n' "$1" "$2" | sort -V | head -n1)" = "$1" ]; }
existe() { command -v "$1" >/dev/null 2>&1; }
fecha_ts() { date -d "$1" +%s 2>/dev/null || echo 0; }
dias_desde() { echo $(( (HOY_TS - $1) / 86400 )); }
unir() { tr '\n' ' ' | sed 's/  */ /g; s/^ //; s/ $//' | sed 's/ /, /g'; }
recortar() { local max=${1:-40}; awk -v m="$max" 'NR<=m{printf "%s%s", (NR>1?", ":""), $0} END{if(NR>m) printf " ... (+%d)", NR-m}'; }

# Medidas ENS (RD 311/2022)
ENS_CONFIG="op.exp.2 Configuración de seguridad"
ENS_PARCHES="op.exp.4 Mantenimiento y actualizaciones de seguridad"
ENS_MALWARE="op.exp.6 Protección frente a código dañino"
ENS_REGISTRO="op.exp.8 Registro de la actividad"
ENS_INVENT="op.exp.1 Inventario de activos"
ENS_IDENT="op.acc.1 Identificación"
ENS_DERECHOS="op.acc.4 Proceso de gestión de derechos de acceso"
ENS_SEGREG="op.acc.3 Segregación de funciones y tareas"
ENS_AUTENT="op.acc.6 Mecanismo de autenticación (usuarios de la organización)"
ENS_PERIM="mp.com.1 Perímetro seguro"
ENS_CONFID="mp.com.2 Protección de la confidencialidad"
ENS_BLOQUEO="mp.eq.2 Bloqueo de puesto de trabajo"
ENS_PORTATIL="mp.eq.3 Protección de dispositivos portátiles"
ENS_CAPAC="op.pl.4 Dimensionamiento / gestión de la capacidad"
ENS_CRIPTO="mp.si.2 Criptografía"

# =====================================================================================
#  CATÁLOGO DE FUNCIONES Y DETECCIÓN
# =====================================================================================
ROL_CLAVES=(WEB BD DC CORREO ARCHIVOS IMPRESION DNS DHCP APP VIRT RDS BACKUP VPN MONITOR FTP)
declare -A ROL_NOMBRE ROL_PROC DETECTADO
ROL_NOMBRE[WEB]="Servidor web (Apache, Nginx, Tomcat...)";              ROL_PROC[WEB]='^(apache2|httpd|nginx|lighttpd|caddy)$'
ROL_NOMBRE[BD]="Servidor de base de datos (MySQL, PostgreSQL...)";      ROL_PROC[BD]='^(mysqld|mariadbd|postgres|postmaster|mongod|redis-server|sqlservr|tnslsnr)$'
ROL_NOMBRE[DC]="Controlador de dominio / directorio (Samba AD, LDAP)";  ROL_PROC[DC]='^(samba|slapd|ns-slapd|krb5kdc)$'
ROL_NOMBRE[CORREO]="Servidor de correo (Postfix, Exim, Dovecot...)";    ROL_PROC[CORREO]='^(dovecot|exim4?|sendmail)$'
ROL_NOMBRE[ARCHIVOS]="Servidor de archivos (Samba, NFS)";               ROL_PROC[ARCHIVOS]='^(smbd|nfsd|rpc\.mountd)$'
ROL_NOMBRE[IMPRESION]="Servidor de impresión (CUPS compartido)";        ROL_PROC[IMPRESION]=''
ROL_NOMBRE[DNS]="Servidor DNS";                                         ROL_PROC[DNS]='^(named|unbound|pdns_server|knotd)$'
ROL_NOMBRE[DHCP]="Servidor DHCP";                                       ROL_PROC[DHCP]='^(dhcpd|kea-dhcp4|kea-dhcp6)$'
ROL_NOMBRE[APP]="Servidor de aplicaciones / ERP";                       ROL_PROC[APP]=''
ROL_NOMBRE[VIRT]="Virtualización / contenedores (KVM, Proxmox, Docker)"; ROL_PROC[VIRT]='^(libvirtd|virtqemud|qemu-system-.*|qemu-kvm|pveproxy|dockerd|podman)$'
ROL_NOMBRE[RDS]="Escritorio remoto (xrdp, VNC, X2Go)";                  ROL_PROC[RDS]='^(xrdp|Xvnc|x2goserver|vncserver)$'
ROL_NOMBRE[BACKUP]="Copias de seguridad (Bacula, Bareos, PBS...)";      ROL_PROC[BACKUP]='^(bacula-.*|bareos-.*|urbackupsrv|veeamservice|proxmox-backup.*)$'
ROL_NOMBRE[VPN]="Proxy / Firewall / VPN";                               ROL_PROC[VPN]='^(squid|openvpn|charon|haproxy|ocserv|wg-crypt.*)$'
ROL_NOMBRE[MONITOR]="Monitorización (Zabbix, Nagios, Prometheus...)";   ROL_PROC[MONITOR]='^(zabbix_server|nagios|icinga2|prometheus|grafana.*|netdata)$'
ROL_NOMBRE[FTP]="Servidor FTP / SFTP";                                  ROL_PROC[FTP]='^(vsftpd|proftpd|pure-ftpd)$'

PS_COMM=$(ps -eo comm= 2>/dev/null | sort -u)

# Puertos en escucha: TSV  proto  direccion  puerto  pid  proceso
leer_puertos() {
    if existe ss; then
        ss -tulpn 2>/dev/null | tail -n +2 | awk '
        { proto=$1; loc=$5; proc="";
          for(i=7;i<=NF;i++) proc=proc $i;
          n=split(loc, a, ":"); port=a[n]; addr=substr(loc, 1, length(loc)-length(port)-1);
          name="-"; pid="-";
          if (match(proc, /"[^"]+"/)) name=substr(proc, RSTART+1, RLENGTH-2);
          if (match(proc, /pid=[0-9]+/)) pid=substr(proc, RSTART+4, RLENGTH-4);
          print proto "\t" addr "\t" port "\t" pid "\t" name }'
    elif existe netstat; then
        netstat -tulpn 2>/dev/null | awk '/^(tcp|udp)/{
          proto=$1; loc=$4; pp=$NF; n=split(loc, a, ":"); port=a[n]; addr=substr(loc, 1, length(loc)-length(port)-1);
          split(pp, b, "/"); print proto "\t" addr "\t" port "\t" b[1] "\t" b[2] }'
    fi
}
PUERTOS=$(leer_puertos | awk -F'\t' '$3 ~ /^[0-9]+$/ && $3 < 49152' | sort -u)
es_local() { case "$1" in 127.*|\[::1\]|::1|*%lo|localhost) return 0;; *) return 1;; esac; }
puerto_expuesto() {   # puerto -> 0 si escucha en una interfaz no local
    local p="$1" a
    while IFS=$'\t' read -r _ a pp _ _; do
        [ "$pp" = "$p" ] || continue
        es_local "$a" || return 0
    done <<< "$PUERTOS"
    return 1
}

for k in "${ROL_CLAVES[@]}"; do
    re="${ROL_PROC[$k]}"
    if [ -n "$re" ]; then
        ev=$(printf '%s\n' "$PS_COMM" | grep -E "$re" | unir)
        [ -n "$ev" ] && DETECTADO[$k]="proceso(s): $ev"
    fi
done
puerto_expuesto 25 && DETECTADO[CORREO]="${DETECTADO[CORREO]:+${DETECTADO[CORREO]}; }SMTP escuchando en red (25)"
puerto_expuesto 631 && DETECTADO[IMPRESION]="CUPS escuchando en red (631)"

# =====================================================================================
#  CUESTIONARIO
# =====================================================================================
CLIENTE=""; RESPONSABLE=""; TIPO=""; ROLES_DECL=""
DEF_PC=OFF; DEF_SRV=ON
[ "$(systemctl get-default 2>/dev/null)" = "graphical.target" ] && { DEF_PC=ON; DEF_SRV=OFF; }

# ---------- Registro del equipo ----------
CONF_DIR="/etc/hardening"; CONF="$CONF_DIR/equipo.conf"
H_EQUIPO="$HOST"
H_MACHINEID=$(cat /etc/machine-id 2>/dev/null)
H_UUID=$(cat /sys/class/dmi/id/product_uuid 2>/dev/null)
DET_AHORA=$(for k in "${ROL_CLAVES[@]}"; do [ -n "${DETECTADO[$k]:-}" ] && echo "$k"; done | sort | tr '\n' ' ' | sed 's/ $//')
REG_OK=0
if [ -r "$CONF" ] && [ "$(stat -c %u "$CONF" 2>/dev/null)" = 0 ]; then
    # shellcheck disable=SC1090
    . "$CONF" && REG_OK=1        # solo se carga si es de root (lo escribe este script con printf %q)
fi
MOTIVO=""
if [ $REG_OK -eq 0 ]; then MOTIVO="Primera ejecución en este equipo: indique sus datos (solo se preguntará esta vez)."
else
    DIFID=""
    [ "$REG_EQUIPO" != "$H_EQUIPO" ] && DIFID="$DIFID nombre ($REG_EQUIPO -> $H_EQUIPO);"
    [ -n "$REG_MACHINEID" ] && [ "$REG_MACHINEID" != "$H_MACHINEID" ] && DIFID="$DIFID machine-id;"
    [ -n "$REG_UUID" ] && [ "$REG_UUID" != "$H_UUID" ] && DIFID="$DIFID UUID de placa;"
    if [ -n "$DIFID" ]; then MOTIVO="El equipo NO coincide con el registrado:${DIFID%;}. Revise los datos."
    elif [ "$REG_DETECTADOS" != "$DET_AHORA" ]; then
        nuevas=""; quitadas=""
        for k in $DET_AHORA; do [[ " $REG_DETECTADOS " == *" $k "* ]] || nuevas="$nuevas${nuevas:+, }${ROL_NOMBRE[$k]}"; done
        for k in $REG_DETECTADOS; do [[ " $DET_AHORA " == *" $k "* ]] || quitadas="$quitadas${quitadas:+, }${ROL_NOMBRE[$k]}"; done
        MOTIVO="Han cambiado las funciones detectadas desde el registro (${nuevas:+nuevas: $nuevas}${nuevas:+${quitadas:+; }}${quitadas:+ya no están: $quitadas}). Revise los datos."
    fi
fi
guardar_registro() {
    mkdir -p "$CONF_DIR" 2>/dev/null && chmod 700 "$CONF_DIR" 2>/dev/null
    { echo "# Registro del equipo para Hardening-Linux.sh (generado automáticamente)"
      printf 'REG_EQUIPO=%q\nREG_MACHINEID=%q\nREG_UUID=%q\n' "$H_EQUIPO" "$H_MACHINEID" "$H_UUID"
      printf 'REG_CLIENTE=%q\nREG_RESPONSABLE=%q\nREG_TIPO=%q\nREG_ROLES=%q\n' "$CLIENTE" "$RESPONSABLE" "$TIPO" "$(echo $ROLES_DECL)"
      printf 'REG_DETECTADOS=%q\nREG_SALIDA=%q\nREG_USUARIO=%q\n' "$DET_AHORA" "$OUTDIR" "$REAL_USER"
      printf 'REG_FECHA=%q\nREG_POR=%q\n' "$(date '+%Y-%m-%d %H:%M')" "$REAL_USER"; } > "$CONF" 2>/dev/null \
      && chmod 600 "$CONF" && echo "  Datos del equipo guardados en $CONF" \
      || echo "  AVISO: no se pudo guardar el registro en $CONF (¿sin root?)."
}
usar_registro() { CLIENTE="$REG_CLIENTE"; RESPONSABLE="$REG_RESPONSABLE"; TIPO="$REG_TIPO"; ROLES_DECL="$REG_ROLES"; }

WT=""
if [ $MODO_CONSOLA -eq 0 ] && [ $INTERACTIVO -eq 1 ]; then
    existe whiptail && WT=whiptail
    [ -z "$WT" ] && existe dialog && WT=dialog
fi

cuestionario_tui() {
    local t="Análisis de hardening - $HOST" args=() k txt sel est
    if [ $REG_OK -eq 1 ]; then   # precargar el registro anterior
        DEF_PC=OFF; DEF_SRV=OFF; DEF_NAS=OFF
        case "$REG_TIPO" in PC) DEF_PC=ON;; NAS) DEF_NAS=ON;; *) DEF_SRV=ON;; esac
    fi
    CLIENTE=$($WT --title "$t" --inputbox "Este análisis es de SOLO LECTURA: no se modifica nada.\n$MOTIVO\n\nCliente / organización:" 14 78 "${REG_CLIENTE:-}" 3>&1 1>&2 2>&3) || return 1
    RESPONSABLE=$($WT --title "$t" --inputbox "Usuario responsable del equipo:" 10 74 "${REG_RESPONSABLE:-}" 3>&1 1>&2 2>&3) || return 1
    TIPO=$($WT --title "$t" --radiolist "Tipo de equipo (espacio para marcar, Enter para aceptar):" 14 74 3 \
        PC "PC de sobremesa / puesto de trabajo" $DEF_PC \
        SERVIDOR "Servidor" $DEF_SRV \
        NAS "Sistema de almacenamiento (NAS / SAN / backup)" "${DEF_NAS:-OFF}" 3>&1 1>&2 2>&3) || return 1
    TIPO=$(printf '%s' "$TIPO" | tr -d '"')
    if [ "$TIPO" = "SERVIDOR" ]; then
        for k in "${ROL_CLAVES[@]}"; do
            txt="${ROL_NOMBRE[$k]}"; [ -n "${DETECTADO[$k]:-}" ] && txt="$txt [detectado]"
            est=OFF; [[ " ${REG_ROLES:-} " == *" $k "* ]] && est=ON
            args+=("$k" "$txt" "$est")
        done
        sel=$($WT --title "$t" --separate-output --checklist "Funciones del servidor (espacio para marcar).\n[detectado] = indicio encontrado en el equipo:" 26 96 16 "${args[@]}" 3>&1 1>&2 2>&3) || return 1
        ROLES_DECL=$(printf '%s\n' "$sel" | tr -d '"' | tr '\n' ' ')
    fi
    return 0
}

cuestionario_consola() {
    local t i=1 k sel n
    echo
    echo "  CUESTIONARIO (el análisis es de solo lectura)"
    [ -n "$MOTIVO" ] && echo "  $MOTIVO"
    [ $REG_OK -eq 1 ] && echo "  Registro anterior: $REG_CLIENTE / $REG_RESPONSABLE / $REG_TIPO / ${REG_ROLES:--}  (Enter = mantener)"
    read -r -p "  Cliente / organización: " CLIENTE; [ -z "$CLIENTE" ] && CLIENTE="${REG_CLIENTE:-}"
    read -r -p "  Usuario responsable del equipo: " RESPONSABLE; [ -z "$RESPONSABLE" ] && RESPONSABLE="${REG_RESPONSABLE:-}"
    echo "  Tipo de equipo:  1) PC de sobremesa   2) Servidor   3) Sistema de almacenamiento (NAS/SAN/backup)"
    while :; do read -r -p "  Elija 1, 2 o 3: " t; case "$t" in 1) TIPO=PC; break;; 2) TIPO=SERVIDOR; break;; 3) TIPO=NAS; break;; "") TIPO="${REG_TIPO:-SERVIDOR}"; break;; esac; done
    if [ "$TIPO" = "SERVIDOR" ]; then
        echo "  Funciones del servidor ([detectado] = indicio encontrado en el equipo):"
        for k in "${ROL_CLAVES[@]}"; do
            printf '   %2d) %s%s\n' "$i" "${ROL_NOMBRE[$k]}" "$([ -n "${DETECTADO[$k]:-}" ] && echo '  [detectado]')"
            i=$((i+1))
        done
        read -r -p "  Números separados por comas (ej. 1,3,7): " sel
        [ -z "$sel" ] && ROLES_DECL="${REG_ROLES:-}"
        for n in $(printf '%s' "$sel" | tr ',;' '  '); do
            if [[ "$n" =~ ^[0-9]+$ ]] && [ "$n" -ge 1 ] && [ "$n" -le ${#ROL_CLAVES[@]} ]; then ROLES_DECL="$ROLES_DECL ${ROL_CLAVES[$((n-1))]}"; fi
        done
    fi
}

echo
echo "  ANÁLISIS DE HARDENING - LINUX (solo lectura)"
ESTADO_REG=""
if [ $REG_OK -eq 1 ] && [ -z "$MOTIVO" ] && [ $RECONFIGURAR -eq 0 ]; then
    # Mismo equipo y sin cambios: no se pregunta
    usar_registro
    ESTADO_REG="Equipo registrado el $REG_FECHA por $REG_POR (sin cuestionario)"
    echo "  Equipo ya registrado ($REG_FECHA): se usan los datos guardados, sin cuestionario."
elif [ $INTERACTIVO -eq 1 ]; then
    [ $RECONFIGURAR -eq 1 ] && [ -z "$MOTIVO" ] && MOTIVO="Reconfiguración solicitada: revise los datos del equipo."
    if [ -n "$WT" ]; then
        cuestionario_tui || { clear; echo "  Cancelado por el usuario."; exit 0; }
        clear
    else
        cuestionario_consola
    fi
    if [ $REG_OK -eq 1 ]; then ESTADO_REG="Registro actualizado en esta ejecución"; else ESTADO_REG="Equipo registrado en esta ejecución"; fi
    GUARDAR_REG=1
elif [ $REG_OK -eq 1 ]; then
    usar_registro
    ESTADO_REG="Se usan los datos registrados el $REG_FECHA, pero: $MOTIVO"
else
    # Desatendido (cron) y sin registro: se deduce todo
    if [ "$DEF_PC" = ON ]; then TIPO=PC; ROLES_DECL=""; else TIPO=SERVIDOR; ROLES_DECL="$DET_AHORA"; fi
    ESTADO_REG="EQUIPO SIN REGISTRAR: se han usado el tipo y las funciones detectados automáticamente"
fi
# La salida va a la carpeta del usuario que registró el equipo (útil cuando cron se ejecuta como root)
if [ "${GUARDAR_REG:-0}" -eq 0 ] && [ -n "${REG_SALIDA:-}" ]; then OUTDIR="$REG_SALIDA"; REAL_USER="${REG_USUARIO:-$REAL_USER}"; fi
[ "$TIPO" = "NAS" ] && ROLES_DECL="ARCHIVOS BACKUP"
ROLES_DECL=" $(echo $ROLES_DECL) "
case "$TIPO" in PC) TIPO_TXT="PC de sobremesa / puesto de trabajo";; NAS) TIPO_TXT="Sistema de almacenamiento (NAS/SAN/backup)";; *) TIPO=SERVIDOR; TIPO_TXT="Servidor";; esac
[ "${GUARDAR_REG:-0}" -eq 1 ] && guardar_registro
ES_SRV=1; [ "$TIPO" = "PC" ] && ES_SRV=0
tiene_rol() { local x; for x in ${1//,/ }; do [[ "$ROLES_DECL" == *" $x "* ]] && return 0; done; return 1; }
roles_texto() { local k out=""; for k in $ROLES_DECL; do out="$out${out:+; }${ROL_NOMBRE[$k]}"; done; echo "${out:--}"; }

echo "  Analizando el equipo..."

# =====================================================================================
#  1. SISTEMA OPERATIVO Y ACTUALIZACIONES
# =====================================================================================
paso "Sistema operativo y actualizaciones"
titulo "1. SISTEMA OPERATIVO Y ACTUALIZACIONES"
if [ -r /etc/os-release ]; then . /etc/os-release; fi
OS_NAME="${PRETTY_NAME:-$(uname -s)}"; OS_ID="${ID:-desconocido}"; OS_VER="${VERSION_ID:-}"; OS_MAJOR="${OS_VER%%.*}"
dato "Sistema operativo" "$OS_NAME"
dato "Kernel" "$(uname -r) ($(uname -m))"
dato "Nombre completo (FQDN)" "$FQDN"
BOOT=$(uptime -s 2>/dev/null)
dato "Último arranque" "${BOOT:-n/d}  ($(uptime -p 2>/dev/null))"
existe systemd-detect-virt && dato "Virtualizado" "$(v=$(systemd-detect-virt 2>/dev/null); [ "$v" = none ] || [ -z "$v" ] && echo 'No (físico)' || echo "Sí ($v)")"
dato "Zona horaria" "$(timedatectl show -p Timezone --value 2>/dev/null || cat /etc/timezone 2>/dev/null)"
[ -n "$(realm list 2>/dev/null)" ] && dato "Unido a dominio" "$(realm list 2>/dev/null | head -1)"

subtitulo "Soporte del fabricante"
FIN=""; FIN_LTS=""
case "$OS_ID" in
    ubuntu)
        case "$OS_VER" in
            14.04) FIN=2019-04-30;; 16.04) FIN=2021-04-30;; 18.04) FIN=2023-05-31;; 20.04) FIN=2025-05-31;;
            22.04) FIN=2027-06-30;; 24.04) FIN=2029-05-31;; 26.04) FIN=2031-05-31;;
            [0-9][0-9].[0-9][0-9])   # versiones intermedias: 9 meses
                yy=$((2000 + 10#${OS_VER%%.*})); mm=$((10#${OS_VER#*.} + 9)); [ $mm -gt 12 ] && { mm=$((mm-12)); yy=$((yy+1)); }
                FIN=$(printf '%04d-%02d-28' $yy $mm);;
        esac;;
    debian)
        case "$OS_MAJOR" in 7) FIN=2018-05-31;; 8) FIN=2020-06-30;; 9) FIN=2022-06-30;; 10) FIN=2024-06-30;; 11) FIN=2026-08-31;; 12) FIN=2028-06-30; FIN_LTS=2026-06-10;; 13) FIN=2030-06-30;; esac;;
    rhel|rocky|almalinux|ol|centos)
        case "$OS_MAJOR" in 5) FIN=2017-03-31;; 6) FIN=2020-11-30;; 7) FIN=2024-06-30;; 8) FIN=2029-05-31;; 9) FIN=2032-05-31;; 10) FIN=2035-05-31;; esac
        if [ "$OS_ID" = centos ]; then
            if echo "$OS_NAME" | grep -qi stream; then case "$OS_MAJOR" in 8) FIN=2024-05-31;; 9) FIN=2027-05-31;; 10) FIN=2030-01-01;; esac
            else case "$OS_MAJOR" in 8) FIN=2021-12-31;; esac; fi
        fi;;
esac
if [ -n "$FIN" ]; then
    FIN_TS=$(fecha_ts "$FIN")
    dato "Fin de soporte" "$FIN"
    if [ "$FIN_TS" -lt "$HOY_TS" ]; then
        hallazgo ALTO "Sistema operativo" "Sistema operativo SIN SOPORTE ($OS_NAME)" "fin de soporte $FIN; ya no recibe parches de seguridad gratuitos" "$ENS_PARCHES" "Migrar a una versión soportada o contratar soporte extendido (ESM/ELS)."
    elif [ -n "$FIN_LTS" ] && [ "$(fecha_ts "$FIN_LTS")" -lt "$HOY_TS" ]; then
        hallazgo MEDIO "Sistema operativo" "El sistema solo tiene ya soporte LTS reducido ($OS_NAME)" "soporte de seguridad ordinario finalizado el $FIN_LTS; LTS hasta $FIN" "$ENS_PARCHES" "Planificar la actualización a la siguiente versión estable."
    elif [ $(( (FIN_TS - HOY_TS) / 86400 )) -lt 365 ]; then
        hallazgo MEDIO "Sistema operativo" "El soporte del sistema operativo termina pronto ($OS_NAME)" "fin de soporte $FIN" "$ENS_PARCHES" "Planificar la migración antes de la fecha de fin de soporte."
    else ok "Sistema operativo con soporte hasta $FIN"; fi
else
    hallazgo INFO "Sistema operativo" "No se reconoce la versión para calcular el fin de soporte" "$OS_NAME" "$ENS_PARCHES" "Verificar manualmente el ciclo de vida de la distribución."
fi

subtitulo "Actualizaciones"
PKG=""; if existe dpkg-query && existe apt-get; then PKG=deb; elif existe rpm; then PKG=rpm; fi
ULT_TS=0; N_UPG=0; N_SEC=0
if [ "$PKG" = deb ]; then
    UPG=$(apt list --upgradable 2>/dev/null | grep -v '^Listing' | grep '/')
    N_UPG=$(printf '%s' "$UPG" | grep -c . ); N_SEC=$(printf '%s\n' "$UPG" | grep -c -- '-security')
    ULT=$(zcat -f /var/log/apt/history.log* 2>/dev/null | awk '/^Start-Date/{d=$2} /^Upgrade:/{print d}' | sort | tail -1)
    [ -n "$ULT" ] && ULT_TS=$(fecha_ts "$ULT")
    [ "$ULT_TS" -eq 0 ] && ULT_TS=$(stat -c %Y /var/lib/dpkg/status 2>/dev/null || echo 0)
    LISTAS_TS=$(stat -c %Y /var/lib/apt/lists 2>/dev/null || echo 0)
    dato "Caché de paquetes actualizada hace" "$(dias_desde "$LISTAS_TS") días (el script no la refresca)"
    AUTO="No"
    if dpkg-query -W -f='${Status}' unattended-upgrades 2>/dev/null | grep -q 'install ok installed' && grep -qs 'Unattended-Upgrade "1"' /etc/apt/apt.conf.d/*; then AUTO="Sí (unattended-upgrades)"; fi
elif [ "$PKG" = rpm ]; then
    GESTOR=yum; existe dnf && GESTOR=dnf
    UPG=$(timeout 90 $GESTOR -C -q check-update 2>/dev/null | grep -E '^[[:alnum:]_.+-]+\.[[:alnum:]_]+[[:space:]]')
    N_UPG=$(printf '%s' "$UPG" | grep -c . )
    N_SEC=$(timeout 90 $GESTOR -C -q updateinfo list --security 2>/dev/null | grep -c . )
    ULT_TS=$(rpm -qa --qf '%{INSTALLTIME}\n' 2>/dev/null | sort -n | tail -1); ULT_TS=${ULT_TS:-0}
    AUTO="No"; for tmr in dnf-automatic.timer dnf-automatic-install.timer yum-cron; do systemctl is-enabled "$tmr" >/dev/null 2>&1 && AUTO="Sí ($tmr)"; done
fi
dato "Paquetes con actualización pendiente" "$N_UPG (de seguridad: $N_SEC)"
dato "Actualizaciones automáticas" "${AUTO:-n/d}"
if [ "$ULT_TS" -gt 0 ]; then
    D=$(dias_desde "$ULT_TS")
    dato "Última actualización de paquetes" "$(date -d "@$ULT_TS" +%Y-%m-%d) (hace $D días)"
    if [ "$D" -gt 90 ]; then hallazgo ALTO "Actualizaciones" "Sin actualizar desde hace $D días" "" "$ENS_PARCHES" "Aplicar las actualizaciones pendientes y establecer un ciclo de parcheo."
    elif [ "$D" -gt 45 ]; then hallazgo MEDIO "Actualizaciones" "Sin actualizar desde hace $D días" "" "$ENS_PARCHES" "Aplicar las actualizaciones del último mes."
    else ok "Paquetes actualizados recientemente (hace $D días)"; fi
fi
[ "$N_SEC" -gt 0 ] && hallazgo ALTO "Actualizaciones" "$N_SEC actualización(es) de seguridad pendiente(s)" "$(printf '%s\n' "$UPG" | grep -i security | cut -d/ -f1 | awk '{print $1}' | recortar 15)" "$ENS_PARCHES" "Aplicar las actualizaciones de seguridad."
[ "$N_SEC" -eq 0 ] && [ "$N_UPG" -gt 20 ] && hallazgo MEDIO "Actualizaciones" "$N_UPG paquetes con actualización pendiente" "" "$ENS_PARCHES" "Aplicar las actualizaciones pendientes."
[ "$AUTO" = "No" ] && hallazgo BAJO "Actualizaciones" "No hay actualizaciones automáticas de seguridad configuradas" "" "$ENS_PARCHES" "Configurar unattended-upgrades / dnf-automatic o asegurar un proceso de parcheo manual periódico."
REINICIO=0
[ -f /var/run/reboot-required ] && REINICIO=1
existe needs-restarting && { needs-restarting -r >/dev/null 2>&1 || REINICIO=1; }
[ $REINICIO -eq 1 ] && hallazgo BAJO "Actualizaciones" "Reinicio pendiente para aplicar actualizaciones (kernel o librerías)" "" "$ENS_PARCHES" "Programar un reinicio."

# =====================================================================================
#  2. COMPONENTES Y PROTOCOLOS HEREDADOS
# =====================================================================================
paso "Componentes y protocolos heredados"
titulo "2. COMPONENTES Y PROTOCOLOS HEREDADOS O INSEGUROS"
if [ "$PKG" = deb ]; then
    PAQS=$(dpkg-query -W -f='${binary:Package}\t${Version}\t${Section}\t${Status}\n' 2>/dev/null | awk -F'\t' '$4 ~ /installed$/ {sub(/:.*/,"",$1); print $1"\t"$2"\t"$3}')
elif [ "$PKG" = rpm ]; then
    PAQS=$(rpm -qa --qf '%{NAME}\t%{VERSION}-%{RELEASE}\t%{GROUP}\n' 2>/dev/null)
fi
paq_ver() { printf '%s\n' "$PAQS" | awk -F'\t' -v n="$1" '$1==n{print $2; exit}'; }
N_HERED=0
while IFS='~' read -r re sev desc; do
    hits=$(printf '%s\n' "$PAQS" | awk -F'\t' -v r="$re" '$1 ~ r {print $1" "$2}')
    if [ -n "$hits" ]; then
        while read -r h; do N_HERED=$((N_HERED+1)); hallazgo "$sev" "Componentes heredados" "Instalado: $h" "$desc" "$ENS_CONFIG" "Desinstalar si no es imprescindible."; done <<< "$hits"
    fi
done <<'EOF'
^(telnetd|telnet-server|inetutils-telnetd|telnetd-ssl)$~ALTO~Servidor Telnet: credenciales y sesión sin cifrar
^(rsh-server|rsh-redone-server|rlogin-server)$~ALTO~Servidor rsh/rlogin: sin cifrado ni autenticación robusta
^(tftpd|tftpd-hpa|atftpd|tftp-server)$~ALTO~Servidor TFTP: sin autenticación
^(nis|ypserv|ypbind)$~MEDIO~NIS: servicio de directorio heredado sin cifrado
^(talkd|talk-server|ntalk)$~MEDIO~Servidor talk heredado
^(xinetd|openbsd-inetd|inetutils-inetd)$~MEDIO~Superservidor inetd: suele activar servicios heredados
^(telnet|inetutils-telnet)$~BAJO~Cliente Telnet: envía credenciales sin cifrar
^(rsh-client|rsh|rsh-redone-client)$~BAJO~Cliente rsh: sin cifrado
^(tftp|tftp-hpa)$~BAJO~Cliente TFTP
^(python2|python2\.7|python|python-minimal)$~MEDIO~Python 2: sin soporte desde 2020-01-01
^(ftp|lftp)$~BAJO~Cliente FTP: credenciales sin cifrar
EOF
# Samba con SMBv1
if existe testparm; then
    testparm -s 2>/dev/null > "$TMPD/smb.conf"
    SMBVER=$(smbd -V 2>/dev/null | awk '{print $2}' | sed 's/-.*//')
    MINP=$(awk -F= 'tolower($1) ~ /^[[:space:]]*(server )?min protocol[[:space:]]*$/ {gsub(/ /,"",$2); print toupper($2)}' "$TMPD/smb.conf" | head -1)
    dato "Samba" "versión ${SMBVER:-n/d}, protocolo mínimo servidor: ${MINP:-por defecto}"
    if [[ "$MINP" =~ ^(NT1|LANMAN1|LANMAN2|CORE|COREPLUS)$ ]] || { [ -z "$MINP" ] && [ -n "$SMBVER" ] && ver_lt "$SMBVER" "4.11"; }; then
        N_HERED=$((N_HERED+1)); hallazgo ALTO "Componentes heredados" "Samba acepta SMB versión 1" "server min protocol = ${MINP:-por defecto en $SMBVER}" "$ENS_CONFIG" "Configurar 'server min protocol = SMB2_10' o superior."
    fi
fi
# SSH protocolo 1
if [ -r /etc/ssh/sshd_config ] && grep -qiE '^\s*Protocol\s+.*1' /etc/ssh/sshd_config; then N_HERED=$((N_HERED+1)); hallazgo ALTO "Componentes heredados" "SSH configurado con protocolo 1" "" "$ENS_CONFID" "Eliminar la directiva Protocol 1."; fi
# TLS antiguo en servidores web
TLSWEB=$( { grep -RhoiE '^\s*ssl_protocols[^;]*' /etc/nginx 2>/dev/null; grep -RhiE '^\s*SSLProtocol\s.*' /etc/apache2 /etc/httpd 2>/dev/null; } | grep -E '(^|[[:space:]+])(SSLv2|SSLv3|TLSv1|TLSv1\.1)([[:space:]]|;|$)' | sort -u | unir)
[ -n "$TLSWEB" ] && { N_HERED=$((N_HERED+1)); hallazgo MEDIO "Componentes heredados" "Servidor web con SSL/TLS 1.0/1.1 habilitado" "$TLSWEB" "$ENS_CONFID" "Permitir solo TLS 1.2 y 1.3."; }
[ "$N_HERED" -eq 0 ] && ok "No se han encontrado componentes ni protocolos heredados"

# =====================================================================================
#  3. HARDWARE Y RENDIMIENTO
# =====================================================================================
paso "Hardware, CPU, RAM, vídeo y discos"
titulo "3. HARDWARE Y RENDIMIENTO (CPU, RAM, VÍDEO, DISCOS)"
subtitulo "Procesador"
CPU_MODELO=$(awk -F: '/model name/{gsub(/^ +/,"",$2); print $2; exit}' /proc/cpuinfo)
[ -z "$CPU_MODELO" ] && CPU_MODELO=$(lscpu 2>/dev/null | awk -F: '/Model name/{gsub(/^ +/,"",$2); print $2; exit}')
dato "Modelo" "${CPU_MODELO:-n/d}"
dato "Núcleos lógicos" "$NPROC"
dato "Carga media (1/5/15 min)" "$(cut -d' ' -f1-3 /proc/loadavg)"
read -r _ a1 b1 c1 d1 e1 f1 g1 h1 _ < /proc/stat; sleep 1; read -r _ a2 b2 c2 d2 e2 f2 g2 h2 _ < /proc/stat
T=$(( (a2+b2+c2+d2+e2+f2+g2+h2) - (a1+b1+c1+d1+e1+f1+g1+h1) )); I=$(( (d2+e2) - (d1+e1) ))
CPU_USO=0; [ "$T" -gt 0 ] && CPU_USO=$(( 100 * (T - I) / T ))
dato "Uso de CPU actual" "$CPU_USO %"
if [ "$CPU_USO" -ge 90 ]; then hallazgo MEDIO "Rendimiento" "Uso de CPU muy alto ($CPU_USO %)" "" "$ENS_CAPAC" "Revisar los procesos que más consumen (apartado 4)."
elif [ "$CPU_USO" -ge 75 ]; then hallazgo BAJO "Rendimiento" "Uso de CPU alto ($CPU_USO %)" "" "$ENS_CAPAC" "Vigilar la tendencia de uso de CPU."; fi

subtitulo "Memoria RAM"
MEM_T=$(awk '/^MemTotal/{print $2}' /proc/meminfo); MEM_A=$(awk '/^MemAvailable/{print $2}' /proc/meminfo)
SW_T=$(awk '/^SwapTotal/{print $2}' /proc/meminfo); SW_F=$(awk '/^SwapFree/{print $2}' /proc/meminfo)
MEM_PCT=$(( 100 * (MEM_T - MEM_A) / MEM_T ))
gb() { awk -v k="$1" 'BEGIN{printf "%.1f GB", k/1048576}'; }
dato "RAM total" "$(gb "$MEM_T")"
dato "RAM en uso" "$(gb $((MEM_T - MEM_A)))  ($MEM_PCT %)"
dato "RAM disponible" "$(gb "$MEM_A")"
dato "Swap total / en uso" "$(gb "$SW_T") / $(gb $((SW_T - SW_F)))"
if [ "$MEM_PCT" -ge 90 ]; then hallazgo MEDIO "Rendimiento" "Uso de RAM muy alto ($MEM_PCT %)" "" "$ENS_CAPAC" "Revisar procesos con más consumo o ampliar memoria."
elif [ "$MEM_PCT" -ge 80 ]; then hallazgo BAJO "Rendimiento" "Uso de RAM alto ($MEM_PCT %)" "" "$ENS_CAPAC" "Vigilar la tendencia de uso de memoria."; fi

subtitulo "Tarjeta(s) de vídeo"
if existe lspci; then
    lspci 2>/dev/null | grep -Ei 'vga|3d controller|display' | sed 's/^[0-9a-f:.]* //' | bloque
else linea "   (lspci no disponible)"; fi
if existe nvidia-smi; then
    linea "   NVIDIA (nombre, memoria total, memoria en uso, uso GPU):"
    nvidia-smi --query-gpu=name,memory.total,memory.used,utilization.gpu --format=csv,noheader 2>/dev/null | bloque
fi
for c in /sys/class/drm/card[0-9]*/device; do
    [ -r "$c/mem_info_vram_total" ] || continue
    dato "Memoria de vídeo ($(basename "$(dirname "$c")"))" "total $(awk '{printf "%.1f GB", $1/1073741824}' "$c/mem_info_vram_total"), en uso $(awk '{printf "%.1f GB", $1/1073741824}' "$c/mem_info_vram_used" 2>/dev/null)"
done

subtitulo "Discos"
DF_EXCL="-x tmpfs -x devtmpfs -x squashfs -x overlay -x efivarfs -x 9p -x rootfs -x drvfs -x iso9660 -x udf"
{ printf 'Montaje\tSistema\tTamaño\tUsado\tLibre\tUso\n'
  df -hPT $DF_EXCL 2>/dev/null | tail -n +2 | awk '{print $7"\t"$2"\t"$3"\t"$4"\t"$5"\t"$6}'; } | tabla
SOLO_LECTURA=$(awk '$4 ~ /(^|,)ro(,|$)/ {print $2}' /proc/mounts 2>/dev/null)
while read -r pct mnt; do
    p=${pct%\%}; [[ "$p" =~ ^[0-9]+$ ]] || continue
    printf '%s\n' "$SOLO_LECTURA" | grep -qxF "$mnt" && continue   # imágenes de solo lectura (siempre "llenas")
    if [ "$p" -ge 90 ]; then hallazgo MEDIO "Rendimiento" "Sistema de archivos $mnt casi lleno ($pct)" "" "$ENS_CAPAC" "Liberar espacio o ampliar el volumen."
    elif [ "$p" -ge 80 ]; then hallazgo BAJO "Rendimiento" "Sistema de archivos $mnt con poco espacio ($pct)" "" "$ENS_CAPAC" "Vigilar el crecimiento del volumen."; fi
done < <(df -hP $DF_EXCL 2>/dev/null | tail -n +2 | awk '{print $5" "$6}')
if lsblk -rno TYPE 2>/dev/null | grep -q crypt; then dato "Cifrado de disco" "Sí (LUKS/dm-crypt)"
else
    dato "Cifrado de disco" "No detectado"
    if [ "$TIPO" = PC ]; then hallazgo MEDIO "Cifrado" "Los discos no están cifrados" "" "$ENS_PORTATIL" "Cifrar con LUKS los puestos de trabajo, especialmente portátiles."
    else hallazgo BAJO "Cifrado" "Los discos no están cifrados" "" "$ENS_CRIPTO" "Valorar el cifrado si el equipo no está en un CPD con control de acceso físico."; fi
fi

# =====================================================================================
#  4. PROCESOS
# =====================================================================================
paso "Procesos que más recursos consumen"
titulo "4. PROCESOS EN EJECUCIÓN (los que más consumen)"
foto_cpu() { for f in /proc/[0-9]*/stat; do read -r l < "$f" 2>/dev/null && printf '%s\n' "$l"; done | awk '{ i=index($0, ") "); r=substr($0, i+2); split(r, a, " "); print $1, a[12]+a[13] }'; }
foto_cpu > "$TMPD/s1"; sleep 1; foto_cpu > "$TMPD/s2"
TCK=$(getconf CLK_TCK 2>/dev/null || echo 100)
linea "   Procesos en ejecución: $(ls -d /proc/[0-9]* 2>/dev/null | wc -l)"
subtitulo "Top 10 por uso de CPU (medido durante 1 segundo)"
{ printf 'PID\tProceso\tCPU %%\tRAM MB\tUsuario\tEjecutable\n'
  awk 'NR==FNR{a[$1]=$2; next} ($1 in a){print $1, $2-a[$1]}' "$TMPD/s1" "$TMPD/s2" | sort -k2 -nr | head -10 |
  while read -r pid d; do
      [ -d "/proc/$pid" ] || continue
      pct=$(awk -v d="$d" -v t="$TCK" -v n="$NPROC" 'BEGIN{printf "%.1f", (d/t*100)/n}')
      rss=$(awk '/^VmRSS/{printf "%d", $2/1024}' "/proc/$pid/status" 2>/dev/null)
      printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$pid" "$(cat /proc/$pid/comm 2>/dev/null)" "$pct" "${rss:-0}" "$(ps -o user= -p "$pid" 2>/dev/null)" "$(readlink "/proc/$pid/exe" 2>/dev/null)"
  done; } | tabla
subtitulo "Top 10 por uso de memoria RAM"
{ printf 'PID\tProceso\tRAM MB\tMEM %%\tUsuario\tEjecutable\n'
  ps -eo pid=,rss=,%mem=,user=,comm= --sort=-rss 2>/dev/null | head -10 | while read -r pid rss pm usr cm; do
      printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$pid" "$cm" "$((rss/1024))" "$pm" "$usr" "$(readlink "/proc/$pid/exe" 2>/dev/null)"
  done; } | tabla
subtitulo "Procesos ejecutándose desde ubicaciones sospechosas"
N=0
for p in /proc/[0-9]*; do
    e=$(readlink "$p/exe" 2>/dev/null) || continue
    case "$e" in
        /tmp/*|/var/tmp/*|/dev/shm/*) N=$((N+1)); hallazgo ALTO "Procesos" "Proceso ejecutándose desde carpeta temporal: $(cat "$p/comm" 2>/dev/null) (PID ${p#/proc/})" "$e" "$ENS_MALWARE" "Investigar el origen: los programas legítimos no se ejecutan desde /tmp, /var/tmp o /dev/shm.";;
    esac
done
BORRADOS=$(for p in /proc/[0-9]*; do e=$(readlink "$p/exe" 2>/dev/null); case "$e" in *" (deleted)") echo "$(cat "$p/comm" 2>/dev/null)";; esac; done | sort -u | unir)
[ -n "$BORRADOS" ] && hallazgo BAJO "Procesos" "Procesos cuyo ejecutable ya no existe en disco" "$BORRADOS" "$ENS_PARCHES" "Normalmente son servicios actualizados sin reiniciar: reiniciarlos. Si no hubo actualización, investigar."
[ "$N" -eq 0 ] && ok "Ningún proceso se ejecuta desde carpetas temporales"
ZOMBIS=$(ps -eo stat= 2>/dev/null | grep -c '^Z')
[ "$ZOMBIS" -gt 5 ] && hallazgo INFO "Procesos" "Hay $ZOMBIS procesos zombi" "" "$ENS_CAPAC" "Revisar el proceso padre que no los recoge."

# =====================================================================================
#  5. PUERTOS
# =====================================================================================
paso "Puertos abiertos"
titulo "5. PUERTOS ABIERTOS (en escucha)"
puerto_info() {   # rellena P_D P_S P_R
    P_R=""
    case "$1" in
        20)  P_D="FTP (datos)"; P_S=ALTO; P_R=FTP;;
        21)  P_D="FTP (credenciales sin cifrar)"; P_S=ALTO; P_R=FTP;;
        23)  P_D="Telnet (todo sin cifrar)"; P_S=ALTO;;
        25)  P_D="SMTP"; P_S=MEDIO; P_R=CORREO;;
        53)  P_D="DNS"; P_S=BAJO; P_R="DNS,DC,VIRT";;
        69)  P_D="TFTP (sin autenticación)"; P_S=ALTO;;
        80)  P_D="HTTP sin cifrar"; P_S=MEDIO; P_R="WEB,APP,MONITOR";;
        110) P_D="POP3 sin cifrar"; P_S=MEDIO; P_R=CORREO;;
        111) P_D="RPCbind / portmapper"; P_S=MEDIO; P_R=ARCHIVOS;;
        137|138) P_D="NetBIOS"; P_S=BAJO; P_R="ARCHIVOS,DC";;
        139) P_D="NetBIOS sesión (SMB antiguo)"; P_S=MEDIO; P_R="ARCHIVOS,DC";;
        143) P_D="IMAP sin cifrar"; P_S=MEDIO; P_R=CORREO;;
        161) P_D="SNMP"; P_S=MEDIO; P_R=MONITOR;;
        389) P_D="LDAP sin cifrar"; P_S=MEDIO; P_R=DC;;
        445) P_D="SMB (compartición de archivos)"; P_S=MEDIO; P_R="ARCHIVOS,DC,BACKUP";;
        512|513|514) P_D="r-services / rsh (sin cifrar)"; P_S=ALTO;;
        631) P_D="CUPS (impresión)"; P_S=BAJO; P_R=IMPRESION;;
        873) P_D="rsync"; P_S=MEDIO; P_R=BACKUP;;
        1433) P_D="SQL Server"; P_S=MEDIO; P_R=BD;;
        1521) P_D="Oracle"; P_S=MEDIO; P_R=BD;;
        2049) P_D="NFS"; P_S=MEDIO; P_R=ARCHIVOS;;
        2375) P_D="API Docker sin TLS"; P_S=ALTO;;
        3306) P_D="MySQL / MariaDB"; P_S=MEDIO; P_R=BD;;
        3389) P_D="Escritorio remoto (xrdp)"; P_S=MEDIO; P_R=RDS;;
        5353) P_D="mDNS / Avahi"; P_S=BAJO;;
        5432) P_D="PostgreSQL"; P_S=MEDIO; P_R=BD;;
        5800|5900|5901|5902) P_D="VNC"; P_S=ALTO; P_R=RDS;;
        6379) P_D="Redis (suele no tener contraseña)"; P_S=ALTO; P_R=BD;;
        8080) P_D="HTTP alternativo / proxy"; P_S=BAJO; P_R="WEB,VPN,APP";;
        9200) P_D="Elasticsearch"; P_S=ALTO; P_R="BD,MONITOR";;
        11211) P_D="Memcached"; P_S=ALTO;;
        27017) P_D="MongoDB"; P_S=ALTO; P_R=BD;;
        *) return 1;;
    esac
    return 0
}
{ printf 'Proto\tPuerto\tExposición\tPID\tProceso\n'
  printf '%s\n' "$PUERTOS" | awk -F'\t' 'NF>=5{
      key=$1 FS $3 FS $4 FS $5
      loc=($2 ~ /^(127\.|\[::1\]|::1)/ || $2 ~ /%lo$/) ? "L" : "R"
      if (!(key in e) || loc=="R") e[key]=(loc=="R" ? ($2 ~ /^(0\.0\.0\.0|\*|\[::\]|::)$/ ? "TODAS las interfaces" : "IP " $2) : "Solo local")
    } END{for(k in e){split(k,a,FS); print a[1]"\t"a[2]"\t"e[k]"\t"a[3]"\t"a[4]}}' | sort -t$'\t' -k1,1 -k2,2n; } | tabla
subtitulo "Valoración de puertos"
N=0; OTROS=""
for p in $(printf '%s\n' "$PUERTOS" | awk -F'\t' '{print $3}' | sort -nu); do
    puerto_expuesto "$p" || continue
    proc=$(printf '%s\n' "$PUERTOS" | awk -F'\t' -v p="$p" '$3==p{print $5}' | sort -u | unir)
    if puerto_info "$p"; then
        if [ -n "$P_R" ] && tiene_rol "$P_R"; then ok "Puerto $p ($P_D) esperado por la función declarada"; continue; fi
        [ "$p" = 3389 ] && [ $ES_SRV -eq 1 ] && P_S=MEDIO
        N=$((N+1)); hallazgo "$P_S" "Puertos" "Puerto $p abierto a la red: $P_D" "proceso $proc" "$ENS_PERIM" "Cerrar el puerto o limitarlo en el firewall a los orígenes necesarios si no corresponde a la función del equipo."
    elif [ "$p" != 22 ]; then OTROS="$OTROS $p($proc)"; fi
done
[ "$N" -eq 0 ] && ok "No hay puertos de riesgo expuestos fuera de las funciones declaradas"
[ -n "$OTROS" ] && hallazgo INFO "Puertos" "Otros puertos expuestos a revisar" "$(echo $OTROS | sed 's/ /, /g')" "$ENS_PERIM" "Confirmar que cada puerto corresponde a un servicio necesario."

# =====================================================================================
#  6. SERVICIOS
# =====================================================================================
paso "Servicios"
titulo "6. SERVICIOS"
if existe systemctl; then
    SVC_RUN=$(systemctl list-units --type=service --state=running --no-legend --plain 2>/dev/null | awk '{d=""; for(i=5;i<=NF;i++) d=d (i>5?" ":"") $i; print $1"\t"d}')
    SVC_EN=$(systemctl list-unit-files --type=service --state=enabled --no-legend 2>/dev/null | awk '{print $1}')
    SVC_FAIL=$(systemctl list-units --state=failed --no-legend --plain 2>/dev/null | awk '{print $1}')
    SOCK_RUN=$(systemctl list-units --type=socket --state=active --no-legend --plain 2>/dev/null | awk '{print $1}')
else
    SVC_RUN=$(service --status-all 2>/dev/null | awk '/\[ \+ \]/{print $4"\t-"}'); SVC_EN=""; SVC_FAIL=""; SOCK_RUN=""
fi
dato "Servicios en ejecución" "$(printf '%s' "$SVC_RUN" | grep -c .)"
dato "Servicios habilitados al arranque" "$(printf '%s' "$SVC_EN" | grep -c .)"
dato "Unidades con fallo" "$(printf '%s' "$SVC_FAIL" | grep -c .)"
[ -n "$SVC_FAIL" ] && hallazgo BAJO "Servicios" "Unidades de systemd en estado de fallo" "$(printf '%s\n' "$SVC_FAIL" | unir)" "$ENS_CONFIG" "Revisar con 'systemctl status' y corregir o deshabilitar."

ACTIVOS=$(printf '%s\n' "$SVC_RUN" | cut -f1; printf '%s\n' "$SOCK_RUN")
subtitulo "Servicios de riesgo o que no corresponden con la función declarada"
N=0
while IFS='~' read -r re sev roles desc; do
    [ -z "$re" ] && continue
    hits=$(printf '%s\n' "$ACTIVOS" | grep -E "$re" | unir)
    [ -z "$hits" ] && continue
    if [ -n "$roles" ] && tiene_rol "$roles"; then ok "$hits: $desc (esperado por la función declarada)"; continue; fi
    [ -n "$roles" ] && [ $ES_SRV -eq 0 ] && [ "$sev" = MEDIO ] && sev=ALTO
    N=$((N+1)); hallazgo "$sev" "Servicios" "Servicio activo: $hits" "$desc$([ -n "$roles" ] && echo ' (no se ha declarado esa función)')" "$ENS_CONFIG" "Detener y deshabilitar el servicio si no es necesario; si lo es, actualizar el inventario del equipo."
done <<'EOF'
^(telnet|telnetd|inetutils-telnetd)[@.]~ALTO~~Servidor Telnet
^(rsh|rlogin|rexec)[@.]~ALTO~~Servicios r (rsh/rlogin/rexec)
^(tftp|tftpd-hpa|atftpd)[@.]~ALTO~~Servidor TFTP
^(xinetd|inetd|openbsd-inetd)\.~MEDIO~~Superservidor inetd
^(ypserv|ypbind)\.~MEDIO~~NIS
^(vsftpd|proftpd|pure-ftpd)\.~ALTO~FTP~Servidor FTP
^(apache2|httpd|nginx|lighttpd|caddy|tomcat[0-9]*)\.~MEDIO~WEB,APP,MONITOR~Servidor web
^(mysql|mysqld|mariadb|postgresql.*|mongod|redis|redis-server)\.~MEDIO~BD,APP,MONITOR~Base de datos
^(named|bind9|unbound|pdns)\.~MEDIO~DNS,DC~Servidor DNS
^(isc-dhcp-server|dhcpd|kea-dhcp4-server|kea-dhcp4)\.~MEDIO~DHCP~Servidor DHCP
^(smbd|nmbd|samba|samba-ad-dc)\.~MEDIO~ARCHIVOS,DC,BACKUP~Samba (compartición de archivos)
^(nfs-server|nfs-kernel-server)\.~MEDIO~ARCHIVOS,BACKUP~Servidor NFS
^rpcbind\.~MEDIO~ARCHIVOS,BACKUP~RPCbind (necesario solo para NFS)
^(slapd|dirsrv@.*|krb5kdc)\.~MEDIO~DC~Directorio LDAP / Kerberos
^(dovecot|exim4|sendmail)\.~MEDIO~CORREO~Servicio de correo
^squid\.~MEDIO~VPN~Proxy Squid
^(openvpn.*|strongswan.*|ipsec|wg-quick@.*)\.~BAJO~VPN~VPN
^(xrdp|vncserver@.*|x11vnc|x2goserver)\.~MEDIO~RDS~Escritorio remoto gráfico
^(libvirtd|virtqemud|pve-cluster|pveproxy)\.~BAJO~VIRT~Hipervisor
^(zabbix-server|nagios.*|icinga2|prometheus|grafana-server)\.~BAJO~MONITOR~Plataforma de monitorización
^snmpd\.~BAJO~MONITOR~Agente SNMP (verificar comunidad y versión)
^(avahi-daemon)\.~BAJO~~Avahi / mDNS (descubrimiento de red)
^(cups|cups-browsed)\.~BAJO~IMPRESION~Sistema de impresión CUPS
^(bluetooth)\.~BAJO~~Bluetooth
^(ModemManager)\.~BAJO~~Gestión de módems
EOF
# En PC los servicios de escritorio (cups, avahi, bluetooth) son normales: se rebajan a INFO
if [ $ES_SRV -eq 0 ]; then
    awk -F'\037' 'BEGIN{OFS="\037"} $2=="Servicios" && $3 ~ /(cups|avahi|bluetooth|ModemManager)/ {$1="INFO"} {print}' "$FIND" > "$TMPD/f2" && mv "$TMPD/f2" "$FIND"
fi
# Postfix: solo es relevante si escucha en red
if printf '%s\n' "$ACTIVOS" | grep -q '^postfix'; then
    if puerto_expuesto 25 && ! tiene_rol CORREO; then N=$((N+1)); hallazgo MEDIO "Servicios" "Postfix escucha en red (puerto 25) sin estar declarado como servidor de correo" "" "$ENS_CONFIG" "Configurar inet_interfaces = loopback-only si solo envía correo local."; fi
fi
[ "$N" -eq 0 ] && ok "No hay servicios de riesgo ni fuera de la función declarada"

# SNMP con comunidades por defecto
if [ -r /etc/snmp/snmpd.conf ] && grep -qE '^\s*(rocommunity|rwcommunity|com2sec).*\b(public|private)\b' /etc/snmp/snmpd.conf; then
    hallazgo ALTO "Servicios" "SNMP con comunidad por defecto (public/private)" "/etc/snmp/snmpd.conf" "$ENS_AUTENT" "Cambiar la comunidad o migrar a SNMPv3 con autenticación y cifrado."
fi

subtitulo "Versiones de componentes clave (comprobación offline)"
linea "   Nota: las distribuciones corrigen vulnerabilidades sin cambiar la versión (backport); un aviso aquí"
linea "   significa 'verificar', no necesariamente 'vulnerable'."
v_ssh=$(ssh -V 2>&1 | grep -oE 'OpenSSH_[0-9]+\.[0-9]+(p[0-9]+)?' | head -1 | sed 's/OpenSSH_//')
v_ssl=$(openssl version 2>/dev/null | awk '{print $2}')
v_sudo=$(sudo -V 2>/dev/null | awk '/^Sudo version/{print $3}')
v_bash=$(bash --version 2>/dev/null | head -1 | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1)
v_php=$(php -v 2>/dev/null | head -1 | awk '{print $2}')
v_apache=$( (apache2 -v 2>/dev/null || httpd -v 2>/dev/null) | grep -oE 'Apache/[0-9.]+' | cut -d/ -f2)
v_nginx=$(nginx -v 2>&1 | grep -oE 'nginx/[0-9.]+' | cut -d/ -f2)
v_mysql=$(mysql --version 2>/dev/null | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1)
v_pg=$(psql --version 2>/dev/null | grep -oE '[0-9]+(\.[0-9]+)?' | head -1)
v_py3=$(python3 --version 2>/dev/null | awk '{print $2}')
v_java=$(java -version 2>&1 | head -1 | grep -oE '"[^"]+"' | tr -d '"')
v_docker=$(docker --version 2>/dev/null | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1)
v_samba=$(smbd -V 2>/dev/null | awk '{print $2}')
{ printf 'Componente\tVersión\n'
  for par in "OpenSSH:$v_ssh" "OpenSSL:$v_ssl" "sudo:$v_sudo" "bash:$v_bash" "Kernel:$(uname -r)" "PHP:$v_php" "Apache:$v_apache" "Nginx:$v_nginx" "MySQL/MariaDB:$v_mysql" "PostgreSQL:$v_pg" "Python 3:$v_py3" "Java:$v_java" "Docker:$v_docker" "Samba:$v_samba"; do
      [ -n "${par#*:}" ] && printf '%s\t%s\n' "${par%%:*}" "${par#*:}"
  done; } | tabla
# ¿La distribución ha publicado el parche? Se busca el CVE en el changelog del paquete instalado (solo lectura)
parcheado() {   # paquete CVE
    local pk="$1" cve="$2" f
    if [ "$PKG" = deb ]; then
        for f in /usr/share/doc/"$pk"/changelog.Debian.gz /usr/share/doc/"$pk"/changelog.gz; do
            [ -r "$f" ] && zgrep -q "$cve" "$f" 2>/dev/null && return 0
        done
    elif [ "$PKG" = rpm ]; then
        rpm -q --changelog "$pk" 2>/dev/null | grep -q "$cve" && return 0
    fi
    return 1
}
aviso_cve() {   # sev paquete CVE título recomendación
    if parcheado "$2" "$3"; then ok "$4: la distribución ya incluye el parche de $3"
    else hallazgo "$1" "Software" "$4" "no consta el parche de $3 en el changelog del paquete" "$ENS_PARCHES" "$5"; fi
}
PK_SSHD=openssh-server; [ "$PKG" = rpm ] && PK_SSHD=openssh
if [ -n "$v_ssh" ]; then
    vs=$(echo "$v_ssh" | sed 's/p/./')
    if ver_lt "$vs" "7.4"; then hallazgo ALTO "Software" "OpenSSH $v_ssh muy antiguo" "múltiples vulnerabilidades conocidas" "$ENS_PARCHES" "Actualizar OpenSSH."
    elif existe sshd && ! ver_lt "$vs" "8.5" && ver_lt "$vs" "9.8"; then
        aviso_cve MEDIO "$PK_SSHD" CVE-2024-6387 "Servidor OpenSSH $v_ssh en el rango de CVE-2024-6387 (regreSSHion)" "Actualizar el paquete de OpenSSH de la distribución."; fi
fi
if [ -n "$v_sudo" ]; then
    if ver_lt "$v_sudo" "1.9.5p2"; then aviso_cve ALTO sudo CVE-2021-3156 "sudo $v_sudo en el rango de CVE-2021-3156 (Baron Samedit)" "Actualizar sudo."
    elif ! ver_lt "$v_sudo" "1.9.14" && ver_lt "$v_sudo" "1.9.17p1"; then aviso_cve ALTO sudo CVE-2025-32463 "sudo $v_sudo en el rango de CVE-2025-32463 (escalada con --chroot)" "Actualizar sudo a la versión parcheada de la distribución (o 1.9.17p1)."; fi
fi
[ -n "$v_ssl" ] && ver_lt "$v_ssl" "3.0" && hallazgo MEDIO "Software" "OpenSSL $v_ssl (rama 1.x sin soporte del proyecto)" "salvo soporte de la distribución" "$ENS_PARCHES" "Actualizar a una versión de la distribución con OpenSSL 3."
[ -n "$v_php" ] && ver_lt "$v_php" "8.2" && hallazgo ALTO "Software" "PHP $v_php sin soporte del proyecto (anterior a 8.2)" "salvo soporte de la distribución" "$ENS_PARCHES" "Migrar a PHP 8.2 o superior."
[ -n "$v_apache" ] && ver_lt "$v_apache" "2.4" && hallazgo ALTO "Software" "Apache $v_apache sin soporte" "" "$ENS_PARCHES" "Actualizar a Apache 2.4."
[ -n "$v_bash" ] && ver_lt "$v_bash" "4.3" && hallazgo ALTO "Software" "bash $v_bash (posible Shellshock)" "" "$ENS_PARCHES" "Actualizar bash."
if [ -n "$v_java" ] && echo "$v_java" | grep -qE '^1\.[67]\.'; then hallazgo ALTO "Software" "Java $v_java sin soporte" "" "$ENS_PARCHES" "Migrar a una versión LTS actual de Java."; fi

subtitulo "Servicios en ejecución (listado completo en el anexo A)"
linea "   Ver ANEXO A al final del informe."

# =====================================================================================
#  7. SOFTWARE INSTALADO
# =====================================================================================
paso "Software instalado y aplicaciones fuera de uso profesional"
titulo "7. SOFTWARE INSTALADO"
FLAT=""; SNAPS=""
existe flatpak && FLAT=$(flatpak list --app --columns=application,version 2>/dev/null)
existe snap && SNAPS=$(snap list 2>/dev/null | tail -n +2 | awk '{print $1"\t"$2}')
dato "Paquetes del sistema" "$(printf '%s' "$PAQS" | grep -c .)"
dato "Aplicaciones Flatpak" "$(printf '%s' "$FLAT" | grep -c .)"
dato "Paquetes Snap" "$(printf '%s' "$SNAPS" | grep -c .)"

subtitulo "Aplicaciones que no corresponden a un uso profesional (ocio, streaming, juegos, noticias)"
RE_OCIO='^(steam|steam-installer|steam-launcher|steamcmd|spotify|spotify-client|discord|minecraft-launcher|lutris|heroic|heroic-games-launcher|retroarch|playonlinux|supertux.*|supertuxkart|0ad|aisleriot|gnome-mines|gnome-sudoku|gnome-chess|gnome-mahjongg|gnome-nibbles|gnome-robots|gnome-tetravex|gnome-klotski|gnome-taquin|gnome-2048|gnome-games|kpat|kmines|kmahjongg|ksudoku|frozen-bubble|wesnoth|stremio|kodi|popcorn-time|plexmediaserver|jellyfin.*|emby-server|deezer.*|tidal.*|netflix.*|disney.*|tiktok.*|twitch.*|gnome-news|newsboat|liferea|akregator|newsflash|transmission-.*|qbittorrent.*|deluge.*|ktorrent|amule.*|frostwire|minetest|openttd|freeciv.*|xonotic|warzone2100|hedgewars|pingus|neverball|tuxracer|extremetuxracer)$'
RE_OCIO_ID='(Steam|spotify|discord|netflix|disney|tiktok|twitch|deezer|tidal|mojang|minecraft|libretro|lutris|heroic|stremio|kodi|tv\.plex|jellyfin|news|torrent|games?\.|Game)'
N=0
SEV_OCIO=MEDIO; [ $ES_SRV -eq 1 ] && SEV_OCIO=ALTO
while IFS=$'\t' read -r n v s; do
    [ -z "$n" ] && continue
    if [[ "$n" =~ $RE_OCIO ]] || { [[ "$s" == games || "$s" == */games ]] && [[ ! "$n" =~ ^lib ]] && [[ ! "$n" =~ -(data|common)$ ]]; }; then
        N=$((N+1)); hallazgo "$SEV_OCIO" "Aplicaciones no profesionales" "$n $v" "aplicación de ocio / entretenimiento / noticias" "$ENS_CONFIG" "Desinstalar: no corresponde con la función del equipo (principio de mínima funcionalidad)."
    fi
done <<< "$PAQS"
while IFS=$'\t' read -r n v; do
    [ -z "$n" ] && continue
    if [[ "$n" =~ $RE_OCIO_ID ]] || [[ "$n" =~ $RE_OCIO ]]; then N=$((N+1)); hallazgo "$SEV_OCIO" "Aplicaciones no profesionales" "$n $v (Flatpak/Snap)" "aplicación de ocio / entretenimiento / noticias" "$ENS_CONFIG" "Desinstalar: no corresponde con la función del equipo."; fi
done <<< "$(printf '%s\n%s\n' "$FLAT" "$SNAPS")"
[ "$N" -eq 0 ] && ok "No se han encontrado aplicaciones de ocio, streaming, juegos o noticias"

subtitulo "Entorno gráfico y herramientas de acceso remoto"
GUI=$(printf '%s\n' "$PAQS" | awk -F'\t' '$1 ~ /^(gnome-shell|plasma-desktop|plasma-workspace|xfce4-session|cinnamon|mate-session-manager|lxqt-session|xserver-xorg-core|xorg-x11-server-Xorg)$/ {print $1}' | unir)
dato "Entorno gráfico instalado" "${GUI:-No}"
dato "Arranque por defecto" "$(systemctl get-default 2>/dev/null)"
if [ $ES_SRV -eq 1 ] && [ -n "$GUI" ]; then hallazgo MEDIO "Software" "Entorno gráfico instalado en un servidor" "$GUI" "$ENS_CONFIG" "Retirar el entorno gráfico: amplía la superficie de ataque y consume recursos."; fi
REM=$( { printf '%s\n' "$PAQS" | awk -F'\t' '$1 ~ /^(teamviewer.*|anydesk|rustdesk|x11vnc|tigervnc.*server.*|tightvncserver|realvnc.*|xrdp|nomachine|dwagent|splashtop.*)$/ {print $1" "$2}'; printf '%s\n%s\n' "$FLAT" "$SNAPS" | grep -iE 'anydesk|teamviewer|rustdesk|remmina-server' | cut -f1; } | unir)
if [ -n "$REM" ]; then hallazgo "$([ $ES_SRV -eq 1 ] && echo MEDIO || echo BAJO)" "Acceso remoto" "Herramientas de control remoto instaladas" "$REM" "$ENS_PERIM" "Confirmar que están autorizadas, con doble factor y registro; si no, desinstalar."; else ok "No hay herramientas de control remoto de terceros"; fi
HACK=$(printf '%s\n' "$PAQS" | awk -F'\t' '$1 ~ /^(nmap|masscan|hydra|john|hashcat|aircrack-ng|ettercap.*|metasploit.*|sqlmap|nikto|netcat-traditional|ncat|responder|bettercap)$/ {print $1}' | unir)
[ -n "$HACK" ] && hallazgo BAJO "Software" "Herramientas de auditoría/ataque instaladas" "$HACK" "$ENS_CONFIG" "Retirarlas si el equipo no se usa para auditorías autorizadas."

# =====================================================================================
#  8. USUARIOS Y PRIVILEGIOS
# =====================================================================================
paso "Usuarios y privilegios"
titulo "8. USUARIOS Y PRIVILEGIOS"
GRUPOS_PRIV="root sudo wheel admin adm docker lxd libvirt disk shadow"
miembros_grupo() {   # miembros explícitos + usuarios con ese grupo primario
    local g="$1" gid lst
    gid=$(getent group "$g" | cut -d: -f3); [ -z "$gid" ] && return
    lst=$(getent group "$g" | cut -d: -f4 | tr ',' '\n')
    { printf '%s\n' "$lst"; awk -F: -v g="$gid" '$4==g{print $1}' /etc/passwd; } | grep -v '^$' | sort -u
}
SUDOERS_TXT=$(grep -hEv '^\s*(#|$|Defaults)' /etc/sudoers /etc/sudoers.d/* 2>/dev/null)
ultimo_acceso() {   # devuelve "Mon DD AAAA HH:MM:SS" (formato que entiende date -d) o "nunca"
    local u="$1" l="" r=""
    if existe lastlog; then l=$(lastlog -u "$u" 2>/dev/null | tail -1)
    elif existe lastlog2; then l=$(lastlog2 -u "$u" 2>/dev/null | tail -1); fi
    case "$l" in *Never*|*"**"*) echo "nunca"; return;; esac
    r=$(printf '%s' "$l" | grep -oE '[A-Z][a-z]{2} [A-Z][a-z]{2} +[0-9]+ [0-9:]+ [+-][0-9]{4} [0-9]{4}' | awk '{print $2" "$3" "$6" "$4}')
    [ -z "$r" ] && r=$(last -1 -F "$u" 2>/dev/null | head -1 | grep -oE '[A-Z][a-z]{2} [A-Z][a-z]{2} +[0-9]+ [0-9:]+ [0-9]{4}' | head -1 | awk '{print $2" "$3" "$5" "$4}')
    echo "${r:-nunca}"
}
ultimo_ts() { local x; x=$(ultimo_acceso "$1"); [ "$x" = "nunca" ] && { echo 0; return; }; date -d "$x" +%s 2>/dev/null || echo 0; }

UID0=$(awk -F: '$3==0 && $1!="root"{print $1}' /etc/passwd | unir)
[ -n "$UID0" ] && hallazgo ALTO "Usuarios" "Cuentas con UID 0 (equivalentes a root) además de root" "$UID0" "$ENS_IDENT" "Eliminar o cambiar el UID de esas cuentas."

subtitulo "Cuentas con acceso interactivo (shell)"
{ printf 'Usuario\tUID\tAdmin (sudo)\tGrupos con privilegios\tContraseña\tCambiada\tCaduca (días)\tÚltimo acceso\tShell\n'
  awk -F: '$7 !~ /(nologin|false|sync|shutdown|halt)$/ {print $1":"$3":"$7}' /etc/passwd | while IFS=: read -r u uid sh; do
      gp=""; for g in $GRUPOS_PRIV; do miembros_grupo "$g" | grep -qx "$u" && gp="$gp${gp:+,}$g"; done
      adm="No"; { [[ ",$gp," == *",sudo,"* ]] || [[ ",$gp," == *",wheel,"* ]] || [[ ",$gp," == *",admin,"* ]] || printf '%s\n' "$SUDOERS_TXT" | grep -qE "^\s*$u\s"; } && adm="Sí"
      [ "$uid" = 0 ] && adm="root"
      sh_line=$(getent shadow "$u" 2>/dev/null)
      pw=$(echo "$sh_line" | cut -d: -f2); chg=$(echo "$sh_line" | cut -d: -f3); mx=$(echo "$sh_line" | cut -d: -f5)
      if [ -z "$sh_line" ]; then est="n/d"; elif [ -z "$pw" ]; then est="VACÍA"; elif [[ "$pw" == \!* ]] || [[ "$pw" == \** ]]; then est="bloqueada"; else est="establecida"; fi
      [ -n "$chg" ] && [ "$chg" -gt 0 ] 2>/dev/null && chg=$(date -d "@$((chg*86400))" +%Y-%m-%d) || chg="-"
      { [ -z "$mx" ] || [ "$mx" = 99999 ]; } && mx="nunca"
      printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$u" "$uid" "$adm" "${gp:--}" "$est" "$chg" "$mx" "$(ultimo_acceso "$u")" "$sh"
  done; } > "$TMPD/usuarios"
tabla < "$TMPD/usuarios"

subtitulo "Miembros de grupos con privilegios"
for g in $GRUPOS_PRIV; do
    m=$(miembros_grupo "$g" | unir)
    [ -n "$m" ] && linea "   $g: $m"
done
subtitulo "Reglas sudo"
if [ -n "$SUDOERS_TXT" ]; then printf '%s\n' "$SUDOERS_TXT" | bloque; else linea "   (no se pudo leer /etc/sudoers)"; fi

subtitulo "Valoración de cuentas"
N_ANT=$(wc -l < "$FIND")
VACIAS=$(awk -F'\t' 'NR>1 && $5=="VACÍA"{print $1}' "$TMPD/usuarios" | unir)
[ -n "$VACIAS" ] && hallazgo ALTO "Usuarios" "Cuentas con contraseña VACÍA" "$VACIAS" "$ENS_AUTENT" "Asignar contraseña o bloquear la cuenta."
VACIAS_ALL=$(getent shadow 2>/dev/null | awk -F: '$2==""{print $1}' | unir)
[ -n "$VACIAS_ALL" ] && [ "$VACIAS_ALL" != "$VACIAS" ] && hallazgo ALTO "Usuarios" "Cuentas de sistema con contraseña vacía" "$VACIAS_ALL" "$ENS_AUTENT" "Bloquear esas cuentas (passwd -l)."
NOCAD=$(awk -F'\t' 'NR>1 && $2>=1000 && $5=="establecida" && $7=="nunca"{print $1}' "$TMPD/usuarios" | unir)
[ -n "$NOCAD" ] && hallazgo MEDIO "Usuarios" "Usuarios cuya contraseña nunca caduca" "$NOCAD" "$ENS_AUTENT" "Aplicar caducidad (chage -M) o usar autenticación por clave con doble factor."
SUDOS=$(awk -F'\t' 'NR>1 && $3=="Sí"{print $1}' "$TMPD/usuarios")
NSUDO=$(printf '%s' "$SUDOS" | grep -c .)
[ "$NSUDO" -gt 3 ] && hallazgo MEDIO "Usuarios" "Muchos usuarios con privilegios de administración ($NSUDO)" "$(printf '%s\n' "$SUDOS" | unir)" "$ENS_SEGREG" "Reducir los administradores al mínimo imprescindible."
NOPW=$(printf '%s\n' "$SUDOERS_TXT" | grep -E 'NOPASSWD' | unir)
[ -n "$NOPW" ] && hallazgo MEDIO "Usuarios" "Reglas sudo sin contraseña (NOPASSWD)" "$NOPW" "$ENS_AUTENT" "Limitar NOPASSWD a comandos concretos de cuentas de servicio."
DOCKG=$(miembros_grupo docker | unir)
[ -n "$DOCKG" ] && hallazgo MEDIO "Usuarios" "Usuarios en el grupo docker (equivale a root)" "$DOCKG" "$ENS_DERECHOS" "Limitar el grupo docker a administradores o usar Docker sin root."
SISSH=$(awk -F: '$3>0 && $3<1000 && $7 !~ /(nologin|false|sync|shutdown|halt)$/ {print $1}' /etc/passwd | unir)
[ -n "$SISSH" ] && hallazgo BAJO "Usuarios" "Cuentas de sistema (UID<1000) con shell interactiva" "$SISSH" "$ENS_IDENT" "Asignar /usr/sbin/nologin a las cuentas de sistema que no necesitan iniciar sesión."
INACT=""
while IFS=$'\t' read -r u uid _ _ est _ _ _ _; do
    [ "$uid" -ge 1000 ] 2>/dev/null || continue; [ "$est" = establecida ] || continue
    t=$(ultimo_ts "$u"); if [ "$t" -eq 0 ] || [ $(( (HOY_TS - t) / 86400 )) -gt 90 ]; then INACT="$INACT $u"; fi
done < <(tail -n +2 "$TMPD/usuarios")
[ -n "$INACT" ] && hallazgo BAJO "Usuarios" "Usuarios sin acceso en 90 días (o nunca)" "$(echo $INACT | sed 's/ /, /g')" "$ENS_DERECHOS" "Bloquear las cuentas que no se usan."
PERM_SH=$(stat -c %a /etc/shadow 2>/dev/null)
[ -n "$PERM_SH" ] && [ "${PERM_SH: -1}" != 0 ] && hallazgo ALTO "Usuarios" "/etc/shadow es legible por cualquier usuario" "permisos $PERM_SH" "$ENS_AUTENT" "Corregir permisos (640 root:shadow o 000)."
PERM_PW=$(stat -c %a /etc/passwd 2>/dev/null)
[ -n "$PERM_PW" ] && [ $(( 0$PERM_PW & 2 )) -ne 0 ] && hallazgo ALTO "Usuarios" "/etc/passwd es modificable por cualquier usuario" "permisos $PERM_PW" "$ENS_AUTENT" "Corregir permisos (644)."
[ "$(wc -l < "$FIND")" -eq "$N_ANT" ] && ok "No se han encontrado problemas en las cuentas de usuario"

subtitulo "Directivas de contraseña"
PMAX=$(awk '/^\s*PASS_MAX_DAYS/{print $2}' /etc/login.defs 2>/dev/null)
PMIN=$(awk '/^\s*PASS_MIN_LEN/{print $2}' /etc/login.defs 2>/dev/null)
MINLEN=$(grep -hE '^\s*minlen' /etc/security/pwquality.conf /etc/security/pwquality.conf.d/*.conf 2>/dev/null | tail -1 | awk -F= '{gsub(/ /,"",$2); print $2}')
[ -z "$MINLEN" ] && MINLEN=$(grep -hoE 'pam_(pwquality|cracklib)\.so.*minlen=[0-9]+' /etc/pam.d/* 2>/dev/null | grep -oE 'minlen=[0-9]+' | cut -d= -f2 | head -1)
BLOQ=$(grep -lE 'pam_faillock|pam_tally2' /etc/pam.d/* 2>/dev/null | head -1)
dato "Caducidad máxima (login.defs)" "${PMAX:-n/d}"
dato "Longitud mínima (pwquality)" "${MINLEN:-sin definir} ${PMIN:+(login.defs: $PMIN)}"
dato "Bloqueo tras intentos fallidos" "$([ -n "$BLOQ" ] && echo "Sí ($(basename "$BLOQ"))" || echo No)"
{ [ -z "$PMAX" ] || [ "$PMAX" -gt 365 ]; } 2>/dev/null && hallazgo BAJO "Contraseñas" "Las contraseñas nuevas no caducan (PASS_MAX_DAYS ${PMAX:-sin definir})" "" "$ENS_AUTENT" "Definir PASS_MAX_DAYS (p. ej. 365) o usar autenticación fuerte."
if [ -z "$MINLEN" ]; then hallazgo MEDIO "Contraseñas" "No hay longitud mínima de contraseña definida (pwquality)" "" "$ENS_AUTENT" "Configurar minlen = 12 en /etc/security/pwquality.conf."
elif [ "$MINLEN" -lt 8 ]; then hallazgo ALTO "Contraseñas" "Longitud mínima de contraseña insuficiente ($MINLEN)" "" "$ENS_AUTENT" "Configurar minlen = 12."
elif [ "$MINLEN" -lt 12 ]; then hallazgo BAJO "Contraseñas" "Longitud mínima de contraseña mejorable ($MINLEN)" "" "$ENS_AUTENT" "Valorar minlen = 12."; fi
[ -z "$BLOQ" ] && hallazgo MEDIO "Contraseñas" "No hay bloqueo de cuenta tras intentos fallidos" "" "$ENS_AUTENT" "Configurar pam_faillock (deny=5, unlock_time=900)."

subtitulo "Sesiones iniciadas ahora"
W=$(who 2>/dev/null); if [ -n "$W" ]; then printf '%s\n' "$W" | bloque; else linea "   (ninguna)"; fi

# =====================================================================================
#  9. CONFIGURACIÓN DE SEGURIDAD
# =====================================================================================
paso "Configuración de seguridad"
titulo "9. CONFIGURACIÓN DE SEGURIDAD"

subtitulo "SSH"
if existe sshd; then
    sshd -T 2>/dev/null > "$TMPD/sshd" || sshd -T -C user=root,host=localhost,addr=127.0.0.1 2>/dev/null > "$TMPD/sshd"
    sv() { awk -v k="$1" '$1==k{$1=""; sub(/^ /,""); print; exit}' "$TMPD/sshd"; }
    if [ -s "$TMPD/sshd" ]; then
        PRL=$(sv permitrootlogin); PWA=$(sv passwordauthentication); PEP=$(sv permitemptypasswords); X11=$(sv x11forwarding); MAT=$(sv maxauthtries)
        CIP=$(sv ciphers); KEX=$(sv kexalgorithms); MAC=$(sv macs); PRT=$(sv port)
        dato "Puerto" "$PRT"; dato "Acceso directo de root" "$PRL"; dato "Autenticación por contraseña" "$PWA"
        dato "Contraseñas vacías" "$PEP"; dato "Reenvío X11" "$X11"; dato "Intentos máximos" "$MAT"
        case "$PRL" in yes) hallazgo ALTO "SSH" "SSH permite iniciar sesión directamente como root con contraseña" "PermitRootLogin yes" "$ENS_AUTENT" "Configurar PermitRootLogin no (y usar sudo).";;
                       without-password|prohibit-password) hallazgo BAJO "SSH" "SSH permite root con clave pública" "PermitRootLogin $PRL" "$ENS_AUTENT" "Valorar PermitRootLogin no y acceso nominal con sudo.";; esac
        [ "$PEP" = yes ] && hallazgo ALTO "SSH" "SSH permite contraseñas vacías" "" "$ENS_AUTENT" "PermitEmptyPasswords no."
        [ "$PWA" = yes ] && hallazgo BAJO "SSH" "SSH acepta autenticación por contraseña" "" "$ENS_AUTENT" "Usar autenticación por clave (y doble factor si es accesible desde Internet)."
        [ "$X11" = yes ] && hallazgo BAJO "SSH" "Reenvío X11 habilitado" "" "$ENS_CONFIG" "X11Forwarding no en servidores."
        [ -n "$MAT" ] && [ "$MAT" -gt 4 ] && hallazgo BAJO "SSH" "Demasiados intentos de autenticación permitidos ($MAT)" "" "$ENS_AUTENT" "MaxAuthTries 4 o menos."
        DEB=$( { echo "$CIP" | tr ',' '\n' | grep -E 'cbc|arcfour|3des'; echo "$KEX" | tr ',' '\n' | grep -E 'group1-sha1|group-exchange-sha1|group14-sha1'; echo "$MAC" | tr ',' '\n' | grep -E 'md5|^hmac-sha1$|-96'; } | unir)
        [ -n "$DEB" ] && hallazgo MEDIO "SSH" "Algoritmos criptográficos débiles habilitados en SSH" "$DEB" "$ENS_CONFID" "Eliminar cifrados CBC/3DES/arcfour, KEX SHA-1 y MAC MD5/SHA-1."
    else linea "   (no se pudo leer la configuración efectiva con sshd -T)"; fi
else linea "   Servidor SSH no instalado"; fi

subtitulo "Firewall"
FW=""
existe ufw && ufw status 2>/dev/null | grep -qi 'status: active' && FW="$FW ufw"
existe firewall-cmd && [ "$(firewall-cmd --state 2>/dev/null)" = running ] && FW="$FW firewalld"
if [ -z "$FW" ] && existe nft; then nft list ruleset 2>/dev/null | grep -qE 'hook input.*policy drop|hook input' && [ "$(nft list ruleset 2>/dev/null | grep -cE '^\s+(ip|tcp|udp|ct|iif|meta|accept|drop|reject)')" -gt 3 ] && FW="$FW nftables"; fi
if [ -z "$FW" ] && existe iptables; then
    iptables -S INPUT 2>/dev/null | grep -qE '^-P INPUT (DROP|REJECT)' && FW="$FW iptables"
    [ -z "$FW" ] && [ "$(iptables -S INPUT 2>/dev/null | grep -c '^-A')" -gt 2 ] && FW="$FW iptables"
fi
dato "Firewall activo" "${FW:-NINGUNO}"
if [ -z "$FW" ]; then hallazgo "$([ $ES_SRV -eq 1 ] && echo ALTO || echo MEDIO)" "Firewall" "No hay firewall local activo filtrando el tráfico entrante" "" "$ENS_PERIM" "Activar ufw / firewalld con política de denegar por defecto."
else ok "Firewall activo:$FW"; [ -n "$(existe ufw && ufw status verbose 2>/dev/null | grep -i 'Default:')" ] && ufw status verbose 2>/dev/null | grep -i 'Default:' | bloque; fi

subtitulo "Control de acceso obligatorio (SELinux / AppArmor)"
MAC_OK=0
if existe getenforce; then SE=$(getenforce 2>/dev/null); dato "SELinux" "$SE"
    case "$SE" in Enforcing) MAC_OK=1;; Permissive) hallazgo BAJO "Configuración" "SELinux en modo permisivo (solo registra)" "" "$ENS_CONFIG" "Pasar SELinux a Enforcing.";; esac; fi
if [ -r /sys/module/apparmor/parameters/enabled ] && [ "$(cat /sys/module/apparmor/parameters/enabled)" = Y ]; then
    PRF=$(aa-status --enforced 2>/dev/null || echo "?"); dato "AppArmor" "activo (perfiles en modo enforce: $PRF)"; MAC_OK=1; fi
[ $MAC_OK -eq 0 ] && hallazgo MEDIO "Configuración" "Ni SELinux ni AppArmor están aplicando políticas" "" "$ENS_CONFIG" "Activar SELinux (RHEL) o AppArmor (Debian/Ubuntu)."

subtitulo "Protección antimalware / EDR"
AV=$(printf '%s\n' "$PS_COMM" | grep -E '^(clamd|freshclam|falcon-sensor|falcond|SentinelAgent|s1-agent|wdavdaemon|mdatp|wazuh-agentd|ossec-agentd|ds_agent|savd|sophos.*|esets.*|cylance.*|elastic-agent|osqueryd|crowdstrike.*)$' | unir)
dato "Agentes detectados" "${AV:-ninguno}"
[ -z "$AV" ] && hallazgo BAJO "Antimalware" "No se detecta antimalware ni EDR" "" "$ENS_MALWARE" "Valorar un agente EDR/antimalware corporativo, especialmente en servidores de archivos o expuestos."

subtitulo "Registro de actividad y hora"
LOGD=""; for s in rsyslog syslog-ng systemd-journald; do systemctl is-active "$s" >/dev/null 2>&1 && LOGD="$LOGD${LOGD:+, }$s"; done
AUD=$(systemctl is-active auditd 2>/dev/null)
dato "Servicio de registro" "${LOGD:-ninguno}"
dato "Auditoría (auditd)" "${AUD:-no instalado}"
dato "Journal persistente" "$([ -d /var/log/journal ] && echo Sí || echo No)"
REMLOG=$(grep -hsE '^\s*[^#]*(@@?[A-Za-z0-9.-]+|target=)' /etc/rsyslog.conf /etc/rsyslog.d/*.conf 2>/dev/null | head -3 | unir)
dato "Envío de logs a servidor central" "${REMLOG:-No}"
[ "$AUD" != active ] && hallazgo MEDIO "Auditoría" "auditd no está activo" "" "$ENS_REGISTRO" "Instalar y activar auditd con reglas para cambios de usuarios, sudo y ficheros sensibles."
[ -z "$REMLOG" ] && [ $ES_SRV -eq 1 ] && hallazgo BAJO "Auditoría" "Los registros no se envían a un servidor central" "" "$ENS_REGISTRO" "Reenviar los logs a un SIEM o servidor de logs."
[ ! -d /var/log/journal ] && ! printf '%s' "$LOGD" | grep -qE 'rsyslog|syslog-ng' && hallazgo BAJO "Auditoría" "Los registros no se conservan tras reiniciar" "journal no persistente y sin rsyslog" "$ENS_REGISTRO" "Activar Storage=persistent en journald o instalar rsyslog."
NTP=$(timedatectl show -p NTPSynchronized --value 2>/dev/null)
dato "Hora sincronizada (NTP)" "${NTP:-n/d}"
[ "$NTP" = no ] && hallazgo BAJO "Auditoría" "La hora no está sincronizada por NTP" "" "$ENS_REGISTRO" "Activar chrony o systemd-timesyncd (los registros necesitan hora fiable)."

subtitulo "Parámetros del kernel (sysctl)"
{ printf 'Parámetro\tValor\tRecomendado\n'
  while IFS='|' read -r k rec sev desc; do
      v=$(sysctl -n "$k" 2>/dev/null); [ -z "$v" ] && continue
      printf '%s\t%s\t%s\n' "$k" "$v" "$rec"
      if [ "$v" != "$rec" ]; then
          if [ "$k" = net.ipv4.ip_forward ] && tiene_rol "VPN,VIRT"; then continue; fi
          if [ "$k" = net.ipv4.ip_forward ] && printf '%s\n' "$PS_COMM" | grep -qE '^(dockerd|containerd|podman|libvirtd|k3s|kubelet)$'; then continue; fi
          echo "$sev|$k|$v|$rec|$desc" >> "$TMPD/sysctl_h"
      fi
  done <<'EOF'
net.ipv4.ip_forward|0|BAJO|El equipo enruta tráfico entre interfaces
net.ipv4.conf.all.accept_redirects|0|BAJO|Acepta redirecciones ICMP
net.ipv4.conf.all.send_redirects|0|BAJO|Envía redirecciones ICMP
net.ipv4.conf.all.accept_source_route|0|MEDIO|Acepta paquetes con enrutamiento de origen
net.ipv4.conf.all.rp_filter|1|BAJO|Sin filtro de ruta inversa (anti-spoofing)
net.ipv4.tcp_syncookies|1|BAJO|Sin protección SYN cookies
net.ipv4.icmp_echo_ignore_broadcasts|1|BAJO|Responde a ping de difusión
kernel.randomize_va_space|2|MEDIO|ASLR no está completo
kernel.dmesg_restrict|1|BAJO|Cualquier usuario puede leer los mensajes del kernel
kernel.kptr_restrict|1|BAJO|Direcciones del kernel visibles
fs.suid_dumpable|0|BAJO|Los programas SUID pueden generar volcados de memoria
fs.protected_symlinks|1|MEDIO|Sin protección de enlaces simbólicos
fs.protected_hardlinks|1|MEDIO|Sin protección de enlaces duros
EOF
} | tabla
if [ -s "$TMPD/sysctl_h" ]; then
    while IFS='|' read -r sev k v rec desc; do
        [ "$k" = net.ipv4.conf.all.rp_filter ] && [ "$v" = 2 ] && continue
        [ "$k" = kernel.kptr_restrict ] && [ "$v" = 2 ] && continue
        hallazgo "$sev" "Kernel" "$desc" "$k = $v (recomendado $rec)" "$ENS_CONFIG" "Fijar $k = $rec en /etc/sysctl.d/."
    done < "$TMPD/sysctl_h"
fi

subtitulo "Opciones de montaje"
for m in /tmp /dev/shm /var/tmp; do
    o=$(findmnt -no OPTIONS "$m" 2>/dev/null)
    dato "$m" "${o:-no es un montaje separado}"
    if [ -n "$o" ] && ! echo "$o" | grep -q noexec; then hallazgo BAJO "Configuración" "$m se monta sin noexec" "" "$ENS_CONFIG" "Montar $m con nodev,nosuid,noexec."; fi
done

subtitulo "Ficheros con permisos especiales"
SUID=$(timeout 120 find / -xdev \( -perm -4000 -o -perm -2000 \) -type f 2>/dev/null)
dato "Ficheros SUID/SGID" "$(printf '%s' "$SUID" | grep -c .)"
RAROS=$(printf '%s\n' "$SUID" | grep -vE '/(passwd|sudo|sudoedit|su|mount|umount|ping6?|chsh|chfn|newgrp|gpasswd|pkexec|ssh-keysign|dbus-daemon-launch-helper|unix_chkpwd|crontab|at|write|wall|expiry|chage|fusermount3?|snap-confine|Xorg\.wrap|polkit-agent-helper-1|ntfs-3g|mount\.nfs|mount\.cifs|pam_timestamp_check|staprun|usernetctl|newuidmap|newgidmap|sg|ksu|locate|plocate|mlocate|ssh-agent|utempter|chrome-sandbox|chrome_sandbox|traceroute6?\.iputils|mtr-packet|bsd-write|dotlockfile|netreport|lockdev|cockpit-session|userhelper|grub2-set-bootflag|vmware-user-suid-wrapper|mail-lock|mail-unlock|mail-touchlock|postdrop|postqueue|ssh-keysign|Xorg|lxc-user-nic|qemu-bridge-helper|exim4|kismet_.*|sudo\.ws|doas|seunshare|gnome-pty-helper|dmcrypt-get-device|libgtop_server2|spice-client-glib-usb-acl-helper|uuidd)$' | grep -vE '^/(snap|var/lib/snapd|var/lib/docker|var/lib/containers)/' | head -30 | unir)
[ -n "$RAROS" ] && hallazgo BAJO "Permisos" "Ficheros SUID/SGID no habituales" "$RAROS" "$ENS_CONFIG" "Verificar que son necesarios; los SUID innecesarios permiten escalar privilegios."
WW=$(timeout 60 find /etc /usr /bin /sbin -xdev -type f -perm -0002 2>/dev/null | head -20 | unir)
[ -n "$WW" ] && hallazgo MEDIO "Permisos" "Ficheros del sistema modificables por cualquier usuario" "$WW" "$ENS_CONFIG" "Quitar el permiso de escritura para otros (chmod o-w)."
PUNTOS_MONTAJE=$(awk '{print $2}' /proc/mounts 2>/dev/null)
WD=$(timeout 120 find / -xdev -type d -perm -0002 ! -perm -1000 2>/dev/null | grep -vE '^/(proc|sys)' | grep -vxF -f <(printf '%s\n' "$PUNTOS_MONTAJE") | head -20 | unir)
[ -n "$WD" ] && hallazgo MEDIO "Permisos" "Directorios modificables por cualquiera sin bit sticky" "$WD" "$ENS_CONFIG" "Añadir el bit sticky (chmod +t) o quitar la escritura para otros."

subtitulo "Comparticiones de archivos"
if [ -s "$TMPD/smb.conf" ]; then
    linea "   Samba - recursos compartidos:"
    awk '/^\[/{s=$0} /^[[:space:]]*path[[:space:]]*=/{print "     " s " " $0}' "$TMPD/smb.conf" >> "$BODY"
    GUEST=$(awk '/^\[/{s=$0} tolower($0) ~ /^[[:space:]]*(guest ok|public)[[:space:]]*=[[:space:]]*yes/{print s}' "$TMPD/smb.conf" | unir)
    [ -n "$GUEST" ] && hallazgo MEDIO "Carpetas compartidas" "Recursos Samba accesibles como invitado (sin contraseña)" "$GUEST" "$ENS_DERECHOS" "Eliminar 'guest ok = yes' y exigir usuario."
fi
if [ -s /etc/exports ]; then
    linea "   NFS - /etc/exports:"; grep -vE '^\s*(#|$)' /etc/exports | bloque
    grep -qE '^\s*[^#].*no_root_squash' /etc/exports && hallazgo ALTO "Carpetas compartidas" "Exportación NFS con no_root_squash" "$(grep -E 'no_root_squash' /etc/exports | awk '{print $1}' | unir)" "$ENS_DERECHOS" "Usar root_squash."
    grep -qE '^\s*[^#]\S+\s+(\*|\S*\(\S*insecure)' /etc/exports && hallazgo MEDIO "Carpetas compartidas" "Exportación NFS abierta a cualquier equipo o con 'insecure'" "" "$ENS_DERECHOS" "Limitar las exportaciones a IPs/redes concretas."
fi
[ ! -s "$TMPD/smb.conf" ] && [ ! -s /etc/exports ] && linea "   (no hay comparticiones Samba ni NFS)"

subtitulo "Tareas programadas (cron)"
CRONS=$( { grep -hEv '^\s*(#|$|[A-Z_]+=)' /etc/crontab /etc/cron.d/* 2>/dev/null | sed 's/^/sistema: /'
          for f in /var/spool/cron/crontabs/* /var/spool/cron/*; do [ -f "$f" ] && grep -hEv '^\s*(#|$)' "$f" 2>/dev/null | sed "s|^|$(basename "$f"): |"; done; } )
if [ -n "$CRONS" ]; then printf '%s\n' "$CRONS" | cut -c1-200 | bloque; else linea "   (ninguna aparte de las estándar)"; fi
SOSP=$(printf '%s\n' "$CRONS" | grep -E '/tmp/|/dev/shm/|(curl|wget)[^|]*\|\s*(ba)?sh' | cut -c1-150 | unir)
[ -n "$SOSP" ] && hallazgo MEDIO "Tareas programadas" "Tareas cron que ejecutan desde /tmp o descargan y ejecutan código" "$SOSP" "$ENS_MALWARE" "Revisar el origen de estas tareas."

if printf '%s\n' "$PS_COMM" | grep -qx dockerd && existe docker; then
    subtitulo "Contenedores Docker en ejecución"
    { printf 'Nombre\tImagen\tPuertos\n'; docker ps --format '{{.Names}}\t{{.Image}}\t{{.Ports}}' 2>/dev/null; } | tabla
    PRIV=$(docker ps -q 2>/dev/null | xargs -r docker inspect --format '{{.Name}} {{.HostConfig.Privileged}}' 2>/dev/null | awk '$2=="true"{sub(/^\//,"",$1); print $1}' | unir)
    [ -n "$PRIV" ] && hallazgo MEDIO "Contenedores" "Contenedores ejecutándose en modo privilegiado" "$PRIV" "$ENS_CONFIG" "Evitar --privileged; conceder solo las capacidades necesarias."
fi

# =====================================================================================
#  10. COHERENCIA
# =====================================================================================
paso "Coherencia con la función del equipo"
titulo "10. COHERENCIA ENTRE LA FUNCIÓN DECLARADA Y LO DETECTADO"
dato "Tipo declarado" "$TIPO_TXT"
dato "Funciones declaradas" "$(roles_texto)"
subtitulo "Funciones detectadas automáticamente"
ND=0
for k in "${ROL_CLAVES[@]}"; do [ -n "${DETECTADO[$k]:-}" ] && { linea "   - ${ROL_NOMBRE[$k]}: ${DETECTADO[$k]}"; ND=$((ND+1)); }; done
[ $ND -eq 0 ] && linea "   (ninguna función de servidor detectada)"
subtitulo "Diferencias"
DIF=0
for k in "${ROL_CLAVES[@]}"; do
    if [ -n "${DETECTADO[$k]:-}" ] && ! tiene_rol "$k"; then
        DIF=$((DIF+1)); hallazgo "$([ $ES_SRV -eq 0 ] && echo MEDIO || echo BAJO)" "Coherencia" "Función detectada pero NO declarada: ${ROL_NOMBRE[$k]}" "${DETECTADO[$k]}" "$ENS_INVENT" "Si la función es necesaria, añadirla al inventario; si no, retirar el servicio."
    fi
done
for k in $ROLES_DECL; do
    if [ -n "${ROL_PROC[$k]}" ] && [ -z "${DETECTADO[$k]:-}" ]; then DIF=$((DIF+1)); hallazgo INFO "Coherencia" "Función declarada pero no detectada: ${ROL_NOMBRE[$k]}" "puede estar instalada con un producto no reconocido" "$ENS_INVENT" "Verificar el inventario del equipo."; fi
done
[ $DIF -eq 0 ] && ok "Lo detectado coincide con la función declarada"
subtitulo "Registro del equipo"
dato "Estado" "$ESTADO_REG"
dato "Archivo de registro" "$CONF"
case "$ESTADO_REG" in
    *"SIN REGISTRAR"*) hallazgo INFO "Coherencia" "Equipo sin registrar: el tipo y las funciones se han deducido automáticamente" "ejecución desatendida sin cuestionario previo" "$ENS_INVENT" "Ejecutar una vez el script manualmente (sudo) para registrar el equipo.";;
    *"pero:"*) hallazgo MEDIO "Coherencia" "El equipo ha cambiado desde que se registró" "$MOTIVO" "op.exp.3 Gestión de la configuración de seguridad" "Revisar el cambio y volver a registrar el equipo con: sudo bash Hardening-Linux.sh --reconfigurar";;
esac

# =====================================================================================
#  ANEXOS
# =====================================================================================
{
  echo; echo "$SEP"; echo " ANEXO A. SERVICIOS EN EJECUCIÓN (listado completo)"; echo "$SEP"
  printf '%s\n' "$SVC_RUN" | sed 's/^/   /' | tr '\t' ' '
  echo; echo "$SEP"
  if [ "$PKG" = deb ]; then
      echo " ANEXO B. PAQUETES INSTALADOS MANUALMENTE (apt-mark showmanual)"; echo "$SEP"
      MAN=$(apt-mark showmanual 2>/dev/null)
      printf '%s\n' "$PAQS" | awk -F'\t' 'NR==FNR{m[$1]=1; next} ($1 in m){printf "   %-45s %s\n", $1, $2}' <(printf '%s\n' "$MAN") -
  else
      echo " ANEXO B. PAQUETES INSTALADOS"; echo "$SEP"
      printf '%s\n' "$PAQS" | sort | awk -F'\t' '{printf "   %-45s %s\n", $1, $2}'
  fi
  if [ -n "$FLAT$SNAPS" ]; then echo; echo "   Flatpak / Snap:"; printf '%s\n%s\n' "$FLAT" "$SNAPS" | grep . | tr '\t' ' ' | sed 's/^/     /'; fi
} >> "$ANEXO"

# =====================================================================================
#  MONTAJE DEL INFORME
# =====================================================================================
paso "Generando informe"
FIN_TS_EJ=$(date +%s)
ORD="$TMPD/ordenados"
awk -F'\037' 'BEGIN{o["ALTO"]=0;o["MEDIO"]=1;o["BAJO"]=2;o["INFO"]=3} {print o[$1] "\037" $0}' "$FIND" | sort -s -t"$US" -k1,1n | cut -d"$US" -f2- > "$ORD"
C_ALTO=$(grep -c '^ALTO' "$ORD"); C_MEDIO=$(grep -c '^MEDIO' "$ORD"); C_BAJO=$(grep -c '^BAJO' "$ORD"); C_INFO=$(grep -c '^INFO' "$ORD")
if [ "$C_ALTO" -gt 0 ]; then ESTADO="DEFICIENTE - hay riesgos altos que requieren actuación prioritaria"
elif [ "$C_MEDIO" -gt 5 ]; then ESTADO="MEJORABLE - varios riesgos medios a corregir"
elif [ "$C_MEDIO" -gt 0 ]; then ESTADO="ACEPTABLE CON MEJORAS - pocos riesgos medios"
else ESTADO="BUENO - solo observaciones menores"; fi
marca() { case "$1" in ALTO) echo '[!!!]';; MEDIO) echo '[!! ]';; BAJO) echo '[!  ]';; *) echo '[ i ]';; esac; }

mkdir -p "$OUTDIR" && chmod 700 "$OUTDIR"
BASE="$OUTDIR/${HOST}_${FECHA_ARCH}"
TXT="$BASE.txt"; CSV="${BASE}_hallazgos.csv"
HASH=$(printf '#%.0s' $(seq 1 110))
{
  echo "$HASH"
  echo "  INFORME DE HARDENING - ANÁLISIS DE SOLO LECTURA (no se ha modificado nada del equipo)"
  echo "$HASH"
  cab "Equipo" "$HOST ($FQDN)"
  cab "Cliente / organización" "${CLIENTE:-(no indicado)}"
  cab "Usuario responsable" "${RESPONSABLE:-(no indicado)}"
  cab "Tipo de equipo" "$TIPO_TXT"
  cab "Funciones declaradas" "$(roles_texto)"
  cab "Sistema operativo" "$OS_NAME - kernel $(uname -r)"
  cab "Fecha del análisis" "$INICIO_TXT"
  cab "Registro del equipo" "$ESTADO_REG"
  cab "Ejecutado por" "$REAL_USER$([ $ES_ROOT -eq 0 ] && echo '  (SIN root: datos incompletos)')"
  cab "Duración" "$((FIN_TS_EJ - INICIO_TS)) segundos  (script v$VERSION_SCRIPT)"
  echo
  echo "$SEP"; echo " RESUMEN"; echo "$SEP"
  echo "  ESTADO GENERAL: $ESTADO"
  echo
  printf '  [!!!] ALTO : %3d   -> corregir cuanto antes\n' "$C_ALTO"
  printf '  [!! ] MEDIO: %3d   -> planificar su corrección\n' "$C_MEDIO"
  printf '  [!  ] BAJO : %3d   -> mejoras recomendadas\n' "$C_BAJO"
  printf '  [ i ] INFO : %3d   -> para revisar / información\n' "$C_INFO"
  echo
  echo "  Riesgos principales:"
  TOP=$(awk -F'\037' '$1=="ALTO"||$1=="MEDIO"' "$ORD" | head -15)
  if [ -n "$TOP" ]; then printf '%s\n' "$TOP" | while IFS="$US" read -r s c t _; do echo "   $(marca "$s") $t"; done; else echo "   (ninguno alto o medio)"; fi
  echo
  echo "  Cómo leer este informe: cada apartado muestra primero los datos y después la valoración. Las líneas que"
  echo "  empiezan por [!!!], [!! ] o [!  ] son problemas; [ OK] indica que la comprobación es correcta. Al final se"
  echo "  incluye la lista completa de hallazgos con la medida del ENS afectada y la recomendación."
  cat "$BODY"
  echo
  echo "$SEP"; echo " 11. LISTA COMPLETA DE HALLAZGOS Y RECOMENDACIONES (ordenada por criticidad)"; echo "$SEP"
  i=0
  while IFS="$US" read -r s c t d e r; do
      i=$((i+1))
      printf '%3d. %s [%s] %s\n' "$i" "$(marca "$s")" "$c" "$t"
      [ -n "$d" ] && echo "       Detalle       : $d"
      [ -n "$e" ] && echo "       Medida ENS    : $e"
      [ -n "$r" ] && echo "       Recomendación : $r"
  done < "$ORD"
  echo
  echo "$HASH"
  echo "  Nota: la detección de versiones vulnerables es offline (lista de referencia interna del script, actualizada a"
  echo "  2026-11). No sustituye a un escáner de vulnerabilidades. Las fechas de fin de soporte deben verificarse."
  echo "$HASH"
  cat "$ANEXO"
} > "$TXT"

{ printf '\xEF\xBB\xBF'
  echo 'Equipo;Cliente;Fecha;Criticidad;Categoria;Hallazgo;Detalle;MedidaENS;Recomendacion'
  awk -F'\037' -v h="$HOST" -v cl="$CLIENTE" -v f="${INICIO_TXT%% *}" '
    function q(x){ gsub(/"/, "\"\"", x); return "\"" x "\"" }
    { print q(h) ";" q(cl) ";" q(f) ";" q($1) ";" q($2) ";" q($3) ";" q($4) ";" q($5) ";" q($6) }' "$ORD"
} > "$CSV"

chmod 600 "$TXT" "$CSV"
RGRP=$(id -gn "$REAL_USER" 2>/dev/null)
chown -R "$REAL_USER${RGRP:+:$RGRP}" "$OUTDIR" 2>/dev/null

echo
echo "  ANÁLISIS COMPLETADO"
echo "  Estado general: $ESTADO"
echo "  ALTO: $C_ALTO   MEDIO: $C_MEDIO   BAJO: $C_BAJO   INFO: $C_INFO"
echo "  Informe  : $TXT"
echo "  Hallazgos: $CSV"
