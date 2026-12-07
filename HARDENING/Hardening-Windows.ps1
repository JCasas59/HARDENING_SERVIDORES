#Requires -Version 5.1
<#
.SYNOPSIS
    Análisis de hardening de SOLO LECTURA para Windows (Server 2016+ / Windows 10-11).

.DESCRIPTION
    Pregunta mediante una ventana el tipo de equipo (PC, servidor, almacenamiento) y, si es
    servidor, sus funciones. Después analiza sistema operativo, características de Windows,
    hardware y rendimiento, procesos, puertos, servicios, software, usuarios y privilegios y
    configuración de seguridad, y genera:

        C:\Hardening\<EQUIPO>_<AAAA-MM-DD_HHMM>.txt            (informe legible)
        C:\Hardening\<EQUIPO>_<AAAA-MM-DD_HHMM>_hallazgos.csv  (hallazgos para Excel)

    NO MODIFICA NADA DEL SISTEMA. Lo único que crea es la carpeta C:\Hardening (con acceso
    restringido a Administradores y SYSTEM, porque el informe contiene información sensible)
    y un archivo temporal de exportación de directivas que se borra al momento.

    Cada hallazgo indica su criticidad (ALTO / MEDIO / BAJO / INFO) y la medida del
    Esquema Nacional de Seguridad (RD 311/2022) relacionada.

.PARAMETER SinVentana
    Fuerza el cuestionario en consola (útil en Server Core o por sesión remota).

.PARAMETER Tipo
    Ejecución desatendida (sin cuestionario): PC, SERVIDOR o NAS.

.PARAMETER Roles
    Con -Tipo SERVIDOR: funciones separadas por comas. Valores: WEB, BD, DC, CORREO, ARCHIVOS,
    IMPRESION, DNS, DHCP, APP, VIRT, RDS, BACKUP, VPN, MONITOR, FTP, CA, WSUS.

.PARAMETER Cliente / Responsable
    Datos de cabecera en ejecución desatendida.

.PARAMETER SinElevar
    No pide elevación (el informe saldrá incompleto si no se ejecuta como administrador).

.PARAMETER Reconfigurar
    Vuelve a mostrar el cuestionario aunque el equipo ya esté registrado (p. ej. si cambia su función).

.PARAMETER Desatendido
    Nunca pregunta (para el Programador de tareas). Se detecta solo si se ejecuta como SYSTEM o sin sesión.

.NOTES
    REGISTRO DEL EQUIPO: la primera vez se guardan las respuestas en C:\Hardening\equipo.json junto con la
    huella del equipo (nombre, MachineGuid y número de serie de BIOS). En las siguientes ejecuciones, si la
    huella coincide y las funciones detectadas no han cambiado, NO se vuelve a preguntar. Si el equipo no
    coincide (clonado, renombrado) o aparecen/desaparecen funciones, se pregunta de nuevo con los datos
    anteriores precargados; en ejecución desatendida no se pregunta y se avisa en el informe.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\Hardening-Windows.ps1

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\Hardening-Windows.ps1 -Tipo SERVIDOR -Roles "DC,DNS,DHCP" -Cliente "ACME" -Responsable "Dpto. IT"
#>
[CmdletBinding()]
param(
    [switch]$SinVentana,
    [ValidateSet('PC', 'SERVIDOR', 'NAS')][string]$Tipo,
    [string]$Roles = '',
    [string]$Cliente = '',
    [string]$Responsable = '',
    [switch]$SinElevar,
    [switch]$Reconfigurar,
    [switch]$Desatendido
)

$ErrorActionPreference = 'SilentlyContinue'
$ProgressPreference    = 'SilentlyContinue'
$VersionScript         = '1.1'
$Inicio                = Get-Date
$Hoy                   = (Get-Date).Date
$CarpetaSalida         = 'C:\Hardening'
$RutaRegistro          = Join-Path $CarpetaSalida 'equipo.json'

# ¿Hay alguien delante? (Programador de tareas como SYSTEM o sin sesión = sesión 0 / no interactivo)
$EsSystem   = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value -eq 'S-1-5-18'
$Interactivo = -not $Desatendido -and -not $EsSystem -and [Environment]::UserInteractive -and ((Get-Process -Id $PID).SessionId -ne 0)
if (-not $Interactivo) { $SinElevar = $true }   # sin nadie delante no se puede aceptar el UAC

# =====================================================================================
#  ELEVACIÓN
# =====================================================================================
$EsAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
            [Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $EsAdmin -and -not $SinElevar) {
    Write-Host 'Se necesitan permisos de administrador. Solicitando elevación...' -ForegroundColor Yellow
    try {
        $argumentos = "-NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`""
        if ($SinVentana) { $argumentos += ' -SinVentana' }
        if ($Reconfigurar) { $argumentos += ' -Reconfigurar' }
        if ($Tipo) { $argumentos += " -Tipo $Tipo -Roles `"$Roles`" -Cliente `"$Cliente`" -Responsable `"$Responsable`"" }
        Start-Process -FilePath powershell.exe -Verb RunAs -ArgumentList $argumentos -ErrorAction Stop
        exit
    } catch {
        Write-Host 'No se ha podido elevar. Se continúa SIN privilegios: el informe saldrá incompleto.' -ForegroundColor Red
    }
}

# =====================================================================================
#  UTILIDADES DE INFORME
# =====================================================================================
$script:Hallazgos = New-Object System.Collections.Generic.List[object]
$script:Cuerpo    = New-Object System.Text.StringBuilder
$Marcas = @{ ALTO = '[!!!]'; MEDIO = '[!! ]'; BAJO = '[!  ]'; INFO = '[ i ]'; OK = '[ OK]' }
$Orden  = @{ ALTO = 0; MEDIO = 1; BAJO = 2; INFO = 3 }

function Add-Linea   { param([string]$Texto = '') [void]$script:Cuerpo.AppendLine($Texto) }
function Add-Titulo  { param([string]$Texto) Add-Linea ''; Add-Linea ('=' * 110); Add-Linea (" $Texto"); Add-Linea ('=' * 110) }
function Add-Sub     { param([string]$Texto) Add-Linea ''; Add-Linea ("--- $Texto " + ('-' * [Math]::Max(3, 104 - $Texto.Length))) }
function Add-Dato    { param([string]$Etiqueta, $Valor) Add-Linea ('  {0,-34}: {1}' -f $Etiqueta, $Valor) }
function Add-OK      { param([string]$Texto) Add-Linea ('  {0} {1}' -f $Marcas.OK, $Texto) }
function Add-Tabla {
    param($Objetos, [int]$Ancho = 260)
    $lista = @($Objetos)
    if ($lista.Count -eq 0) { Add-Linea '   (sin datos)'; return }
    $txt = ($lista | Format-Table -AutoSize -Wrap | Out-String -Width $Ancho) -split "`r?`n"
    foreach ($l in $txt) { if ($l.Trim()) { Add-Linea ('   ' + $l.TrimEnd()) } }
}
function Add-Hallazgo {
    param(
        [ValidateSet('ALTO', 'MEDIO', 'BAJO', 'INFO')][string]$Sev,
        [string]$Cat, [string]$Titulo, [string]$Detalle = '', [string]$ENS = '', [string]$Reco = ''
    )
    $script:Hallazgos.Add([pscustomobject]@{
        Criticidad = $Sev; Categoria = $Cat; Hallazgo = $Titulo; Detalle = $Detalle
        MedidaENS = $ENS; Recomendacion = $Reco
    })
    if ($Detalle) { Add-Linea ('  {0} {1} -> {2}' -f $Marcas[$Sev], $Titulo, $Detalle) }
    else          { Add-Linea ('  {0} {1}' -f $Marcas[$Sev], $Titulo) }
}
function Add-ErrorSeccion { param($Err) Add-Linea ("  [error] No se pudo completar esta parte: " + $Err.Exception.Message) }
function Paso { param([string]$Texto) Write-Host ("  > " + $Texto) -ForegroundColor Cyan }

function ConvertTo-Ver {
    param([string]$Texto)
    if ($Texto -match '(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:\.(\d+))?') {
        try {
            $p = @(1..4 | ForEach-Object { if ($matches[$_]) { [int]([Math]::Min([long]$matches[$_], 2147483647)) } else { 0 } })
            return New-Object System.Version $p[0], $p[1], $p[2], $p[3]
        } catch { return $null }
    }
    return $null
}
function Get-RegValor { param([string]$Ruta, [string]$Nombre) try { (Get-ItemProperty -Path $Ruta -Name $Nombre -ErrorAction Stop).$Nombre } catch { $null } }
function Format-GB { param($Bytes) if ($Bytes) { '{0:N1} GB' -f ($Bytes / 1GB) } else { 'n/d' } }
function Format-Fecha { param($F) if ($F) { ([datetime]$F).ToString('yyyy-MM-dd') } else { 'nunca / n/d' } }

# =====================================================================================
#  CATÁLOGOS
# =====================================================================================
# Funciones (roles) de servidor: patrón de servicios y de características que las delatan
$Catalogo = @(
    [pscustomobject]@{ Clave = 'WEB';       Nombre = 'Servidor web (IIS, Apache, Nginx, Tomcat)';           Svc = '^(W3SVC|WAS|Apache\d*.*|nginx|Tomcat\d*|httpd)$';                                                  Feat = '^Web-Server$' }
    [pscustomobject]@{ Clave = 'BD';        Nombre = 'Servidor de base de datos (SQL Server, MySQL, ...)';  Svc = '^(MSSQLSERVER|MSSQL\$.+|SQLAgent.*|MySQL\d*|MariaDB|postgresql.*|OracleService.+|MongoDB|Redis)$'; Feat = '' }
    [pscustomobject]@{ Clave = 'DC';        Nombre = 'Controlador de dominio (Active Directory)';           Svc = '^(NTDS|ADWS|Kdc|IsmServ)$';                                                                         Feat = '^AD-Domain-Services$' }
    [pscustomobject]@{ Clave = 'CORREO';    Nombre = 'Servidor de correo (Exchange, SMTP, ...)';            Svc = '^(MSExchange.+|hMailServer|SMTPSVC|MDaemon.*)$';                                                    Feat = '^SMTP-Server$' }
    [pscustomobject]@{ Clave = 'ARCHIVOS';  Nombre = 'Servidor de archivos (carpetas compartidas)';         Svc = '';                                                                                                   Feat = '' }
    [pscustomobject]@{ Clave = 'IMPRESION'; Nombre = 'Servidor de impresión';                               Svc = '';                                                                                                   Feat = '^Print-Server$' }
    [pscustomobject]@{ Clave = 'DNS';       Nombre = 'Servidor DNS';                                        Svc = '^DNS$';                                                                                              Feat = '^DNS$' }
    [pscustomobject]@{ Clave = 'DHCP';      Nombre = 'Servidor DHCP';                                       Svc = '^DHCPServer$';                                                                                       Feat = '^DHCP$' }
    [pscustomobject]@{ Clave = 'APP';       Nombre = 'Servidor de aplicaciones / ERP';                      Svc = '';                                                                                                   Feat = '' }
    [pscustomobject]@{ Clave = 'VIRT';      Nombre = 'Virtualización (Hyper-V)';                            Svc = '^vmms$';                                                                                             Feat = '^Hyper-V$' }
    [pscustomobject]@{ Clave = 'RDS';       Nombre = 'Escritorio remoto / Terminal Server (RDS)';           Svc = '^(TermServLicensing|Tssdis|RDMS|TScPubRPC)$';                                                       Feat = '^RDS-RD-Server$' }
    [pscustomobject]@{ Clave = 'BACKUP';    Nombre = 'Copias de seguridad (Veeam, Acronis, ...)';           Svc = '^(Veeam.+|BackupExec.+|AcronisAgent|AcrSch2Svc|CobianBackup.*|Arcserve.*|UrBackup.*)$';            Feat = '' }
    [pscustomobject]@{ Clave = 'VPN';       Nombre = 'Proxy / Firewall / VPN / NPS';                        Svc = '^(RemoteAccess|IAS|Squid.*|OpenVPNService.*|WireGuardTunnel.*)$';                                   Feat = '^(RemoteAccess|NPAS)$' }
    [pscustomobject]@{ Clave = 'MONITOR';   Nombre = 'Monitorización (Zabbix, PRTG, Nagios, ...)';          Svc = '^(Zabbix Server|PRTGCoreService|nagios.*|Prometheus.*|Grafana.*)$';                                 Feat = '' }
    [pscustomobject]@{ Clave = 'FTP';       Nombre = 'Servidor FTP / SFTP';                                 Svc = '^(ftpsvc|FileZilla Server|filezilla-server)$';                                                      Feat = '^Web-Ftp-Server$' }
    [pscustomobject]@{ Clave = 'CA';        Nombre = 'Entidad de certificación (AD CS)';                    Svc = '^CertSvc$';                                                                                          Feat = '^ADCS-Cert-Authority$' }
    [pscustomobject]@{ Clave = 'WSUS';      Nombre = 'Servidor de actualizaciones (WSUS)';                  Svc = '^WsusService$';                                                                                      Feat = '^UpdateServices$' }
)

# Puertos con riesgo: descripción, criticidad si no está justificado y funciones que lo justifican
$PuertosRiesgo = @{
    20    = @{ D = 'FTP (datos)';                          S = 'ALTO';  R = 'FTP' }
    21    = @{ D = 'FTP (credenciales sin cifrar)';        S = 'ALTO';  R = 'FTP' }
    23    = @{ D = 'Telnet (todo sin cifrar)';             S = 'ALTO';  R = '' }
    25    = @{ D = 'SMTP';                                 S = 'MEDIO'; R = 'CORREO' }
    53    = @{ D = 'DNS';                                  S = 'BAJO';  R = 'DNS,DC' }
    69    = @{ D = 'TFTP (sin autenticación)';             S = 'ALTO';  R = '' }
    80    = @{ D = 'HTTP sin cifrar';                      S = 'MEDIO'; R = 'WEB,CORREO,WSUS,CA,RDS,APP' }
    110   = @{ D = 'POP3 sin cifrar';                      S = 'MEDIO'; R = 'CORREO' }
    111   = @{ D = 'RPCbind / portmapper';                 S = 'MEDIO'; R = 'ARCHIVOS' }
    137   = @{ D = 'NetBIOS (nombres)';                    S = 'BAJO';  R = 'ARCHIVOS,DC,IMPRESION' }
    138   = @{ D = 'NetBIOS (datagramas)';                 S = 'BAJO';  R = 'ARCHIVOS,DC,IMPRESION' }
    139   = @{ D = 'NetBIOS sesión (SMB antiguo)';         S = 'MEDIO'; R = 'ARCHIVOS,DC,IMPRESION' }
    143   = @{ D = 'IMAP sin cifrar';                      S = 'MEDIO'; R = 'CORREO' }
    161   = @{ D = 'SNMP';                                 S = 'MEDIO'; R = 'MONITOR' }
    389   = @{ D = 'LDAP sin cifrar';                      S = 'MEDIO'; R = 'DC' }
    445   = @{ D = 'SMB (compartición de archivos)';       S = 'BAJO';  R = 'ARCHIVOS,DC,IMPRESION,BACKUP' }
    512   = @{ D = 'rexec (r-services, sin cifrar)';       S = 'ALTO';  R = '' }
    513   = @{ D = 'rlogin (r-services, sin cifrar)';      S = 'ALTO';  R = '' }
    514   = @{ D = 'rsh / syslog (sin cifrar)';            S = 'ALTO';  R = 'MONITOR' }
    873   = @{ D = 'rsync';                                S = 'MEDIO'; R = 'BACKUP' }
    1433  = @{ D = 'SQL Server';                           S = 'MEDIO'; R = 'BD' }
    1434  = @{ D = 'SQL Server Browser';                   S = 'MEDIO'; R = 'BD' }
    1521  = @{ D = 'Oracle';                               S = 'MEDIO'; R = 'BD' }
    2049  = @{ D = 'NFS';                                  S = 'MEDIO'; R = 'ARCHIVOS' }
    2375  = @{ D = 'API Docker sin TLS';                   S = 'ALTO';  R = '' }
    3306  = @{ D = 'MySQL / MariaDB';                      S = 'MEDIO'; R = 'BD' }
    3389  = @{ D = 'Escritorio remoto (RDP)';              S = 'MEDIO'; R = 'RDS' }
    5432  = @{ D = 'PostgreSQL';                           S = 'MEDIO'; R = 'BD' }
    5800  = @{ D = 'VNC (web)';                            S = 'ALTO';  R = '' }
    5900  = @{ D = 'VNC';                                  S = 'ALTO';  R = '' }
    5901  = @{ D = 'VNC';                                  S = 'ALTO';  R = '' }
    5985  = @{ D = 'WinRM por HTTP';                       S = 'BAJO';  R = '' }
    6379  = @{ D = 'Redis (suele no tener contraseña)';    S = 'ALTO';  R = 'BD' }
    8080  = @{ D = 'HTTP alternativo / proxy';             S = 'BAJO';  R = 'WEB,VPN,APP' }
    9200  = @{ D = 'Elasticsearch';                        S = 'ALTO';  R = 'BD,MONITOR' }
    11211 = @{ D = 'Memcached';                            S = 'ALTO';  R = '' }
    27017 = @{ D = 'MongoDB';                              S = 'ALTO';  R = 'BD' }
}

# Características de Windows vulnerables u obsoletas
$FeatVulnerables = @(
    @{ P = '^(FS-SMB1|SMB1Protocol|SMB1Protocol-Server)$';          S = 'ALTO';  D = 'SMB versión 1: protocolo obsoleto, explotado por WannaCry/EternalBlue' }
    @{ P = '^SMB1Protocol-Client$';                                 S = 'MEDIO'; D = 'Cliente SMB versión 1' }
    @{ P = '^(Telnet-Server)$';                                     S = 'ALTO';  D = 'Servidor Telnet: credenciales y sesión sin cifrar' }
    @{ P = '^(Telnet-Client|TelnetClient)$';                        S = 'MEDIO'; D = 'Cliente Telnet: envía credenciales sin cifrar' }
    @{ P = '^(TFTP-Client|TFTP)$';                                  S = 'MEDIO'; D = 'Cliente TFTP: sin autenticación ni cifrado' }
    @{ P = '^(PowerShell-V2|MicrosoftWindowsPowerShellV2|MicrosoftWindowsPowerShellV2Root)$'; S = 'ALTO'; D = 'Motor PowerShell 1.0/2.0 heredado: permite ataques de degradación que evitan AMSI y el registro de scripts' }
    @{ P = '^(Simple-TCPIP|SimpleTCP)$';                            S = 'MEDIO'; D = 'Servicios TCP/IP simples (echo, chargen...): usados en ataques de amplificación' }
    @{ P = '^(SNMP-Service|SNMP)$';                                 S = 'MEDIO'; D = 'SNMP v1/v2c: comunidades en texto claro' }
    @{ P = '^(Web-Ftp-Server|Web-Ftp-Service|IIS-FTPServer|IIS-FTPSvc)$'; S = 'MEDIO'; D = 'Servidor FTP de IIS: credenciales en claro si no se fuerza FTPS' }
    @{ P = '^(Web-DAV-Publishing|IIS-WebDAV)$';                     S = 'MEDIO'; D = 'WebDAV: amplía la superficie de ataque web' }
    @{ P = '^(Print-LPD-Service|Printing-Foundation-LPDPrintService)$'; S = 'BAJO'; D = 'Servicio LPD: protocolo de impresión heredado sin autenticación' }
    @{ P = '^Internet-Explorer-Optional-(amd64|x86)$';              S = 'MEDIO'; D = 'Internet Explorer 11: sin soporte desde 2022-06-15' }
    @{ P = '^(DirectPlay|LegacyComponents)$';                       S = 'BAJO';  D = 'Componentes heredados (DirectPlay)' }
    @{ P = '^(NET-Framework-Features|NET-Framework-Core|NetFx3)$';  S = 'BAJO';  D = '.NET Framework 3.5 (incluye 2.0): dejar solo si alguna aplicación lo necesita' }
    @{ P = '^WINS$';                                                S = 'BAJO';  D = 'WINS: resolución de nombres heredada' }
    @{ P = '^(XPS-Viewer|Xps-Foundation-Xps-Viewer)$';              S = 'BAJO';  D = 'Visor XPS (componente heredado)' }
    @{ P = '^(Microsoft-Windows-Subsystem-Linux)$';                 S = 'BAJO';  D = 'Subsistema de Windows para Linux: amplía la superficie de ataque si no se usa' }
)

# Servicios con riesgo (independientes de la función)
$ServiciosRiesgo = @{
    'TlntSvr'        = @{ S = 'ALTO';  D = 'Servidor Telnet' }
    'simptcp'        = @{ S = 'ALTO';  D = 'Servicios TCP/IP simples' }
    'RemoteRegistry' = @{ S = 'MEDIO'; D = 'Registro remoto: permite leer/modificar el registro por red' }
    'SNMP'           = @{ S = 'MEDIO'; D = 'Servicio SNMP (comunidades en claro)' }
    'SNMPTRAP'       = @{ S = 'BAJO';  D = 'Captura de traps SNMP' }
    'SharedAccess'   = @{ S = 'MEDIO'; D = 'Conexión compartida a Internet (ICS)' }
    'WebClient'      = @{ S = 'BAJO';  D = 'Cliente WebDAV (usado en ataques de relay NTLM)' }
    'SSDPSRV'        = @{ S = 'BAJO';  D = 'Detección SSDP / UPnP' }
    'upnphost'       = @{ S = 'BAJO';  D = 'Host de dispositivos UPnP' }
    'Fax'            = @{ S = 'BAJO';  D = 'Servicio de fax' }
    'WMPNetworkSvc'  = @{ S = 'BAJO';  D = 'Uso compartido de red del Reproductor de Windows Media' }
    'icssvc'         = @{ S = 'BAJO';  D = 'Zona con cobertura inalámbrica móvil' }
    'lfsvc'          = @{ S = 'BAJO';  D = 'Servicio de geolocalización' }
    'MapsBroker'     = @{ S = 'BAJO';  D = 'Administrador de mapas descargados' }
    'XblAuthManager' = @{ S = 'BAJO';  D = 'Xbox Live (ocio)' }
    'XblGameSave'    = @{ S = 'BAJO';  D = 'Xbox Live: partidas guardadas (ocio)' }
    'XboxNetApiSvc'  = @{ S = 'BAJO';  D = 'Xbox Live: red (ocio)' }
    'XboxGipSvc'     = @{ S = 'BAJO';  D = 'Accesorios Xbox (ocio)' }
}

# Software obsoleto / con vulnerabilidades conocidas (comprobación offline)
$SoftwareRiesgo = @(
    @{ P = 'Adobe Flash';                                   Min = $null;    S = 'ALTO';  D = 'Adobe Flash Player: sin soporte desde 2020-12-31' }
    @{ P = 'Silverlight';                                   Min = $null;    S = 'ALTO';  D = 'Microsoft Silverlight: sin soporte desde 2021-10-12' }
    @{ P = '^QuickTime';                                    Min = $null;    S = 'ALTO';  D = 'QuickTime para Windows: sin soporte desde 2016' }
    @{ P = '^Java(\(TM\))? ?[67]\b|^Java\(TM\) SE (Runtime|Development Kit) [67]\b'; Min = $null; S = 'ALTO'; D = 'Java 6/7: sin soporte' }
    @{ P = '^Java ?8 Update|^Java\(TM\) 8';                 Min = $null;    S = 'MEDIO'; D = 'Java 8: verificar que está en la última actualización o migrar a una LTS actual' }
    @{ P = '^Python 2\.';                                   Min = $null;    S = 'ALTO';  D = 'Python 2: sin soporte desde 2020-01-01' }
    @{ P = '^WinRAR';                                       Min = '7.13';   S = 'ALTO';  D = 'WinRAR anterior a 7.13 (CVE-2025-8088, explotada activamente)' }
    @{ P = '^7-Zip';                                        Min = '25.0';   S = 'MEDIO'; D = '7-Zip anterior a 25.00 (CVE-2025-11001 / CVE-2025-11002)' }
    @{ P = '^PuTTY';                                        Min = '0.81';   S = 'ALTO';  D = 'PuTTY anterior a 0.81 (CVE-2024-31497, recuperación de claves privadas)' }
    @{ P = '^Notepad\+\+';                                  Min = '8.8.2';  S = 'BAJO';  D = 'Notepad++ anterior a 8.8.2 (CVE-2025-49144)' }
    @{ P = '^VLC media player';                             Min = '3.0.21'; S = 'BAJO';  D = 'VLC anterior a 3.0.21' }
    @{ P = 'Microsoft Office.*\b(2003|2007|2010|2013|2016|2019)\b'; Min = $null; S = 'ALTO'; D = 'Office sin soporte (2016 y 2019 finalizaron el 2025-10-14)' }
    @{ P = '^Microsoft SQL Server (2000|2005|2008( R2)?|2012|2014|2016) \((32|64)-bit\)'; Min = $null; S = 'ALTO'; D = 'Instancia de SQL Server sin soporte (2016 finalizó el 2026-07-14)' }
    @{ P = 'Exchange Server (2007|2010|2013|2016|2019)';    Min = $null;    S = 'ALTO';  D = 'Exchange sin soporte (2016 y 2019 finalizaron el 2025-10-14)' }
    @{ P = 'Adobe Reader (8|9|X|XI)\b|Acrobat Reader (2015|2017|2020)|Adobe Acrobat (X|XI|2015|2017|2020)\b'; Min = $null; S = 'ALTO'; D = 'Adobe Reader/Acrobat sin soporte' }
    @{ P = '^Node\.js';                                     Min = '22.0';   S = 'MEDIO'; D = 'Node.js anterior a 22: sin soporte (20 finalizó el 2026-04-30)' }
    @{ P = '^PHP\b';                                        Min = '8.2';    S = 'ALTO';  D = 'PHP anterior a 8.2: sin soporte' }
    @{ P = '^Apache Tomcat';                                Min = '9.0';    S = 'ALTO';  D = 'Tomcat anterior a 9: sin soporte' }
    @{ P = '^MySQL Server';                                 Min = '8.4';    S = 'MEDIO'; D = 'MySQL anterior a 8.4 (5.7 y 8.0 sin soporte)' }
    @{ P = '^OpenSSL';                                      Min = '3.0';    S = 'MEDIO'; D = 'OpenSSL 1.x: sin soporte' }
    @{ P = '^TeamViewer';                                   Min = '15.0';   S = 'MEDIO'; D = 'TeamViewer anterior a 15' }
    @{ P = '^Microsoft Visual C\+\+ (2005|2008) ';          Min = $null;    S = 'BAJO';  D = 'Redistribuible Visual C++ 2005/2008: sin soporte' }
    @{ P = '^Microsoft (\.NET( Core)? Runtime|ASP\.NET Core \d|Windows Desktop Runtime)'; Min = '10.0'; S = 'MEDIO'; D = 'Runtime de .NET anterior a 10: sin soporte (8 y 9 finalizaron el 2026-11-10)' }
)

# Aplicaciones de ocio / entretenimiento / noticias (no corresponden a uso profesional)
$PatronOcio = 'Netflix|Disney|Prime ?Video|HBO|Hulu|DAZN|Rakuten|Movistar ?Plus|Atresplayer|Mitele|RTVE|Pluto ?TV|Crunchyroll|Twitch|' +
              'Spotify|Deezer|Tidal|Apple ?Music|iTunes|Amazon ?Music|Steam|Epic Games|EA app|^Origin$|Ubisoft|Uplay|Battle\.net|Blizzard|' +
              'GOG Galaxy|Riot (Client|Vanguard)|League of Legends|Valorant|Fortnite|Minecraft|Roblox|Xbox|GamingApp|Candy ?Crush|king\.com|' +
              'Solitaire|Mahjong|Minesweeper|Bubble ?Witch|Farm ?Heroes|Hidden ?City|March ?of ?Empires|Asphalt|Royal ?Revolt|TikTok|Instagram|' +
              'Facebook|BingNews|BingSports|BingFinance|Microsoft News|Noticias|Flipboard|El Pa[ií]s|El Mundo|\bMarca\b|ZuneVideo|ZuneMusic|' +
              'Pel[ií]culas y TV|Movies & TV|Groove|Plex|Kodi|Stremio|Popcorn|uTorrent|BitTorrent|qBittorrent|Vuze|eMule|Discord'
$PatronRemoto = 'TeamViewer|AnyDesk|RustDesk|Splashtop|VNC|LogMeIn|ConnectWise|ScreenConnect|Chrome Remote Desktop|Supremo|Radmin|DWService|Ammyy|NoMachine|Parsec|Zoho Assist|GoTo Resolve'

# Medidas ENS (RD 311/2022) que se citan
$ENS = @{
    Config    = 'op.exp.2 Configuración de seguridad'
    GestConf  = 'op.exp.3 Gestión de la configuración de seguridad'
    Parches   = 'op.exp.4 Mantenimiento y actualizaciones de seguridad'
    Malware   = 'op.exp.6 Protección frente a código dañino'
    Registro  = 'op.exp.8 Registro de la actividad'
    Inventario= 'op.exp.1 Inventario de activos'
    Identif   = 'op.acc.1 Identificación'
    Derechos  = 'op.acc.4 Proceso de gestión de derechos de acceso'
    Segreg    = 'op.acc.3 Segregación de funciones y tareas'
    Autentic  = 'op.acc.6 Mecanismo de autenticación (usuarios de la organización)'
    Perimetro = 'mp.com.1 Perímetro seguro'
    Confid    = 'mp.com.2 Protección de la confidencialidad'
    Integr    = 'mp.com.3 Protección de la integridad y de la autenticidad'
    Bloqueo   = 'mp.eq.2 Bloqueo de puesto de trabajo'
    Portatil  = 'mp.eq.3 Protección de dispositivos portátiles'
    Capacidad = 'op.pl.4 Dimensionamiento / gestión de la capacidad'
    Soportes  = 'mp.si.2 Criptografía'
}

# =====================================================================================
#  DATOS BASE
# =====================================================================================
Write-Host ''
Write-Host '  ANÁLISIS DE HARDENING - WINDOWS (solo lectura)' -ForegroundColor Green
Write-Host '  Recopilando información básica...' -ForegroundColor Gray

$OS        = Get-CimInstance Win32_OperatingSystem
$CS        = Get-CimInstance Win32_ComputerSystem
$CV        = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$Build     = [int]$OS.BuildNumber
$EsSrvOS   = $OS.ProductType -ne 1
$EsDC      = $OS.ProductType -eq 2
$Servicios = @(Get-CimInstance Win32_Service)
$Procesos  = @(Get-CimInstance Win32_Process)
$ProcIdx   = @{}; foreach ($p in $Procesos) { $ProcIdx[[int]$p.ProcessId] = $p }
$SvcPorPid = @{}
foreach ($s in ($Servicios | Where-Object { $_.ProcessId -gt 0 })) {
    $k = [int]$s.ProcessId
    if (-not $SvcPorPid.ContainsKey($k)) { $SvcPorPid[$k] = @() }
    $SvcPorPid[$k] += $s.Name
}

$FeatInstaladas = @()
$TipoFeat = ''
if ($EsSrvOS -and (Get-Command Get-WindowsFeature -ErrorAction SilentlyContinue)) {
    $FeatInstaladas = @(Get-WindowsFeature | Where-Object { $_.Installed } | Select-Object @{n='Nombre';e={$_.Name}}, @{n='Descripcion';e={$_.DisplayName}})
    $TipoFeat = 'Roles y características de Windows Server'
} else {
    Write-Host '  Leyendo características opcionales de Windows (puede tardar)...' -ForegroundColor Gray
    $FeatInstaladas = @(Get-WindowsOptionalFeature -Online | Where-Object { $_.State -eq 'Enabled' } | Select-Object @{n='Nombre';e={$_.FeatureName}}, @{n='Descripcion';e={''}})
    $TipoFeat = 'Características opcionales de Windows'
}

$Recursos = @(Get-SmbShare | Where-Object { -not $_.Special -and $_.Name -notmatch '\$$' -and $_.Name -notin 'NETLOGON', 'SYSVOL' })
$ImpresorasCompartidas = @(Get-Printer | Where-Object { $_.Shared })

# Detección automática de funciones
$Detectados = [ordered]@{}
foreach ($r in $Catalogo) {
    $ev = @()
    if ($r.Svc) { $ev += @($Servicios | Where-Object { $_.Name -match $r.Svc -and $_.State -eq 'Running' } | ForEach-Object { "servicio $($_.Name)" }) }
    if ($r.Feat) { $ev += @($FeatInstaladas | Where-Object { $_.Nombre -match $r.Feat } | ForEach-Object { "característica $($_.Nombre)" }) }
    if ($r.Clave -eq 'ARCHIVOS' -and $Recursos.Count) { $ev += "$($Recursos.Count) carpeta(s) compartida(s)" }
    if ($r.Clave -eq 'IMPRESION' -and $ImpresorasCompartidas.Count) { $ev += "$($ImpresorasCompartidas.Count) impresora(s) compartida(s)" }
    if ($ev.Count) { $Detectados[$r.Clave] = ($ev | Select-Object -Unique) -join ', ' }
}

# =====================================================================================
#  CUESTIONARIO
# =====================================================================================
function Show-CuestionarioGUI {
    param($Previo, [string]$Motivo = '')
    Add-Type -AssemblyName System.Windows.Forms -ErrorAction Stop
    Add-Type -AssemblyName System.Drawing -ErrorAction Stop
    [System.Windows.Forms.Application]::EnableVisualStyles()

    $f = New-Object System.Windows.Forms.Form
    $f.Text = "Análisis de hardening - $env:COMPUTERNAME"
    $f.ClientSize = New-Object System.Drawing.Size(560, 660)
    $f.StartPosition = 'CenterScreen'
    $f.FormBorderStyle = 'FixedDialog'
    $f.MaximizeBox = $false; $f.MinimizeBox = $false; $f.TopMost = $true
    $f.Font = New-Object System.Drawing.Font('Segoe UI', 9)

    $lbl = New-Object System.Windows.Forms.Label
    $lbl.Text = "Equipo: $env:COMPUTERNAME   -   Análisis de SOLO LECTURA: no modifica nada del equipo.`r`n$Motivo"
    $lbl.Location = '15,8'; $lbl.Size = '530,44'
    $f.Controls.Add($lbl)

    $l1 = New-Object System.Windows.Forms.Label; $l1.Text = 'Cliente / organización:'; $l1.Location = '15,58'; $l1.Size = '200,20'; $f.Controls.Add($l1)
    $txtCliente = New-Object System.Windows.Forms.TextBox; $txtCliente.Location = '215,55'; $txtCliente.Size = '330,22'; $f.Controls.Add($txtCliente)
    $l2 = New-Object System.Windows.Forms.Label; $l2.Text = 'Usuario responsable del equipo:'; $l2.Location = '15,88'; $l2.Size = '200,20'; $f.Controls.Add($l2)
    $txtResp = New-Object System.Windows.Forms.TextBox; $txtResp.Location = '215,85'; $txtResp.Size = '330,22'; $f.Controls.Add($txtResp)

    $grp = New-Object System.Windows.Forms.GroupBox; $grp.Text = 'Tipo de equipo'; $grp.Location = '15,120'; $grp.Size = '530,100'; $f.Controls.Add($grp)
    $rbPC  = New-Object System.Windows.Forms.RadioButton; $rbPC.Text  = 'PC de sobremesa / puesto de trabajo'; $rbPC.Location  = '15,22'; $rbPC.Size  = '480,22'; $grp.Controls.Add($rbPC)
    $rbSrv = New-Object System.Windows.Forms.RadioButton; $rbSrv.Text = 'Servidor'; $rbSrv.Location = '15,46'; $rbSrv.Size = '480,22'; $grp.Controls.Add($rbSrv)
    $rbNAS = New-Object System.Windows.Forms.RadioButton; $rbNAS.Text = 'Sistema de almacenamiento (NAS / SAN / servidor de backup)'; $rbNAS.Location = '15,70'; $rbNAS.Size = '480,22'; $grp.Controls.Add($rbNAS)

    $l3 = New-Object System.Windows.Forms.Label
    $l3.Text = 'Funciones del servidor (marque todas las que tenga). [detectado] = indicio encontrado en el equipo:'
    $l3.Location = '15,230'; $l3.Size = '530,34'; $f.Controls.Add($l3)

    $clb = New-Object System.Windows.Forms.CheckedListBox
    $clb.Location = '15,266'; $clb.Size = '530,330'; $clb.CheckOnClick = $true
    foreach ($r in $Catalogo) {
        $t = $r.Nombre
        if ($Detectados.Contains($r.Clave)) { $t += '   [detectado]' }
        [void]$clb.Items.Add($t)
    }
    $f.Controls.Add($clb)

    $rbSrv.Add_CheckedChanged({ $clb.Enabled = $rbSrv.Checked })
    if ($Previo) {
        # Datos del registro anterior precargados
        $txtCliente.Text = [string]$Previo.Cliente; $txtResp.Text = [string]$Previo.Responsable
        switch ($Previo.Tipo) { 'SERVIDOR' { $rbSrv.Checked = $true } 'NAS' { $rbNAS.Checked = $true } default { $rbPC.Checked = $true } }
        for ($i = 0; $i -lt $Catalogo.Count; $i++) { if (@($Previo.Roles) -contains $Catalogo[$i].Clave) { $clb.SetItemChecked($i, $true) } }
    } elseif ($EsSrvOS) { $rbSrv.Checked = $true } else { $rbPC.Checked = $true }
    $clb.Enabled = $rbSrv.Checked

    $ok = New-Object System.Windows.Forms.Button; $ok.Text = 'Analizar'; $ok.Location = '355,612'; $ok.Size = '90,30'; $ok.DialogResult = 'OK'
    $ca = New-Object System.Windows.Forms.Button; $ca.Text = 'Cancelar'; $ca.Location = '455,612'; $ca.Size = '90,30'; $ca.DialogResult = 'Cancel'
    $f.Controls.Add($ok); $f.Controls.Add($ca); $f.AcceptButton = $ok; $f.CancelButton = $ca

    if ($f.ShowDialog() -ne [System.Windows.Forms.DialogResult]::OK) { return $null }

    $tipo = if ($rbSrv.Checked) { 'SERVIDOR' } elseif ($rbNAS.Checked) { 'NAS' } else { 'PC' }
    $roles = @()
    if ($tipo -eq 'SERVIDOR') { foreach ($i in $clb.CheckedIndices) { $roles += $Catalogo[$i].Clave } }
    [pscustomobject]@{ Cliente = $txtCliente.Text.Trim(); Responsable = $txtResp.Text.Trim(); Tipo = $tipo; Roles = $roles }
}

function Show-CuestionarioConsola {
    param($Previo, [string]$Motivo = '')
    Write-Host ''
    Write-Host '  CUESTIONARIO (el análisis es de solo lectura)' -ForegroundColor Yellow
    if ($Motivo) { Write-Host "  $Motivo" -ForegroundColor Yellow }
    if ($Previo) { Write-Host "  Registro anterior: $($Previo.Cliente) / $($Previo.Responsable) / $($Previo.Tipo) / $(@($Previo.Roles) -join ',')  (Enter = mantener)" }
    $cli  = Read-Host '  Cliente / organización'
    if (-not $cli -and $Previo) { $cli = [string]$Previo.Cliente }
    $resp = Read-Host '  Usuario responsable del equipo'
    if (-not $resp -and $Previo) { $resp = [string]$Previo.Responsable }
    Write-Host '  Tipo de equipo:  1) PC de sobremesa   2) Servidor   3) Sistema de almacenamiento (NAS/SAN/backup)'
    do {
        $t = Read-Host '  Elija 1, 2 o 3'
        if (-not $t -and $Previo) { $t = @{ PC = '1'; SERVIDOR = '2'; NAS = '3' }[[string]$Previo.Tipo] }
    } while ($t -notin '1', '2', '3')
    $tipo = @{ '1' = 'PC'; '2' = 'SERVIDOR'; '3' = 'NAS' }[$t]
    $roles = @()
    if ($tipo -eq 'SERVIDOR') {
        Write-Host '  Funciones del servidor ([detectado] = indicio encontrado en el equipo):'
        for ($i = 0; $i -lt $Catalogo.Count; $i++) {
            $d = if ($Detectados.Contains($Catalogo[$i].Clave)) { '  [detectado]' } else { '' }
            Write-Host ('   {0,2}) {1}{2}' -f ($i + 1), $Catalogo[$i].Nombre, $d)
        }
        $sel = Read-Host '  Números separados por comas (ej. 1,3,7)'
        if (-not $sel -and $Previo) { $roles = @($Previo.Roles | Where-Object { $_ }) }
        foreach ($n in ($sel -split '[,; ]+')) { if ($n -match '^\d+$' -and [int]$n -ge 1 -and [int]$n -le $Catalogo.Count) { $roles += $Catalogo[[int]$n - 1].Clave } }
    }
    [pscustomobject]@{ Cliente = $cli; Responsable = $resp; Tipo = $tipo; Roles = @($roles | Select-Object -Unique) }
}

# ---------- Registro del equipo (se pregunta solo la primera vez o si algo ha cambiado) ----------
function Get-Huella {
    [pscustomobject]@{
        Equipo      = $env:COMPUTERNAME
        MachineGuid = [string](Get-RegValor 'HKLM:\SOFTWARE\Microsoft\Cryptography' 'MachineGuid')
        SerieBIOS   = [string]((Get-CimInstance Win32_BIOS).SerialNumber).Trim()
    }
}
function Save-Registro {
    param($R)
    try {
        if (-not (Test-Path $CarpetaSalida)) {
            New-Item -ItemType Directory -Path $CarpetaSalida -Force | Out-Null
            # El informe contiene información sensible: acceso solo para Administradores, SYSTEM y quien lo ejecuta
            $yo = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
            $null = icacls $CarpetaSalida /inheritance:r /grant:r '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' "*${yo}:(OI)(CI)F" 2>$null
        }
        $obj = [ordered]@{
            Version = 1; Equipo = $Huella.Equipo; MachineGuid = $Huella.MachineGuid; SerieBIOS = $Huella.SerieBIOS
            Cliente = $R.Cliente; Responsable = $R.Responsable; Tipo = $R.Tipo; Roles = @($R.Roles)
            RolesDetectados = @($Detectados.Keys); Registrado = (Get-Date).ToString('yyyy-MM-dd HH:mm'); RegistradoPor = "$env:USERDOMAIN\$env:USERNAME"
        }
        [IO.File]::WriteAllText($RutaRegistro, ($obj | ConvertTo-Json -Depth 3), (New-Object System.Text.UTF8Encoding $true))
        return $true
    } catch { Write-Host "  No se pudo guardar el registro del equipo: $($_.Exception.Message)" -ForegroundColor Red; return $false }
}

function Get-NombreRol { param([string]$Clave) ($Catalogo | Where-Object { $_.Clave -eq $Clave }).Nombre }
$Huella = Get-Huella
$Previo = $null
if (Test-Path $RutaRegistro) { try { $Previo = Get-Content $RutaRegistro -Raw -Encoding UTF8 | ConvertFrom-Json } catch { $Previo = $null } }
$DetAhora = @($Detectados.Keys | Sort-Object)
$Motivo = ''
$EstadoRegistro = ''
if (-not $Previo) { $Motivo = 'Primera ejecución en este equipo: indique sus datos (solo se preguntará esta vez).' }
else {
    $difId = @()
    if ($Previo.Equipo -ne $Huella.Equipo) { $difId += "nombre ($($Previo.Equipo) -> $($Huella.Equipo))" }
    if ($Previo.MachineGuid -and $Previo.MachineGuid -ne $Huella.MachineGuid) { $difId += 'MachineGuid' }
    if ($Previo.SerieBIOS -and $Previo.SerieBIOS -ne $Huella.SerieBIOS) { $difId += "nº de serie ($($Previo.SerieBIOS) -> $($Huella.SerieBIOS))" }
    $detAntes = @($Previo.RolesDetectados | Where-Object { $_ } | Sort-Object)
    $nuevas = @($DetAhora | Where-Object { $detAntes -notcontains $_ })
    $quitadas = @($detAntes | Where-Object { $DetAhora -notcontains $_ })
    if ($difId.Count) { $Motivo = 'El equipo NO coincide con el registrado: ' + ($difId -join ', ') + '. Revise los datos.' }
    elseif ($nuevas.Count -or $quitadas.Count) {
        $txt = @(); if ($nuevas.Count) { $txt += 'nuevas: ' + (($nuevas | ForEach-Object { Get-NombreRol $_ }) -join ', ') }
        if ($quitadas.Count) { $txt += 'ya no están: ' + (($quitadas | ForEach-Object { Get-NombreRol $_ }) -join ', ') }
        $Motivo = 'Han cambiado las funciones detectadas desde el registro (' + ($txt -join '; ') + '). Revise los datos.'
    }
}

$Resp = $null
$Guardar = $false
if ($Tipo) {
    # Parámetros explícitos (despliegue por RMM/GPO): se usan y se registran
    $rl = @()
    if ($Tipo -eq 'SERVIDOR') { $rl = @($Roles -split '[,; ]+' | Where-Object { $_ } | ForEach-Object { $_.ToUpper() } | Where-Object { $Catalogo.Clave -contains $_ }) }
    $Resp = [pscustomobject]@{ Cliente = $Cliente; Responsable = $Responsable; Tipo = $Tipo; Roles = $rl }
    $SinVentana = $true; $Guardar = $true
    $EstadoRegistro = 'Registrado por parámetros en esta ejecución'
} elseif ($Previo -and -not $Motivo -and -not $Reconfigurar) {
    # Mismo equipo y sin cambios: no se pregunta
    $Resp = [pscustomobject]@{ Cliente = [string]$Previo.Cliente; Responsable = [string]$Previo.Responsable; Tipo = [string]$Previo.Tipo; Roles = @($Previo.Roles | Where-Object { $_ }) }
    $EstadoRegistro = "Equipo registrado el $($Previo.Registrado) por $($Previo.RegistradoPor) (sin cuestionario)"
    Write-Host "  Equipo ya registrado ($($Previo.Registrado)): se usan los datos guardados, sin cuestionario." -ForegroundColor Gray
} elseif ($Interactivo) {
    if ($Reconfigurar -and -not $Motivo) { $Motivo = 'Reconfiguración solicitada: revise los datos del equipo.' }
    if (-not $SinVentana) {
        try { $Resp = Show-CuestionarioGUI -Previo $Previo -Motivo $Motivo; if ($null -eq $Resp) { Write-Host '  Cancelado por el usuario.' -ForegroundColor Yellow; exit } }
        catch { Write-Host '  No se puede mostrar la ventana; se usa el cuestionario en consola.' -ForegroundColor Yellow; $Resp = $null }
    }
    if ($null -eq $Resp) { $Resp = Show-CuestionarioConsola -Previo $Previo -Motivo $Motivo }
    $Guardar = $true
    $EstadoRegistro = $(if ($Previo) { 'Registro actualizado en esta ejecución' } else { 'Equipo registrado en esta ejecución' })
} else {
    # Ejecución desatendida sin registro válido: no se puede preguntar
    if ($Previo) {
        $Resp = [pscustomobject]@{ Cliente = [string]$Previo.Cliente; Responsable = [string]$Previo.Responsable; Tipo = [string]$Previo.Tipo; Roles = @($Previo.Roles | Where-Object { $_ }) }
        $EstadoRegistro = "Se usan los datos registrados el $($Previo.Registrado), pero: $Motivo"
    } else {
        $tAuto = if ($EsSrvOS) { 'SERVIDOR' } else { 'PC' }
        $Resp = [pscustomobject]@{ Cliente = ''; Responsable = ''; Tipo = $tAuto; Roles = $(if ($tAuto -eq 'SERVIDOR') { $DetAhora } else { @() }) }
        $EstadoRegistro = 'EQUIPO SIN REGISTRAR: se han usado el tipo y las funciones detectados automáticamente'
    }
}
if ($Guardar) { if (Save-Registro $Resp) { Write-Host "  Datos del equipo guardados en $RutaRegistro" -ForegroundColor Gray } }

$TipoEquipo = $Resp.Tipo
$RolesDecl  = @($Resp.Roles)
if ($TipoEquipo -eq 'NAS') { $RolesDecl = @('ARCHIVOS', 'BACKUP') }
$TipoTexto  = @{ PC = 'PC de sobremesa / puesto de trabajo'; SERVIDOR = 'Servidor'; NAS = 'Sistema de almacenamiento (NAS/SAN/backup)' }[$TipoEquipo]
$EsServidorDecl = $TipoEquipo -ne 'PC'
function Test-Rol { param([string]$Lista) foreach ($x in ($Lista -split ',')) { if ($x -and $RolesDecl -contains $x) { return $true } }; return $false }

Write-Host ''
Write-Host '  Analizando el equipo...' -ForegroundColor Green

# =====================================================================================
#  1. SISTEMA OPERATIVO
# =====================================================================================
Paso 'Sistema operativo y actualizaciones'
Add-Titulo '1. SISTEMA OPERATIVO Y ACTUALIZACIONES'
try {
    $ubr  = $CV.UBR
    $dver = if ($CV.DisplayVersion) { $CV.DisplayVersion } else { $CV.ReleaseId }
    $edic = $CV.EditionID
    Add-Dato 'Sistema operativo' $OS.Caption
    Add-Dato 'Edición' $edic
    Add-Dato 'Versión' ("{0}  (compilación {1}.{2})" -f $dver, $Build, $ubr)
    Add-Dato 'Arquitectura' $OS.OSArchitecture
    Add-Dato 'Rol según Windows' (@{ 1 = 'Estación de trabajo'; 2 = 'Controlador de dominio'; 3 = 'Servidor miembro / independiente' }[[int]$OS.ProductType])
    Add-Dato 'Instalado el' (Format-Fecha $OS.InstallDate)
    Add-Dato 'Último arranque' ("{0}  (encendido hace {1:N0} días)" -f $OS.LastBootUpTime.ToString('yyyy-MM-dd HH:mm'), ((Get-Date) - $OS.LastBootUpTime).TotalDays)
    Add-Dato 'Dominio / grupo de trabajo' $(if ($CS.PartOfDomain) { "Dominio $($CS.Domain)" } else { "Grupo de trabajo $($CS.Workgroup)" })
    Add-Dato 'Fabricante / modelo' ("{0} {1}" -f $CS.Manufacturer, $CS.Model)
    $virt = if ($CS.Model -match 'Virtual|VMware|KVM|QEMU|HVM|Xen|VirtualBox' -or $CS.Manufacturer -match 'VMware|QEMU|Xen|innotek') { 'Sí (máquina virtual)' } else { 'No (físico)' }
    Add-Dato 'Virtualizado' $virt

    # Ciclo de vida (fechas conocidas a 2026-11; verificar en https://learn.microsoft.com/lifecycle)
    $ent  = $edic -match 'Enterprise|Education|IoT'
    $ltsc = $edic -match 'EnterpriseS|LTSC|LTSB'
    $fin = $null; $nombreCiclo = ''
    if ($EsSrvOS) {
        switch ($Build) {
            { $_ -lt 9200 }          { $fin = '2020-01-14'; $nombreCiclo = 'Windows Server 2008 / 2008 R2' }
            { $_ -in 9200, 9600 }    { $fin = '2023-10-10'; $nombreCiclo = 'Windows Server 2012 / 2012 R2' }
            14393                    { $fin = '2027-01-12'; $nombreCiclo = 'Windows Server 2016' }
            17763                    { $fin = '2029-01-09'; $nombreCiclo = 'Windows Server 2019' }
            20348                    { $fin = '2031-10-14'; $nombreCiclo = 'Windows Server 2022' }
            26100                    { $fin = '2034-10-10'; $nombreCiclo = 'Windows Server 2025' }
        }
    } elseif ($ltsc) {
        switch ($Build) {
            17763 { $fin = '2029-01-09'; $nombreCiclo = 'Windows 10 Enterprise LTSC 2019' }
            19044 { $fin = $(if ($edic -match 'IoT') { '2032-01-13' } else { '2027-01-12' }); $nombreCiclo = 'Windows 10 LTSC 2021' }
            26100 { $fin = $(if ($edic -match 'IoT') { '2034-10-10' } else { '2029-10-09' }); $nombreCiclo = 'Windows 11 LTSC 2024' }
        }
    } else {
        switch ($Build) {
            { $_ -lt 19045 } { $fin = '2024-06-11'; $nombreCiclo = 'Windows 10 (versión antigua)' }
            19045 { $fin = '2025-10-14'; $nombreCiclo = 'Windows 10 22H2 (fin de soporte; solo ESU de pago)' }
            22000 { $fin = $(if ($ent) { '2024-10-08' } else { '2023-10-10' }); $nombreCiclo = 'Windows 11 21H2' }
            22621 { $fin = $(if ($ent) { '2025-10-14' } else { '2024-10-08' }); $nombreCiclo = 'Windows 11 22H2' }
            22631 { $fin = $(if ($ent) { '2026-11-10' } else { '2025-11-11' }); $nombreCiclo = 'Windows 11 23H2' }
            26100 { $fin = $(if ($ent) { '2027-10-12' } else { '2026-10-13' }); $nombreCiclo = 'Windows 11 24H2' }
            26200 { $fin = $(if ($ent) { '2028-10-10' } else { '2027-10-12' }); $nombreCiclo = 'Windows 11 25H2' }
        }
    }
    Add-Sub 'Soporte del fabricante'
    if ($fin) {
        $finD = [datetime]$fin
        Add-Dato 'Ciclo de vida' "$nombreCiclo - fin de soporte: $fin"
        if ($finD -lt $Hoy) {
            Add-Hallazgo ALTO 'Sistema operativo' "Sistema operativo SIN SOPORTE ($nombreCiclo)" "fin de soporte $fin; ya no recibe parches de seguridad" $ENS.Parches 'Planificar la migración a una versión soportada o contratar actualizaciones extendidas (ESU).'
        } elseif (($finD - $Hoy).TotalDays -lt 365) {
            Add-Hallazgo MEDIO 'Sistema operativo' "El soporte del sistema operativo termina pronto ($nombreCiclo)" "fin de soporte $fin" $ENS.Parches 'Planificar la migración antes de la fecha de fin de soporte.'
        } else { Add-OK "Sistema operativo con soporte hasta $fin" }
    } else {
        Add-Hallazgo INFO 'Sistema operativo' 'No se reconoce la compilación para calcular el fin de soporte' "compilación $Build" $ENS.Parches 'Verificar manualmente el ciclo de vida en learn.microsoft.com/lifecycle.'
    }

    # Últimas actualizaciones
    Add-Sub 'Actualizaciones de Windows'
    $ultima = $null; $histOK = @()
    try {
        $ses  = New-Object -ComObject Microsoft.Update.Session
        $srch = $ses.CreateUpdateSearcher()
        $n    = $srch.GetTotalHistoryCount()
        if ($n -gt 0) {
            $histOK = @($srch.QueryHistory(0, [Math]::Min($n, 300)) | Where-Object {
                $_.ResultCode -eq 2 -and $_.Title -and $_.Title -notmatch 'Defender|Security Intelligence|inteligencia de seguridad|antimalware|Malicious Software|software malintencionado' })
            $ultima = ($histOK | Sort-Object Date -Descending | Select-Object -First 1)
        }
    } catch {}
    $hf = @(Get-HotFix | Where-Object { $_.InstalledOn } | Sort-Object InstalledOn -Descending)
    $fechaUlt = $null
    if ($ultima) { $fechaUlt = $ultima.Date.ToLocalTime() }
    if ($hf.Count -and (-not $fechaUlt -or $hf[0].InstalledOn -gt $fechaUlt)) { $fechaUlt = $hf[0].InstalledOn }
    if ($fechaUlt) {
        $dias = [int]($Hoy - $fechaUlt.Date).TotalDays
        Add-Dato 'Última actualización instalada' ("{0}  (hace {1} días)" -f $fechaUlt.ToString('yyyy-MM-dd'), $dias)
        if ($ultima) { Add-Dato 'Descripción' $ultima.Title }
        if ($dias -gt 90)     { Add-Hallazgo ALTO  'Actualizaciones' "Sin actualizar desde hace $dias días" "última: $($fechaUlt.ToString('yyyy-MM-dd'))" $ENS.Parches 'Aplicar las actualizaciones acumulativas pendientes y revisar Windows Update/WSUS.' }
        elseif ($dias -gt 45) { Add-Hallazgo MEDIO 'Actualizaciones' "Sin actualizar desde hace $dias días" "última: $($fechaUlt.ToString('yyyy-MM-dd'))" $ENS.Parches 'Aplicar la actualización acumulativa del último mes.' }
        else { Add-OK "Actualizado recientemente (hace $dias días)" }
    } else {
        Add-Hallazgo MEDIO 'Actualizaciones' 'No se ha podido determinar la fecha de la última actualización' '' $ENS.Parches 'Revisar el historial de Windows Update manualmente.'
    }
    if ($hf.Count) {
        Add-Linea '   Últimos parches (KB):'
        Add-Tabla ($hf | Select-Object -First 8 | Select-Object @{n='KB';e={$_.HotFixID}}, @{n='Tipo';e={$_.Description}}, @{n='Instalado';e={Format-Fecha $_.InstalledOn}})
    }
    $pendReinicio = (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or
                    (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')
    if ($pendReinicio) { Add-Hallazgo BAJO 'Actualizaciones' 'Reinicio pendiente para completar actualizaciones' '' $ENS.Parches 'Programar un reinicio para terminar de aplicar los parches.' }
    $noAuto = Get-RegValor 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU' 'NoAutoUpdate'
    $wsus   = Get-RegValor 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate' 'WUServer'
    if ($wsus) { Add-Dato 'Servidor de actualizaciones (WSUS)' $wsus }
    if ($noAuto -eq 1) { Add-Hallazgo MEDIO 'Actualizaciones' 'Las actualizaciones automáticas están desactivadas por directiva' 'NoAutoUpdate = 1' $ENS.Parches 'Asegurar que existe un proceso alternativo de parcheo (WSUS, RMM...) o activar las actualizaciones.' }
    $wu = $Servicios | Where-Object { $_.Name -eq 'wuauserv' }
    if ($wu -and $wu.StartMode -eq 'Disabled') { Add-Hallazgo MEDIO 'Actualizaciones' 'El servicio Windows Update está deshabilitado' '' $ENS.Parches 'Confirmar que el equipo se parchea por otra vía.' }
} catch { Add-ErrorSeccion $_ }

# =====================================================================================
#  2. CARACTERÍSTICAS DE WINDOWS Y COMPONENTES HEREDADOS
# =====================================================================================
Paso 'Características de Windows'
Add-Titulo "2. CARACTERÍSTICAS DE WINDOWS (las vulnerables van marcadas)"
try {
    Add-Linea "   Origen: $TipoFeat. Total habilitadas: $($FeatInstaladas.Count)"
    Add-Sub 'Componentes heredados y protocolos inseguros'
    $vulnEncontradas = 0
    foreach ($fv in $FeatVulnerables) {
        foreach ($fi in ($FeatInstaladas | Where-Object { $_.Nombre -match $fv.P })) {
            $vulnEncontradas++
            Add-Hallazgo $fv.S 'Características de Windows' "Habilitado: $($fi.Nombre)" $fv.D $ENS.Config 'Deshabilitar o desinstalar la característica si no es imprescindible.'
        }
    }

    # SMBv1 en ejecución (además de la característica)
    $smbSrv = Get-SmbServerConfiguration
    if ($smbSrv -and $smbSrv.EnableSMB1Protocol) { $vulnEncontradas++; Add-Hallazgo ALTO 'Características de Windows' 'SMBv1 ACTIVO en el servidor SMB' 'EnableSMB1Protocol = True' $ENS.Config 'Deshabilitar SMBv1 (Set-SmbServerConfiguration -EnableSMB1Protocol $false) tras comprobar que nada lo usa.' }
    $mrx10 = Get-Service -Name mrxsmb10 -ErrorAction SilentlyContinue
    if ($mrx10 -and $mrx10.StartType -ne 'Disabled') { $vulnEncontradas++; Add-Hallazgo MEDIO 'Características de Windows' 'Controlador cliente SMBv1 (mrxsmb10) habilitado' "inicio: $($mrx10.StartType)" $ENS.Config 'Deshabilitar el cliente SMBv1.' }

    # PowerShell
    $psMotor2 = Get-RegValor 'HKLM:\SOFTWARE\Microsoft\PowerShell\1\PowerShellEngine' 'PowerShellVersion'
    $psMotor5 = Get-RegValor 'HKLM:\SOFTWARE\Microsoft\PowerShell\3\PowerShellEngine' 'PowerShellVersion'
    $pwsh7    = @(Get-ChildItem 'C:\Program Files\PowerShell\*\pwsh.exe' -ErrorAction SilentlyContinue | ForEach-Object { $_.VersionInfo.ProductVersion })
    $psV2Feat = $FeatInstaladas | Where-Object { $_.Nombre -match '^(PowerShell-V2|MicrosoftWindowsPowerShellV2|MicrosoftWindowsPowerShellV2Root)$' }
    Add-Sub 'Versiones de PowerShell'
    Add-Dato 'PowerShell en uso' $PSVersionTable.PSVersion.ToString()
    Add-Dato 'Motor PowerShell 5.x' $(if ($psMotor5) { $psMotor5 } else { 'no detectado' })
    Add-Dato 'Motor PowerShell 1.0/2.0 (heredado)' $(if ($psV2Feat) { "HABILITADO ($psMotor2)" } else { 'no habilitado' })
    Add-Dato 'PowerShell 7 (pwsh)' $(if ($pwsh7) { $pwsh7 -join ', ' } else { 'no instalado' })
    if (-not $psV2Feat) { Add-OK 'PowerShell 1.0/2.0 no está habilitado' }

    if ($FeatInstaladas.Count -eq 0) {
        Add-Hallazgo INFO 'Características de Windows' 'No se ha podido leer la lista de características' $(if (-not $EsAdmin) { 'requiere ejecutar como administrador' } else { '' }) $ENS.Config 'Repetir el análisis como administrador.'
    } elseif ($vulnEncontradas -eq 0) { Add-OK 'No se han encontrado características heredadas o inseguras habilitadas' }

    Add-Sub "Listado de características habilitadas ($($FeatInstaladas.Count))"
    foreach ($fi in ($FeatInstaladas | Sort-Object Nombre)) {
        $marca = '      '
        foreach ($fv in $FeatVulnerables) { if ($fi.Nombre -match $fv.P) { $marca = '  >>> '; break } }
        $desc = if ($fi.Descripcion) { "  ($($fi.Descripcion))" } else { '' }
        Add-Linea ("{0}{1}{2}" -f $marca, $fi.Nombre, $desc)
    }
    Add-Linea '   (">>>" = característica vulnerable u obsoleta)'
} catch { Add-ErrorSeccion $_ }

# =====================================================================================
#  3. HARDWARE Y RENDIMIENTO
# =====================================================================================
Paso 'Hardware, CPU, RAM, vídeo y discos'
Add-Titulo '3. HARDWARE Y RENDIMIENTO (CPU, RAM, VÍDEO, DISCOS)'
try {
    $cpus = @(Get-CimInstance Win32_Processor)
    $nLog = [int]$CS.NumberOfLogicalProcessors
    $muestras = @()
    for ($i = 0; $i -lt 3; $i++) {
        $v = (Get-CimInstance Win32_PerfFormattedData_PerfOS_Processor -Filter "Name='_Total'").PercentProcessorTime
        if ($null -ne $v) { $muestras += [double]$v }
        Start-Sleep -Milliseconds 700
    }
    $cargaCPU = if ($muestras.Count) { [Math]::Round(($muestras | Measure-Object -Average).Average, 1) } else { ($cpus | Measure-Object LoadPercentage -Average).Average }
    Add-Sub 'Procesador'
    foreach ($c in $cpus) { Add-Dato 'Modelo' ($c.Name.Trim()) }
    Add-Dato 'Núcleos / hilos' ("{0} / {1}" -f ($cpus | Measure-Object NumberOfCores -Sum).Sum, $nLog)
    Add-Dato 'Uso de CPU actual' ("{0} %" -f $cargaCPU)
    if ($cargaCPU -ge 90)     { Add-Hallazgo MEDIO 'Rendimiento' "Uso de CPU muy alto ($cargaCPU %)" '' $ENS.Capacidad 'Revisar los procesos que más consumen (apartado 4).' }
    elseif ($cargaCPU -ge 75) { Add-Hallazgo BAJO  'Rendimiento' "Uso de CPU alto ($cargaCPU %)" '' $ENS.Capacidad 'Vigilar la tendencia de uso de CPU.' }

    Add-Sub 'Memoria RAM'
    $ramTot = [double]$OS.TotalVisibleMemorySize * 1KB
    $ramLib = [double]$OS.FreePhysicalMemory * 1KB
    $ramPct = [Math]::Round((($ramTot - $ramLib) / $ramTot) * 100, 1)
    Add-Dato 'RAM total' (Format-GB $ramTot)
    Add-Dato 'RAM en uso' ("{0}  ({1} %)" -f (Format-GB ($ramTot - $ramLib)), $ramPct)
    Add-Dato 'RAM libre' (Format-GB $ramLib)
    $pf = @(Get-CimInstance Win32_PageFileUsage)
    foreach ($p in $pf) { Add-Dato 'Archivo de paginación' ("{0}: {1} MB (uso {2} MB, pico {3} MB)" -f $p.Name, $p.AllocatedBaseSize, $p.CurrentUsage, $p.PeakUsage) }
    if ($ramPct -ge 90)     { Add-Hallazgo MEDIO 'Rendimiento' "Uso de RAM muy alto ($ramPct %)" '' $ENS.Capacidad 'Revisar procesos con más consumo o ampliar memoria.' }
    elseif ($ramPct -ge 80) { Add-Hallazgo BAJO  'Rendimiento' "Uso de RAM alto ($ramPct %)" '' $ENS.Capacidad 'Vigilar la tendencia de uso de memoria.' }

    Add-Sub 'Tarjeta(s) de vídeo'
    $claseVideo = 'HKLM:\SYSTEM\CurrentControlSet\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}'
    $regVideo = @(Get-ChildItem $claseVideo -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match '^\d{4}$' } | ForEach-Object { Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue })
    $gpuMemUso = $null
    try { $gpuMemUso = (Get-CimInstance Win32_PerfFormattedData_GPUPerformanceCounters_GPUAdapterMemory -ErrorAction Stop | Measure-Object DedicatedUsage -Sum).Sum } catch {}
    $gpuUso = $null
    try { $gpuUso = [Math]::Min(100, [Math]::Round((Get-CimInstance Win32_PerfFormattedData_GPUPerformanceCounters_GPUEngine -ErrorAction Stop | Where-Object { $_.Name -match 'engtype_3D' } | Measure-Object UtilizationPercentage -Sum).Sum, 1)) } catch {}
    $gpus = @(Get-CimInstance Win32_VideoController)
    foreach ($g in $gpus) {
        $reg = $regVideo | Where-Object { $_.DriverDesc -eq $g.Name } | Select-Object -First 1
        $mem = $null
        if ($reg) {
            $mem = $reg.'HardwareInformation.qwMemorySize'
            if (-not $mem) { $m = $reg.'HardwareInformation.MemorySize'; if ($m -is [byte[]]) { $mem = [BitConverter]::ToUInt32($m, 0) } elseif ($m) { $mem = $m } }
        }
        if (-not $mem) { $mem = $g.AdapterRAM }
        Add-Dato 'Adaptador' $g.Name
        Add-Dato '   Memoria de vídeo dedicada' $(if ($mem) { Format-GB ([double]$mem) } else { 'n/d (compartida o no informada)' })
        Add-Dato '   Controlador' ("{0} ({1})" -f $g.DriverVersion, (Format-Fecha $g.DriverDate))
        Add-Dato '   Resolución' $(if ($g.CurrentHorizontalResolution) { "$($g.CurrentHorizontalResolution) x $($g.CurrentVerticalResolution)" } else { 'n/d' })
    }
    if ($null -ne $gpuMemUso) { Add-Dato 'Memoria de vídeo en uso (total)' (Format-GB ([double]$gpuMemUso)) }
    if ($null -ne $gpuUso)    { Add-Dato 'Uso de GPU 3D actual' ("{0} %" -f $gpuUso) }

    Add-Sub 'Discos'
    $discos = @(Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3')
    $cifrado = @{}
    try {
        foreach ($v in (Get-CimInstance -Namespace 'root\cimv2\Security\MicrosoftVolumeEncryption' -ClassName Win32_EncryptableVolume -ErrorAction Stop)) {
            $cifrado[$v.DriveLetter] = switch ([int]$v.ProtectionStatus) { 1 { 'BitLocker ACTIVO' } 0 { 'Sin cifrar / suspendido' } default { 'Desconocido' } }
        }
    } catch {}
    $tablaDiscos = foreach ($d in $discos) {
        $pctLibre = if ($d.Size) { [Math]::Round(($d.FreeSpace / $d.Size) * 100, 1) } else { 0 }
        [pscustomobject]@{
            Unidad = $d.DeviceID; Etiqueta = $d.VolumeName; Sistema = $d.FileSystem
            Tamaño = Format-GB $d.Size; Libre = Format-GB $d.FreeSpace; '% libre' = $pctLibre
            Cifrado = $(if ($cifrado.ContainsKey($d.DeviceID)) { $cifrado[$d.DeviceID] } else { 'BitLocker no disponible' })
        }
    }
    Add-Tabla $tablaDiscos
    foreach ($d in $tablaDiscos) {
        if ($d.'% libre' -lt 10)     { Add-Hallazgo MEDIO 'Rendimiento' "Disco $($d.Unidad) casi lleno ($($d.'% libre') % libre)" $d.Libre $ENS.Capacidad 'Liberar espacio o ampliar el volumen.' }
        elseif ($d.'% libre' -lt 20) { Add-Hallazgo BAJO  'Rendimiento' "Disco $($d.Unidad) con poco espacio ($($d.'% libre') % libre)" $d.Libre $ENS.Capacidad 'Vigilar el crecimiento del volumen.' }
    }
    $sysDrive = $env:SystemDrive
    if ($cifrado.Count -eq 0) {
        Add-Hallazgo INFO 'Cifrado' 'No se ha podido comprobar BitLocker' $(if (-not $EsAdmin) { 'requiere ejecutar como administrador' } else { 'BitLocker no instalado en este sistema' }) $ENS.Soportes 'Verificar el cifrado manualmente (manage-bde -status).'
    } elseif (-not ($cifrado[$sysDrive] -eq 'BitLocker ACTIVO')) {
        if ($TipoEquipo -eq 'PC') { Add-Hallazgo MEDIO 'Cifrado' "La unidad del sistema ($sysDrive) no está cifrada" '' $ENS.Portatil 'Activar BitLocker en los puestos de trabajo, especialmente portátiles.' }
        else { Add-Hallazgo BAJO 'Cifrado' "La unidad del sistema ($sysDrive) no está cifrada" '' $ENS.Soportes 'Valorar el cifrado si el servidor no está en un CPD con control de acceso físico.' }
    }
} catch { Add-ErrorSeccion $_ }

# =====================================================================================
#  4. PROCESOS
# =====================================================================================
Paso 'Procesos que más recursos consumen'
Add-Titulo '4. PROCESOS EN EJECUCIÓN (los que más consumen)'
try {
    function Get-Propietario { param($P) try { $o = Invoke-CimMethod -InputObject $P -MethodName GetOwner -ErrorAction Stop; if ($o.User) { "$($o.Domain)\$($o.User)" } else { '' } } catch { '' } }
    $null = Get-CimInstance Win32_PerfFormattedData_PerfProc_Process
    Start-Sleep -Seconds 1
    $perf = @(Get-CimInstance Win32_PerfFormattedData_PerfProc_Process | Where-Object { $_.Name -notin '_Total', 'Idle' -and $_.IDProcess -ne 0 })
    Add-Linea ("   Procesos en ejecución: {0}" -f $Procesos.Count)

    Add-Sub 'Top 10 por uso de CPU'
    Add-Tabla ($perf | Sort-Object PercentProcessorTime -Descending | Select-Object -First 10 | ForEach-Object {
        $p = $ProcIdx[[int]$_.IDProcess]
        [pscustomobject]@{
            PID = $_.IDProcess; Proceso = $(if ($p) { $p.Name } else { $_.Name })
            'CPU %' = [Math]::Round($_.PercentProcessorTime / [Math]::Max(1, $nLog), 1)
            'RAM MB' = [Math]::Round($_.WorkingSetPrivate / 1MB, 0)
            Usuario = $(if ($p) { Get-Propietario $p } else { '' })
            Ruta = $(if ($p) { $p.ExecutablePath } else { '' })
        } })

    Add-Sub 'Top 10 por uso de memoria RAM'
    Add-Tabla ($Procesos | Sort-Object WorkingSetSize -Descending | Select-Object -First 10 | ForEach-Object {
        [pscustomobject]@{
            PID = $_.ProcessId; Proceso = $_.Name; 'RAM MB' = [Math]::Round($_.WorkingSetSize / 1MB, 0)
            Usuario = Get-Propietario $_; Ruta = $_.ExecutablePath
        } })

    Add-Sub 'Procesos ejecutándose desde ubicaciones sospechosas'
    $sosp = @($Procesos | Where-Object { $_.ExecutablePath -match '\\(Temp|Tmp|Downloads|Descargas)\\|\\Users\\Public\\|\\ProgramData\\[^\\]+\.exe$|\\\$Recycle' })
    if ($sosp.Count) {
        foreach ($p in $sosp) { Add-Hallazgo MEDIO 'Procesos' "Proceso en ubicación temporal o pública: $($p.Name)" $p.ExecutablePath $ENS.Malware 'Verificar el origen del ejecutable; los programas legítimos no suelen ejecutarse desde Temp, Descargas o Public.' }
    } else { Add-OK 'Ningún proceso se ejecuta desde carpetas temporales, de descargas o públicas' }
    if ($EsServidorDecl) {
        $appdata = @($Procesos | Where-Object { $_.ExecutablePath -match '\\AppData\\' } | Select-Object -ExpandProperty Name -Unique)
        if ($appdata.Count) { Add-Hallazgo BAJO 'Procesos' "Procesos de usuario ejecutándose desde AppData en un servidor ($($appdata.Count))" (($appdata | Select-Object -First 10) -join ', ') $ENS.Config 'En servidores no deberían ejecutarse aplicaciones instaladas por usuario.' }
    }
} catch { Add-ErrorSeccion $_ }

# =====================================================================================
#  5. PUERTOS
# =====================================================================================
Paso 'Puertos abiertos'
Add-Titulo '5. PUERTOS ABIERTOS (en escucha)'
try {
    $filas = @()
    foreach ($c in (Get-NetTCPConnection -State Listen)) {
        $filas += [pscustomobject]@{ Proto = 'TCP'; Dir = $c.LocalAddress; Puerto = [int]$c.LocalPort; PID = [int]$c.OwningProcess }
    }
    foreach ($c in (Get-NetUDPEndpoint | Where-Object { $_.LocalPort -lt 49152 })) {
        $filas += [pscustomobject]@{ Proto = 'UDP'; Dir = $c.LocalAddress; Puerto = [int]$c.LocalPort; PID = [int]$c.OwningProcess }
    }
    $grupos = $filas | Group-Object Proto, Puerto, PID
    $tablaPuertos = foreach ($g in $grupos) {
        $x = $g.Group[0]
        $dirs = @($g.Group.Dir | Select-Object -Unique)
        $soloLocal = -not ($dirs | Where-Object { $_ -notmatch '^(127\.|::1$)' })
        $proc = $ProcIdx[$x.PID]
        [pscustomobject]@{
            Proto = $x.Proto; Puerto = $x.Puerto
            Exposicion = $(if ($soloLocal) { 'Solo local' } elseif ($dirs -contains '0.0.0.0' -or $dirs -contains '::') { 'TODAS las interfaces' } else { 'IP: ' + ($dirs -join ', ') })
            PID = $x.PID; Proceso = $(if ($proc) { $proc.Name } elseif ($x.PID -eq 4) { 'System' } else { '?' })
            Servicio = $(if ($SvcPorPid.ContainsKey($x.PID)) { ($SvcPorPid[$x.PID] | Select-Object -First 3) -join ', ' } else { '' })
            _Local = $soloLocal
        }
    }
    $tablaPuertos = @($tablaPuertos | Sort-Object Proto, Puerto)
    Add-Linea ("   Puertos TCP en escucha: {0}   |   Puertos UDP (<49152): {1}" -f @($tablaPuertos | Where-Object Proto -eq 'TCP').Count, @($tablaPuertos | Where-Object Proto -eq 'UDP').Count)
    Add-Tabla ($tablaPuertos | Select-Object Proto, Puerto, Exposicion, PID, Proceso, Servicio)

    Add-Sub 'Valoración de puertos'
    $hayRiesgo = $false
    $expuestos = foreach ($gp in ($tablaPuertos | Where-Object { -not $_._Local } | Group-Object Puerto)) {
        [pscustomobject]@{
            Puerto = [int]$gp.Name
            Proto = (@($gp.Group.Proto | Sort-Object -Unique) -join '+')
            Proceso = (@($gp.Group.Proceso | Sort-Object -Unique) -join ', ')
            Servicio = (@($gp.Group.Servicio | Where-Object { $_ } | Sort-Object -Unique) -join ', ')
        }
    }
    foreach ($tp in ($expuestos | Sort-Object Puerto)) {
        if (-not $PuertosRiesgo.ContainsKey($tp.Puerto)) { continue }
        $info = $PuertosRiesgo[$tp.Puerto]
        if ($info.R -and (Test-Rol $info.R)) { Add-OK ("Puerto {0} ({1}) esperado por la función declarada" -f $tp.Puerto, $info.D); continue }
        $sev = $info.S
        if ($tp.Puerto -eq 3389 -and $EsServidorDecl) { $sev = 'BAJO' }   # RDP de administración es habitual en servidores
        if ($tp.Puerto -in 137, 138, 139, 445 -and $TipoEquipo -eq 'PC') { $sev = 'BAJO' }
        $hayRiesgo = $true
        Add-Hallazgo $sev 'Puertos' ("Puerto {0}/{1} abierto: {2}" -f $tp.Puerto, $tp.Proto, $info.D) ("proceso {0} {1}" -f $tp.Proceso, $tp.Servicio).Trim() $ENS.Perimetro 'Cerrar el puerto o limitarlo en el firewall a los orígenes necesarios si no corresponde a la función del equipo.'
    }
    if (-not $hayRiesgo) { Add-OK 'No hay puertos de riesgo expuestos fuera de las funciones declaradas' }
    $noCat = @($tablaPuertos | Where-Object { -not $_._Local -and $_.Proto -eq 'TCP' -and -not $PuertosRiesgo.ContainsKey($_.Puerto) -and $_.Puerto -lt 49152 -and $_.Puerto -notin 135, 443, 3268, 3269, 636, 88, 464, 593, 5986, 9389, 47001 })
    if ($noCat.Count) { Add-Hallazgo INFO 'Puertos' "Otros puertos TCP expuestos a revisar ($($noCat.Count))" (($noCat | ForEach-Object { "$($_.Puerto) ($($_.Proceso))" }) -join ', ') $ENS.Perimetro 'Confirmar que cada puerto corresponde a un servicio necesario.' }
} catch { Add-ErrorSeccion $_ }

# =====================================================================================
#  6. SERVICIOS
# =====================================================================================
Paso 'Servicios'
Add-Titulo '6. SERVICIOS'
try {
    $enEjec = @($Servicios | Where-Object { $_.State -eq 'Running' })
    $terceros = @($enEjec | Where-Object { $_.PathName -and $_.PathName -notmatch '(?i)\\Windows\\' })
    $autoParados = @($Servicios | Where-Object { $_.StartMode -eq 'Auto' -and $_.State -ne 'Running' -and $_.Name -notmatch '^(sppsvc|RemoteRegistry|gupdate|edgeupdate|MapsBroker|TrustedInstaller|CDPSvc|tiledatamodelsvc|wuauserv|BITS|UsoSvc|WbioSrvc|clr_optimization.*|sppsvc|GoogleUpdater.*|MicrosoftEdgeElevationService)' })
    Add-Dato 'Servicios totales' $Servicios.Count
    Add-Dato 'En ejecución' $enEjec.Count
    Add-Dato 'De terceros (no Microsoft) en ejecución' $terceros.Count
    Add-Dato 'Automáticos que no están arrancados' $autoParados.Count

    Add-Sub 'Servicios de riesgo o innecesarios'
    $n = 0
    foreach ($s in $enEjec) {
        if ($ServiciosRiesgo.ContainsKey($s.Name)) {
            $sr = $ServiciosRiesgo[$s.Name]; $sev = $sr.S
            if ($EsServidorDecl -and $s.Name -match '^(Xbl|Xbox|WMPNetworkSvc|lfsvc|MapsBroker|icssvc)') { $sev = 'MEDIO' }
            if ($s.Name -eq 'SNMP' -and (Test-Rol 'MONITOR')) { $sev = 'BAJO' }
            $n++; Add-Hallazgo $sev 'Servicios' "Servicio en ejecución: $($s.DisplayName) ($($s.Name))" $sr.D $ENS.Config 'Detener y deshabilitar el servicio si no es necesario.'
        }
    }
    $spool = $enEjec | Where-Object { $_.Name -eq 'Spooler' }
    if ($spool -and $EsDC) { $n++; Add-Hallazgo ALTO 'Servicios' 'Cola de impresión (Spooler) activa en un controlador de dominio' 'riesgo PrintNightmare / coerción de autenticación' $ENS.Config 'Deshabilitar el servicio Spooler en los controladores de dominio.' }
    elseif ($spool -and $EsServidorDecl -and -not (Test-Rol 'IMPRESION,RDS')) { $n++; Add-Hallazgo MEDIO 'Servicios' 'Cola de impresión (Spooler) activa en un servidor que no es de impresión' 'superficie de ataque innecesaria (PrintNightmare)' $ENS.Config 'Deshabilitar el servicio Spooler si el servidor no imprime.' }
    if ($n -eq 0) { Add-OK 'No hay servicios de riesgo conocidos en ejecución' }

    Add-Sub 'Servicios que no corresponden con la función declarada (se valoran en el apartado 10)'
    $n = 0
    foreach ($r in ($Catalogo | Where-Object { $_.Svc })) {
        if ($RolesDecl -contains $r.Clave) { continue }
        $hits = @($enEjec | Where-Object { $_.Name -match $r.Svc })
        if ($hits.Count) { $n++; Add-Linea ("  >>> {0}: {1}" -f $r.Nombre, (($hits | ForEach-Object { "$($_.DisplayName) ($($_.Name))" }) -join ', ')) }
    }
    if ($n -eq 0) { Add-OK 'Los servicios en ejecución son coherentes con la función declarada' }

    Add-Sub 'Rutas de servicio sin comillas (escalada de privilegios)'
    $sinComillas = @($Servicios | Where-Object {
        $_.PathName -and $_.PathName -notmatch '^\s*"' -and $_.PathName -match '^(?<exe>[^"]+?\.exe)' -and $matches.exe -match ' ' -and $_.PathName -notmatch '(?i)^C:\\Windows\\' })
    if ($sinComillas.Count) {
        foreach ($s in $sinComillas) { Add-Hallazgo ALTO 'Servicios' "Ruta sin comillas en el servicio $($s.Name)" $s.PathName $ENS.Config 'Entrecomillar la ruta del ejecutable del servicio en el registro.' }
    } else { Add-OK 'Ningún servicio tiene la ruta sin comillas con espacios' }

    Add-Sub 'Servicios que se ejecutan con cuentas de usuario'
    $ctas = @($enEjec | Where-Object { $_.StartName -and $_.StartName -notmatch '(?i)^(LocalSystem|NT AUTHORITY\\|NT Service\\|.*\\?LocalService|.*\\?NetworkService)' })
    if ($ctas.Count) {
        Add-Tabla ($ctas | Select-Object @{n='Servicio';e={$_.Name}}, @{n='Cuenta';e={$_.StartName}}, @{n='Inicio';e={$_.StartMode}})
        Add-Hallazgo INFO 'Servicios' "$($ctas.Count) servicio(s) con cuenta de usuario propia" (($ctas.StartName | Select-Object -Unique) -join ', ') $ENS.Derechos 'Verificar que esas cuentas tienen el mínimo privilegio y contraseñas robustas (idealmente gMSA).'
    } else { Add-OK 'Todos los servicios usan cuentas de sistema' }

    Add-Sub "Servicios de terceros en ejecución ($($terceros.Count))"
    Add-Tabla ($terceros | Sort-Object Name | Select-Object @{n='Servicio';e={$_.Name}}, @{n='Nombre';e={$_.DisplayName}}, @{n='Cuenta';e={$_.StartName}}, @{n='Ejecutable';e={$_.PathName}})

    if ($autoParados.Count) {
        Add-Sub 'Servicios automáticos detenidos (posible fallo)'
        Add-Tabla ($autoParados | Select-Object @{n='Servicio';e={$_.Name}}, @{n='Nombre';e={$_.DisplayName}}, @{n='Estado';e={$_.State}})
    }
} catch { Add-ErrorSeccion $_ }

# =====================================================================================
#  7. SOFTWARE INSTALADO
# =====================================================================================
Paso 'Software instalado y aplicaciones fuera de uso profesional'
Add-Titulo '7. SOFTWARE INSTALADO'
$Software = @()
try {
    $rutas = @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*')
    foreach ($h in (Get-ChildItem Registry::HKEY_USERS -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match '^S-1-5-21-[\d-]+$' })) {
        $rutas += "Registry::HKEY_USERS\$($h.PSChildName)\Software\Microsoft\Windows\CurrentVersion\Uninstall\*"
    }
    $Software = @(Get-ItemProperty $rutas -ErrorAction SilentlyContinue | Where-Object {
            $_.DisplayName -and $_.SystemComponent -ne 1 -and -not $_.ParentKeyName -and $_.ReleaseType -notmatch 'Update|Hotfix' } |
        Select-Object @{n='Nombre';e={$_.DisplayName.Trim()}}, @{n='Version';e={$_.DisplayVersion}}, @{n='Fabricante';e={$_.Publisher}},
                      @{n='Instalado';e={ if ($_.InstallDate -match '^\d{8}$') { $_.InstallDate.Insert(6, '-').Insert(4, '-') } else { '' } }} |
        Sort-Object Nombre, Version -Unique)
    Add-Dato 'Programas instalados' $Software.Count

    Add-Sub 'Software obsoleto o con vulnerabilidades conocidas (comprobación offline)'
    $porRegla = [ordered]@{}
    foreach ($sw in $Software) {
        for ($ri = 0; $ri -lt $SoftwareRiesgo.Count; $ri++) {
            $rg = $SoftwareRiesgo[$ri]
            if ($sw.Nombre -notmatch $rg.P) { continue }
            $vuln = $true
            if ($rg.Min) {
                $v = ConvertTo-Ver $sw.Version; $vmin = ConvertTo-Ver $rg.Min
                if (-not $v -and $sw.Nombre -match '(\d+\.\d+(\.\d+)?)') { $v = ConvertTo-Ver $matches[1] }
                $vuln = ($v -and $vmin -and $v -lt $vmin)
            }
            $kr = "r$ri"
            if ($vuln) { if (-not $porRegla.Contains($kr)) { $porRegla[$kr] = @() }; $porRegla[$kr] += "$($sw.Nombre) $($sw.Version)".Trim() }
            break
        }
    }
    foreach ($kr in @($porRegla.Keys)) {
        $rg = $SoftwareRiesgo[[int]$kr.Substring(1)]; $items = @($porRegla[$kr])
        $corto = ($rg.D -split '[:\x28]')[0].Trim()
        $tit = if ($items.Count -eq 1) { $items[0] } else { '{0} ({1} instalaciones)' -f $corto, $items.Count }
        $det = if ($items.Count -eq 1) { $rg.D } else { "$($rg.D). Instalado: $($items -join '; ')" }
        Add-Hallazgo $rg.S 'Software' $tit $det $ENS.Parches 'Actualizar a la última versión soportada o desinstalar si no se usa.'
    }
    if ($porRegla.Count -eq 0) { Add-OK 'No se ha detectado software obsoleto de la lista de referencia' }

    Add-Sub 'Aplicaciones que no corresponden a un uso profesional (ocio, streaming, juegos, noticias)'
    $n = 0
    foreach ($sw in ($Software | Where-Object { $_.Nombre -match $PatronOcio })) {
        $sev = if ($EsServidorDecl) { 'ALTO' } else { 'MEDIO' }
        $n++; Add-Hallazgo $sev 'Aplicaciones no profesionales' "$($sw.Nombre) $($sw.Version)" 'aplicación de ocio / entretenimiento / noticias' $ENS.Config 'Desinstalar: no corresponde con la función del equipo (principio de mínima funcionalidad).'
    }
    try {
        $appx = @(Get-AppxPackage -AllUsers -ErrorAction Stop | Where-Object { $_.Name -match $PatronOcio -and -not $_.NonRemovable -and -not $_.IsFramework } | Sort-Object Name -Unique)
        foreach ($a in $appx) {
            $esMS = $a.Publisher -match 'CN=Microsoft'
            $sev = if ($EsServidorDecl) { 'ALTO' } elseif ($esMS) { 'BAJO' } else { 'MEDIO' }
            $n++; Add-Hallazgo $sev 'Aplicaciones no profesionales' "App de la Tienda: $($a.Name) $($a.Version)" $(if ($esMS) { 'preinstalada por Microsoft' } else { 'instalada desde la Tienda' }) $ENS.Config 'Desinstalar la aplicación (y retirarla de la imagen base si viene preinstalada).'
        }
    } catch {}
    if ($n -eq 0) { Add-OK 'No se han encontrado aplicaciones de ocio, streaming, juegos o noticias' }

    Add-Sub 'Herramientas de acceso remoto de terceros'
    $rem = @($Software | Where-Object { $_.Nombre -match $PatronRemoto })
    if ($rem.Count) {
        $sevRem = if ($EsServidorDecl) { 'MEDIO' } elseif ($rem.Count -gt 2) { 'MEDIO' } else { 'BAJO' }
        Add-Hallazgo $sevRem 'Acceso remoto' "Herramientas de control remoto de terceros instaladas ($($rem.Count))" (($rem | ForEach-Object { "$($_.Nombre) $($_.Version)".Trim() }) -join '; ') $ENS.Perimetro 'Dejar solo la herramienta corporativa autorizada (con doble factor y registro de accesos) y desinstalar el resto.'
    } else { Add-OK 'No hay herramientas de acceso remoto de terceros' }
} catch { Add-ErrorSeccion $_ }

# =====================================================================================
#  8. USUARIOS Y PRIVILEGIOS
# =====================================================================================
Paso 'Usuarios y privilegios'
Add-Titulo '8. USUARIOS Y PRIVILEGIOS'
try {
    $GruposPriv = [ordered]@{
        'S-1-5-32-544' = 'Administradores'
        'S-1-5-32-555' = 'Usuarios de escritorio remoto'
        'S-1-5-32-551' = 'Operadores de copia de seguridad'
        'S-1-5-32-547' = 'Usuarios avanzados'
        'S-1-5-32-580' = 'Usuarios de administración remota'
        'S-1-5-32-578' = 'Administradores de Hyper-V'
    }

    if (-not $EsDC) {
        function Get-MiembrosLocal {
            param([string]$Sid)
            try { return @(Get-LocalGroupMember -SID $Sid -ErrorAction Stop | Select-Object @{n='Nombre';e={$_.Name}}, @{n='Tipo';e={$_.ObjectClass}}, @{n='Origen';e={$_.PrincipalSource}}) }
            catch {
                try {
                    $gn = (Get-LocalGroup -SID $Sid -ErrorAction Stop).Name
                    $adsi = [ADSI]"WinNT://$env:COMPUTERNAME/$gn,group"
                    return @(@($adsi.Invoke('Members')) | ForEach-Object {
                        $path = $_.GetType().InvokeMember('ADsPath', 'GetProperty', $null, $_, $null)
                        [pscustomobject]@{ Nombre = ($path -replace '^WinNT://', '' -replace '/', '\'); Tipo = $_.GetType().InvokeMember('Class', 'GetProperty', $null, $_, $null); Origen = '' }
                    })
                } catch { return @() }
            }
        }
        $miembros = @{}
        foreach ($sid in $GruposPriv.Keys) { $miembros[$sid] = Get-MiembrosLocal $sid }

        $usuarios = @(Get-LocalUser)
        $tablaU = foreach ($u in $usuarios) {
            $full = "$env:COMPUTERNAME\$($u.Name)"
            $grp = @(); foreach ($sid in $GruposPriv.Keys) { if ($miembros[$sid] | Where-Object { $_.Nombre -eq $full }) { $grp += $GruposPriv[$sid] } }
            [pscustomobject]@{
                Usuario = $u.Name; Activo = $(if ($u.Enabled) { 'Sí' } else { 'No' })
                'Grupos con privilegios' = $(if ($grp) { $grp -join ', ' } else { '-' })
                'Último inicio' = Format-Fecha $u.LastLogon
                'Contraseña cambiada' = Format-Fecha $u.PasswordLastSet
                'Caduca' = $(if ($u.PasswordExpires) { Format-Fecha $u.PasswordExpires } else { 'Nunca' })
                'Requiere contraseña' = $(if ($u.PasswordRequired) { 'Sí' } else { 'NO' })
                Descripcion = $u.Description
            }
        }
        Add-Sub "Cuentas locales ($($usuarios.Count))"
        Add-Tabla $tablaU

        Add-Sub 'Miembros de grupos con privilegios'
        foreach ($sid in $GruposPriv.Keys) {
            $m = $miembros[$sid]
            if ($m.Count) { Add-Linea ("   {0}: {1}" -f $GruposPriv[$sid], (($m | ForEach-Object { $_.Nombre }) -join ', ')) }
        }

        Add-Sub 'Valoración de cuentas'
        $adminLocal = $usuarios | Where-Object { $_.SID.Value -match '-500$' }
        $invitado   = $usuarios | Where-Object { $_.SID.Value -match '-501$' }
        if ($adminLocal.Enabled) { Add-Hallazgo MEDIO 'Usuarios' "La cuenta Administrador integrada ($($adminLocal.Name)) está habilitada" '' $ENS.Identif 'Deshabilitarla y usar cuentas nominales de administración; si se mantiene, gestionar su contraseña con LAPS.' }
        elseif ($adminLocal) { Add-OK "La cuenta Administrador integrada está deshabilitada" }
        if ($adminLocal -and $adminLocal.Name -match '^(Administrator|Administrador)$') { Add-Hallazgo BAJO 'Usuarios' 'La cuenta Administrador integrada conserva su nombre por defecto' $adminLocal.Name $ENS.Identif 'Renombrarla para dificultar ataques dirigidos.' }
        if ($invitado.Enabled) { Add-Hallazgo ALTO 'Usuarios' 'La cuenta Invitado está habilitada' $invitado.Name $ENS.Identif 'Deshabilitar la cuenta Invitado.' } else { Add-OK 'La cuenta Invitado está deshabilitada' }
        foreach ($u in ($usuarios | Where-Object { $_.Enabled -and -not $_.PasswordRequired })) { Add-Hallazgo ALTO 'Usuarios' "La cuenta $($u.Name) no requiere contraseña" '' $ENS.Autentic 'Exigir contraseña a todas las cuentas habilitadas.' }
        $nunca = @($usuarios | Where-Object { $_.Enabled -and -not $_.PasswordExpires -and $_.SID.Value -notmatch '-50[0-3]$' })
        if ($nunca.Count) { Add-Hallazgo MEDIO 'Usuarios' "Cuentas habilitadas cuya contraseña nunca caduca ($($nunca.Count))" (($nunca.Name) -join ', ') $ENS.Autentic 'Aplicar caducidad de contraseña o justificarlo (cuentas de servicio con contraseña larga).' }
        $inact = @($usuarios | Where-Object { $_.Enabled -and (-not $_.LastLogon -or $_.LastLogon -lt $Hoy.AddDays(-90)) })
        if ($inact.Count) { Add-Hallazgo BAJO 'Usuarios' "Cuentas habilitadas sin uso en 90 días ($($inact.Count))" (($inact.Name) -join ', ') $ENS.Derechos 'Deshabilitar las cuentas que no se usan.' }
        $admLoc = @($miembros['S-1-5-32-544'])
        if ($admLoc.Count -gt 3) { Add-Hallazgo MEDIO 'Usuarios' "Muchos miembros en el grupo Administradores ($($admLoc.Count))" (($admLoc.Nombre) -join ', ') $ENS.Segreg 'Reducir los administradores al mínimo imprescindible.' }
        $rdpTodos = @($miembros['S-1-5-32-555'] | Where-Object { $_.Nombre -match '(?i)\\(Usuarios del dominio|Domain Users|Todos|Everyone|Usuarios autentificados|Authenticated Users)$' })
        if ($rdpTodos.Count) { Add-Hallazgo MEDIO 'Usuarios' 'Grupos genéricos con acceso por escritorio remoto' (($rdpTodos.Nombre) -join ', ') $ENS.Derechos 'Limitar el acceso RDP a grupos concretos.' }
    } else {
        Add-Linea '   Equipo controlador de dominio: no tiene cuentas locales; se analiza Active Directory (grupos críticos).'
    }

    # Inicio de sesión automático con contraseña en el registro
    $winlogon = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
    if ((Get-RegValor $winlogon 'AutoAdminLogon') -eq '1') {
        $sev = if (Get-RegValor $winlogon 'DefaultPassword') { 'ALTO' } else { 'MEDIO' }
        Add-Hallazgo $sev 'Usuarios' 'Inicio de sesión automático activado' $(if ($sev -eq 'ALTO') { 'contraseña guardada en texto claro en el registro (Winlogon\DefaultPassword)' } else { 'AutoAdminLogon = 1' }) $ENS.Autentic 'Desactivar el inicio automático y eliminar DefaultPassword del registro.'
    }

    # Active Directory
    if ($EsDC) {
        Add-Sub 'Active Directory: grupos críticos'
        $rootDse = [ADSI]'LDAP://RootDSE'
        $dn = $rootDse.defaultNamingContext.Value
        $domObj = [ADSI]"LDAP://$dn"
        $domSid = (New-Object System.Security.Principal.SecurityIdentifier($domObj.objectSid.Value, 0)).Value
        $rootSid = $domSid
        try { $rootDn = $rootDse.rootDomainNamingContext.Value; $rootSid = (New-Object System.Security.Principal.SecurityIdentifier(([ADSI]"LDAP://$rootDn").objectSid.Value, 0)).Value } catch {}
        $gruposAD = [ordered]@{
            "$domSid-512" = 'Admins. del dominio (Domain Admins)'
            "$rootSid-519" = 'Administradores de empresas (Enterprise Admins)'
            "$rootSid-518" = 'Administradores de esquema (Schema Admins)'
            'S-1-5-32-544' = 'Administradores (integrado)'
            'S-1-5-32-548' = 'Operadores de cuentas'
            'S-1-5-32-549' = 'Operadores de servidores'
            'S-1-5-32-551' = 'Operadores de copia de seguridad'
            'S-1-5-32-550' = 'Operadores de impresión'
            "$domSid-520" = 'Propietarios del creador de directivas de grupo'
        }
        foreach ($sid in $gruposAD.Keys) {
            try {
                $g = [ADSI]"LDAP://<SID=$sid>"
                $mbs = @($g.member)
                $nombres = @($mbs | ForEach-Object { ($_ -split ',')[0] -replace '^CN=' })
                Add-Linea ("   {0} ({1}): {2}" -f $gruposAD[$sid], $nombres.Count, $(if ($nombres.Count) { $nombres -join ', ' } else { '(vacío)' }))
                if ($sid -match '-51[89]$' -and $nombres.Count -gt 0) { Add-Hallazgo MEDIO 'Active Directory' "$($gruposAD[$sid]) no está vacío" ($nombres -join ', ') $ENS.Segreg 'Mantener vacíos Enterprise/Schema Admins salvo durante cambios puntuales.' }
                if ($sid -match '-512$' -and $nombres.Count -gt 5) { Add-Hallazgo MEDIO 'Active Directory' "Demasiados administradores del dominio ($($nombres.Count))" ($nombres -join ', ') $ENS.Segreg 'Reducir Domain Admins al mínimo y usar delegación.' }
                if ($sid -match 'S-1-5-32-54[89]$' -and $nombres.Count -gt 0) { Add-Hallazgo BAJO 'Active Directory' "$($gruposAD[$sid]) tiene miembros" ($nombres -join ', ') $ENS.Segreg 'Estos grupos dan privilegios elevados; mantenerlos vacíos y delegar permisos concretos.' }
            } catch {}
        }

        Add-Sub 'Active Directory: cuentas de usuario'
        $s = New-Object DirectoryServices.DirectorySearcher($domObj)
        $s.Filter = '(&(objectCategory=person)(objectClass=user))'
        $s.PageSize = 1000
        foreach ($pr in 'samaccountname', 'useraccountcontrol', 'lastlogontimestamp', 'pwdlastset', 'admincount', 'serviceprincipalname', 'objectsid') { [void]$s.PropertiesToLoad.Add($pr) }
        $todos = @($s.FindAll())
        $ad = foreach ($r in $todos) {
            $uac = [int]($r.Properties['useraccountcontrol'] | Select-Object -First 1)
            $llt = $r.Properties['lastlogontimestamp'] | Select-Object -First 1
            $pls = $r.Properties['pwdlastset'] | Select-Object -First 1
            [pscustomobject]@{
                Usuario = [string]($r.Properties['samaccountname'] | Select-Object -First 1)
                Activo = -not ($uac -band 2)
                NoCaduca = [bool]($uac -band 0x10000)
                SinPwd = [bool]($uac -band 0x20)
                SinPreAuth = [bool]($uac -band 0x400000)
                UltimoLogon = $(if ($llt) { [datetime]::FromFileTime([long]$llt) } else { $null })
                PwdCambiada = $(if ($pls -and [long]$pls -gt 0) { [datetime]::FromFileTime([long]$pls) } else { $null })
                AdminCount = [int]($r.Properties['admincount'] | Select-Object -First 1)
                SPN = [bool]$r.Properties['serviceprincipalname'].Count
            }
        }
        $ad = @($ad); $act = @($ad | Where-Object Activo)
        Add-Dato 'Usuarios totales / habilitados' ("{0} / {1}" -f $ad.Count, $act.Count)
        function Lista { param($L) $x = @($L | Select-Object -ExpandProperty Usuario); if ($x.Count -gt 40) { ($x[0..39] -join ', ') + " ... (+$($x.Count - 40))" } else { $x -join ', ' } }
        $l = @($act | Where-Object NoCaduca);   if ($l.Count) { Add-Hallazgo MEDIO 'Active Directory' "Usuarios habilitados cuya contraseña nunca caduca ($($l.Count))" (Lista $l) $ENS.Autentic 'Revisar y aplicar caducidad o usar gMSA para servicios.' }
        $l = @($act | Where-Object SinPwd);     if ($l.Count) { Add-Hallazgo ALTO  'Active Directory' "Usuarios que pueden no tener contraseña (PASSWD_NOTREQD) ($($l.Count))" (Lista $l) $ENS.Autentic 'Quitar el indicador PASSWD_NOTREQD y fijar contraseña.' }
        $l = @($act | Where-Object SinPreAuth); if ($l.Count) { Add-Hallazgo ALTO  'Active Directory' "Usuarios sin preautenticación Kerberos (AS-REP roasting) ($($l.Count))" (Lista $l) $ENS.Autentic 'Activar la preautenticación Kerberos en esas cuentas.' }
        $l = @($act | Where-Object { $_.AdminCount -eq 1 -and $_.SPN }); if ($l.Count) { Add-Hallazgo ALTO 'Active Directory' "Cuentas privilegiadas con SPN (Kerberoasting) ($($l.Count))" (Lista $l) $ENS.Autentic 'Retirar privilegios a cuentas de servicio con SPN o usar contraseñas de más de 25 caracteres / gMSA.' }
        $l = @($act | Where-Object { $_.Usuario -ne 'krbtgt' -and (-not $_.UltimoLogon -or $_.UltimoLogon -lt $Hoy.AddDays(-90)) }); if ($l.Count) { Add-Hallazgo MEDIO 'Active Directory' "Usuarios habilitados sin iniciar sesión en 90 días ($($l.Count))" (Lista $l) $ENS.Derechos 'Deshabilitar las cuentas inactivas.' }
        $l = @($ad | Where-Object { $_.AdminCount -eq 1 }); Add-Dato 'Cuentas con adminCount=1' ("{0}: {1}" -f $l.Count, (Lista $l))
        $krb = $ad | Where-Object { $_.Usuario -eq 'krbtgt' }
        if ($krb -and $krb.PwdCambiada -and $krb.PwdCambiada -lt $Hoy.AddDays(-180)) { Add-Hallazgo MEDIO 'Active Directory' 'La contraseña de krbtgt no se cambia desde hace más de 180 días' (Format-Fecha $krb.PwdCambiada) $ENS.Autentic 'Rotar la contraseña de krbtgt (dos veces, con el intervalo de replicación) de forma planificada.' }

        Add-Sub 'Active Directory: directiva de contraseñas del dominio'
        $dsPol = New-Object DirectoryServices.DirectorySearcher($domObj, '(objectClass=domainDNS)', [string[]]@('minpwdlength', 'lockoutthreshold', 'pwdhistorylength', 'maxpwdage'), [DirectoryServices.SearchScope]::Base)
        $drPol = $dsPol.FindOne()
        $minLen = [int]($drPol.Properties['minpwdlength'] | Select-Object -First 1)
        $lockTh = [int]($drPol.Properties['lockoutthreshold'] | Select-Object -First 1)
        $histL  = [int]($drPol.Properties['pwdhistorylength'] | Select-Object -First 1)
        $maxAge = [long]($drPol.Properties['maxpwdage'] | Select-Object -First 1)
        $maxDias = if ($maxAge -eq 0 -or $maxAge -eq [long]::MinValue) { 'nunca' } else { [Math]::Round([Math]::Abs($maxAge) / 864000000000, 0) }
        Add-Dato 'Longitud mínima' $minLen; Add-Dato 'Historial' $histL; Add-Dato 'Caducidad (días)' $maxDias; Add-Dato 'Bloqueo tras intentos' $(if ($lockTh) { $lockTh } else { 'sin bloqueo' })
        if ($minLen -lt 8) { Add-Hallazgo ALTO 'Active Directory' "Longitud mínima de contraseña del dominio insuficiente ($minLen)" '' $ENS.Autentic 'Exigir al menos 12 caracteres (o 8 con complejidad y doble factor).' }
        elseif ($minLen -lt 12) { Add-Hallazgo BAJO 'Active Directory' "Longitud mínima de contraseña del dominio mejorable ($minLen)" '' $ENS.Autentic 'Valorar subir a 12 o más caracteres.' }
        if (-not $lockTh) { Add-Hallazgo MEDIO 'Active Directory' 'El dominio no bloquea cuentas tras intentos fallidos' '' $ENS.Autentic 'Configurar bloqueo de cuenta (p. ej. 5-10 intentos).' }
        try {
            $dObj = [System.DirectoryServices.ActiveDirectory.Domain]::GetCurrentDomain()
            Add-Dato 'Nivel funcional dominio / bosque' ("{0} / {1}" -f $dObj.DomainMode, $dObj.Forest.ForestMode)
        } catch {}
    }

    Add-Sub 'Sesiones iniciadas ahora'
    $q = (quser 2>$null) -join "`n"
    if ($q) { foreach ($l in ($q -split "`n")) { Add-Linea ('   ' + $l) } } else { Add-Linea '   (ninguna sesión interactiva o no disponible)' }
} catch { Add-ErrorSeccion $_ }

# =====================================================================================
#  9. CONFIGURACIÓN DE SEGURIDAD
# =====================================================================================
Paso 'Configuración de seguridad'
Add-Titulo '9. CONFIGURACIÓN DE SEGURIDAD'
try {
    # Firewall
    Add-Sub 'Firewall de Windows'
    $fw = @(Get-NetFirewallProfile)
    Add-Tabla ($fw | Select-Object @{n='Perfil';e={$_.Name}}, @{n='Activo';e={$_.Enabled}}, @{n='Entrada por defecto';e={$_.DefaultInboundAction}}, @{n='Registra bloqueos';e={$_.LogBlocked}})
    foreach ($p in ($fw | Where-Object { $_.Enabled -eq $false -or $_.Enabled -eq 'False' })) { Add-Hallazgo ALTO 'Firewall' "Firewall desactivado en el perfil $($p.Name)" '' $ENS.Perimetro 'Activar el firewall en todos los perfiles.' }
    foreach ($p in ($fw | Where-Object { $_.DefaultInboundAction -eq 'Allow' })) { Add-Hallazgo ALTO 'Firewall' "El perfil $($p.Name) permite por defecto el tráfico entrante" '' $ENS.Perimetro 'Bloquear por defecto el tráfico entrante.' }

    # Antimalware
    Add-Sub 'Protección antimalware'
    $mp = Get-MpComputerStatus
    $avOk = $false
    if ($mp) {
        Add-Dato 'Microsoft Defender' $(if ($mp.AntivirusEnabled) { 'Activo' } else { 'Inactivo' })
        Add-Dato 'Protección en tiempo real' $mp.RealTimeProtectionEnabled
        Add-Dato 'Firmas actualizadas el' (Format-Fecha $mp.AntivirusSignatureLastUpdated)
        Add-Dato 'Protección contra alteraciones' $mp.IsTamperProtected
        Add-Dato 'Modo' $mp.AMRunningMode
        if ($mp.AntivirusEnabled -and $mp.RealTimeProtectionEnabled) { $avOk = $true }
        if ($mp.AntivirusEnabled -and $mp.AntivirusSignatureLastUpdated -and $mp.AntivirusSignatureLastUpdated -lt $Hoy.AddDays(-7)) { Add-Hallazgo MEDIO 'Antimalware' 'Firmas de Defender con más de 7 días' (Format-Fecha $mp.AntivirusSignatureLastUpdated) $ENS.Malware 'Revisar la actualización de firmas.' }
    }
    $avTerc = @()
    if (-not $EsSrvOS) { $avTerc = @(Get-CimInstance -Namespace root\SecurityCenter2 -ClassName AntiVirusProduct | Where-Object { $_.displayName -notmatch 'Windows Defender|Microsoft Defender' }) }
    $edr = @($Servicios | Where-Object { $_.State -eq 'Running' -and $_.Name -match '^(CSFalconService|SentinelAgent|Sense|ekrn|SAVService|Sophos.*|McShield|masvc|ccSvcHst|SepMasterService|AVP.*|bdservicehost|EPSecurityService|WRSVC|cylancesvc|CbDefense|TmCCSF|ntrtscan|PandaAgent.*|PSANHost|WatchGuard.*|xagt|HuntressAgent)$' })
    foreach ($a in $avTerc) { Add-Dato 'Antivirus de terceros' $a.displayName; $avOk = $true }
    foreach ($e in $edr) { Add-Dato 'Agente de seguridad / EDR' "$($e.DisplayName) ($($e.Name))"; $avOk = $true }
    if (-not $avOk) { Add-Hallazgo ALTO 'Antimalware' 'No se detecta protección antimalware activa en tiempo real' '' $ENS.Malware 'Activar Microsoft Defender o instalar la solución corporativa (EDR).' } else { Add-OK 'Hay protección antimalware activa' }

    # UAC
    Add-Sub 'Control de cuentas de usuario (UAC)'
    $pol = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
    $lua = Get-RegValor $pol 'EnableLUA'; $cpba = Get-RegValor $pol 'ConsentPromptBehaviorAdmin'
    Add-Dato 'UAC activo' $(if ($lua -eq 0) { 'NO' } else { 'Sí' })
    Add-Dato 'Aviso a administradores' $(switch ($cpba) { 0 { 'Sin aviso (eleva en silencio)' } 1 { 'Credenciales en escritorio seguro' } 2 { 'Consentimiento en escritorio seguro' } 5 { 'Consentimiento (por defecto)' } default { "valor $cpba" } })
    if ($lua -eq 0) { Add-Hallazgo ALTO 'UAC' 'El Control de cuentas de usuario (UAC) está desactivado' 'EnableLUA = 0' $ENS.Config 'Activar UAC.' }
    elseif ($cpba -eq 0) { Add-Hallazgo MEDIO 'UAC' 'UAC eleva a los administradores sin preguntar' 'ConsentPromptBehaviorAdmin = 0' $ENS.Config 'Configurar la solicitud de consentimiento o credenciales.' }
    else { Add-OK 'UAC activo' }
    $inact = Get-RegValor $pol 'InactivityTimeoutSecs'
    if ($TipoEquipo -eq 'PC') {
        if (-not $inact -or $inact -gt 900) { Add-Hallazgo BAJO 'Bloqueo de sesión' 'No hay bloqueo por inactividad definido por directiva (o supera 15 min)' $(if ($inact) { "$inact s" } else { 'sin definir' }) $ENS.Bloqueo 'Definir bloqueo automático de sesión (por ejemplo 10 minutos).' }
        else { Add-OK "Bloqueo por inactividad a los $inact segundos" }
    }

    # Escritorio remoto
    Add-Sub 'Escritorio remoto (RDP)'
    $ts = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'
    $rdpOn = (Get-RegValor $ts 'fDenyTSConnections') -eq 0
    $nla   = Get-RegValor "$ts\WinStations\RDP-Tcp" 'UserAuthentication'
    $secL  = Get-RegValor "$ts\WinStations\RDP-Tcp" 'SecurityLayer'
    $rdpP  = Get-RegValor "$ts\WinStations\RDP-Tcp" 'PortNumber'
    Add-Dato 'RDP habilitado' $(if ($rdpOn) { 'Sí' } else { 'No' })
    if ($rdpOn) {
        Add-Dato 'Puerto RDP' $rdpP
        Add-Dato 'Autenticación a nivel de red (NLA)' $(if ($nla -eq 1) { 'Sí' } else { 'NO' })
        Add-Dato 'Capa de seguridad' $(switch ($secL) { 0 { 'RDP nativa (débil)' } 1 { 'Negociar' } 2 { 'TLS' } default { "valor $secL" } })
        if ($nla -ne 1) { Add-Hallazgo ALTO 'Escritorio remoto' 'RDP habilitado sin autenticación a nivel de red (NLA)' '' $ENS.Autentic 'Exigir NLA en las conexiones RDP.' }
        if ($secL -eq 0) { Add-Hallazgo MEDIO 'Escritorio remoto' 'RDP usa la capa de seguridad nativa en lugar de TLS' '' $ENS.Confid 'Configurar SecurityLayer = 2 (TLS).' }
        if ($TipoEquipo -eq 'PC') { Add-Hallazgo BAJO 'Escritorio remoto' 'Escritorio remoto habilitado en un puesto de trabajo' '' $ENS.Perimetro 'Desactivarlo si no se usa para soporte.' }
    }

    # SMB
    Add-Sub 'Compartición de archivos (SMB)'
    if ($smbSrv) {
        Add-Dato 'SMBv1 servidor' $smbSrv.EnableSMB1Protocol
        Add-Dato 'SMBv2/3 servidor' $smbSrv.EnableSMB2Protocol
        Add-Dato 'Firma SMB obligatoria (servidor)' $smbSrv.RequireSecuritySignature
        Add-Dato 'Cifrado SMB obligatorio' $smbSrv.EncryptData
        if (-not $smbSrv.RequireSecuritySignature) { Add-Hallazgo MEDIO 'SMB' 'La firma SMB no es obligatoria en el servidor SMB' 'permite ataques de retransmisión (NTLM relay)' $ENS.Integr 'Exigir la firma SMB (RequireSecuritySignature).' }
    }
    $smbCli = Get-SmbClientConfiguration
    if ($smbCli) { Add-Dato 'Firma SMB obligatoria (cliente)' $smbCli.RequireSecuritySignature }

    Add-Sub "Carpetas compartidas ($($Recursos.Count))"
    if ($Recursos.Count) {
        $filasRec = foreach ($r in $Recursos) {
            $acc = @(Get-SmbShareAccess -Name $r.Name)
            foreach ($a in $acc) {
                $esTodos = $false
                try { $esTodos = ((New-Object System.Security.Principal.NTAccount($a.AccountName)).Translate([System.Security.Principal.SecurityIdentifier]).Value -in 'S-1-1-0', 'S-1-5-7', 'S-1-5-32-546') } catch { $esTodos = $a.AccountName -match '(?i)Everyone|Todos|Invitados|Guests|ANONYMOUS' }
                if ($esTodos -and $a.AccessControlType -eq 'Allow') {
                    $sev = switch ($a.AccessRight) { 'Full' { 'ALTO' } 'Change' { 'MEDIO' } default { 'BAJO' } }
                    Add-Hallazgo $sev 'Carpetas compartidas' "Recurso '$($r.Name)' accesible por $($a.AccountName) ($($a.AccessRight))" $r.Path $ENS.Derechos 'Sustituir Todos/Everyone por los grupos que realmente necesitan acceso.'
                }
                [pscustomobject]@{ Recurso = $r.Name; Ruta = $r.Path; Cuenta = $a.AccountName; Permiso = $a.AccessRight; Tipo = $a.AccessControlType }
            }
        }
        Add-Tabla $filasRec
        if (-not (Test-Rol 'ARCHIVOS') -and $TipoEquipo -ne 'NAS') { Add-Hallazgo BAJO 'Carpetas compartidas' "El equipo comparte carpetas sin estar declarado como servidor de archivos ($($Recursos.Count))" (($Recursos.Name) -join ', ') $ENS.Config 'Revisar si las comparticiones son necesarias.' }
    } else { Add-Linea '   (no hay carpetas compartidas aparte de las administrativas)' }

    # Protocolos y autenticación
    Add-Sub 'Protocolos de red y autenticación'
    $lsa = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
    $lmc = Get-RegValor $lsa 'LmCompatibilityLevel'; $lmcEf = if ($null -eq $lmc) { 3 } else { [int]$lmc }
    Add-Dato 'Nivel de autenticación LAN Manager' ("{0}{1}" -f $lmcEf, $(if ($null -eq $lmc) { ' (valor por defecto)' } else { '' }))
    if ($lmcEf -lt 3) { Add-Hallazgo ALTO 'Autenticación' 'Se permite autenticación LM / NTLMv1' "LmCompatibilityLevel = $lmcEf" $ENS.Autentic 'Configurar LmCompatibilityLevel = 5 (solo NTLMv2, rechazar LM y NTLM).' }
    elseif ($lmcEf -lt 5) { Add-Hallazgo BAJO 'Autenticación' 'No se rechazan explícitamente LM y NTLMv1' "LmCompatibilityLevel = $lmcEf" $ENS.Autentic 'Configurar LmCompatibilityLevel = 5 tras comprobar compatibilidad.' }
    if ((Get-RegValor $lsa 'NoLMHash') -eq 0) { Add-Hallazgo ALTO 'Autenticación' 'Se almacenan hashes LM de las contraseñas' 'NoLMHash = 0' $ENS.Autentic 'Configurar NoLMHash = 1.' }
    $wd = Get-RegValor 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' 'UseLogonCredential'
    if ($wd -eq 1) { Add-Hallazgo ALTO 'Autenticación' 'WDigest guarda contraseñas en claro en memoria' 'UseLogonCredential = 1' $ENS.Autentic 'Configurar UseLogonCredential = 0.' } else { Add-OK 'WDigest no guarda contraseñas en claro' }
    $ppl = Get-RegValor $lsa 'RunAsPPL'
    $dg = Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard
    $credGuard = $dg -and ($dg.SecurityServicesRunning -contains 1)
    Add-Dato 'Protección LSA (RunAsPPL)' $(if ($ppl -in 1, 2) { 'Sí' } else { 'No' })
    Add-Dato 'Credential Guard' $(if ($credGuard) { 'En ejecución' } else { 'No' })
    if ($ppl -notin 1, 2 -and -not $credGuard) { Add-Hallazgo MEDIO 'Autenticación' 'LSASS sin protección (ni RunAsPPL ni Credential Guard)' 'facilita el robo de credenciales con herramientas tipo Mimikatz' $ENS.Autentic 'Activar la protección LSA (RunAsPPL) y, si el hardware lo permite, Credential Guard.' }
    $llmnr = Get-RegValor 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' 'EnableMulticast'
    Add-Dato 'LLMNR' $(if ($llmnr -eq 0) { 'Deshabilitado' } else { 'Habilitado' })
    if ($llmnr -ne 0) { Add-Hallazgo MEDIO 'Protocolos de red' 'LLMNR habilitado' 'permite envenenamiento de nombres (Responder)' $ENS.Config 'Deshabilitar LLMNR por directiva (EnableMulticast = 0).' }
    $nbt = @(Get-CimInstance Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=True' | Where-Object { $_.TcpipNetbiosOptions -ne 2 })
    Add-Dato 'NetBIOS sobre TCP/IP' $(if ($nbt.Count) { "Activo en $($nbt.Count) adaptador(es)" } else { 'Deshabilitado' })
    if ($nbt.Count -and -not $EsDC) { Add-Hallazgo BAJO 'Protocolos de red' 'NetBIOS sobre TCP/IP activo' (($nbt.Description) -join ', ') $ENS.Config 'Deshabilitar NetBIOS sobre TCP/IP si no hay equipos heredados que lo requieran.' }
    $autorun = Get-RegValor 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' 'NoDriveTypeAutoRun'
    if ($autorun -ne 255) { Add-Hallazgo BAJO 'Configuración' 'Reproducción automática (AutoRun) no deshabilitada en todas las unidades' $(if ($null -ne $autorun) { "NoDriveTypeAutoRun = $autorun" } else { 'sin definir' }) $ENS.Malware 'Configurar NoDriveTypeAutoRun = 255.' }

    # SSL / TLS
    Add-Sub 'Protocolos SSL / TLS (SCHANNEL, parte servidor)'
    $sch = 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols'
    $tablaTls = foreach ($pr in 'SSL 2.0', 'SSL 3.0', 'TLS 1.0', 'TLS 1.1', 'TLS 1.2', 'TLS 1.3') {
        $en = Get-RegValor "$sch\$pr\Server" 'Enabled'
        $estado = if ($null -eq $en) { 'Por defecto del sistema' } elseif ($en -eq 0) { 'Deshabilitado' } else { 'HABILITADO (configurado)' }
        if ($pr -match 'SSL' -and $null -ne $en -and $en -ne 0) { Add-Hallazgo ALTO 'Cifrado' "$pr habilitado" '' $ENS.Confid "Deshabilitar $pr." }
        if ($pr -match 'TLS 1\.[01]') {
            if ($null -ne $en -and $en -ne 0) { Add-Hallazgo MEDIO 'Cifrado' "$pr habilitado explícitamente" '' $ENS.Confid "Deshabilitar $pr si ninguna aplicación lo necesita." }
            elseif ($null -eq $en -and $Build -lt 26100) { Add-Hallazgo BAJO 'Cifrado' "$pr no está deshabilitado (en esta versión de Windows viene activo por defecto)" '' $ENS.Confid "Deshabilitar $pr tras comprobar compatibilidad." }
        }
        [pscustomobject]@{ Protocolo = $pr; Estado = $estado }
    }
    Add-Tabla $tablaTls

    # Directivas de contraseña y cuenta
    Add-Sub 'Directivas de contraseña y bloqueo (locales)'
    $tmp = Join-Path $env:TEMP ("secpol_{0}.inf" -f (Get-Random))
    $null = secedit /export /cfg $tmp /areas SECURITYPOLICY /quiet
    $sp = @{}
    if (Test-Path $tmp) { Get-Content $tmp | ForEach-Object { if ($_ -match '^\s*(\w+)\s*=\s*(.*)$') { $sp[$matches[1]] = $matches[2].Trim() } }; Remove-Item $tmp -Force }
    if ($sp.Count) {
        Add-Dato 'Longitud mínima de contraseña' $sp.MinimumPasswordLength
        Add-Dato 'Complejidad' $(if ($sp.PasswordComplexity -eq '1') { 'Sí' } else { 'No' })
        Add-Dato 'Caducidad (días)' $(if ($sp.MaximumPasswordAge -in '-1', '0') { 'nunca' } else { $sp.MaximumPasswordAge })
        Add-Dato 'Historial de contraseñas' $sp.PasswordHistorySize
        Add-Dato 'Bloqueo tras intentos fallidos' $(if ($sp.LockoutBadCount -eq '0') { 'sin bloqueo' } else { $sp.LockoutBadCount })
        if (-not $EsDC) {
            if ([int]$sp.MinimumPasswordLength -lt 8) { Add-Hallazgo ALTO 'Contraseñas' "Longitud mínima de contraseña insuficiente ($($sp.MinimumPasswordLength))" '' $ENS.Autentic 'Exigir al menos 12 caracteres (o 8 con complejidad y doble factor).' }
            elseif ([int]$sp.MinimumPasswordLength -lt 12) { Add-Hallazgo BAJO 'Contraseñas' "Longitud mínima de contraseña mejorable ($($sp.MinimumPasswordLength))" '' $ENS.Autentic 'Valorar subir a 12 o más caracteres.' }
            if ($sp.PasswordComplexity -ne '1') { Add-Hallazgo MEDIO 'Contraseñas' 'No se exige complejidad de contraseña' '' $ENS.Autentic 'Activar los requisitos de complejidad.' }
            if ($sp.LockoutBadCount -eq '0') { Add-Hallazgo MEDIO 'Contraseñas' 'No hay bloqueo de cuenta tras intentos fallidos' '' $ENS.Autentic 'Configurar el bloqueo de cuenta (p. ej. 5-10 intentos).' }
        }
        if ($sp.ClearTextPassword -eq '1') { Add-Hallazgo ALTO 'Contraseñas' 'Las contraseñas se almacenan con cifrado reversible' 'ClearTextPassword = 1' $ENS.Autentic 'Desactivar el almacenamiento con cifrado reversible.' }
    } else { Add-Linea '   (no se pudieron exportar las directivas; requiere administrador)' }

    # Auditoría
    Add-Sub 'Directiva de auditoría (registro de actividad)'
    $subcats = [ordered]@{
        '{0CCE9215-69AE-11D9-BED3-505054503030}' = 'Inicio de sesión'
        '{0CCE9217-69AE-11D9-BED3-505054503030}' = 'Bloqueo de cuenta'
        '{0CCE9235-69AE-11D9-BED3-505054503030}' = 'Administración de cuentas de usuario'
        '{0CCE9237-69AE-11D9-BED3-505054503030}' = 'Administración de grupos de seguridad'
        '{0CCE922F-69AE-11D9-BED3-505054503030}' = 'Cambio de directiva de auditoría'
        '{0CCE9228-69AE-11D9-BED3-505054503030}' = 'Uso de privilegios confidenciales'
        '{0CCE922B-69AE-11D9-BED3-505054503030}' = 'Creación de procesos'
        '{0CCE9211-69AE-11D9-BED3-505054503030}' = 'Extensión del sistema de seguridad'
    }
    $ap = @(auditpol /get /category:* /r 2>$null | ConvertFrom-Csv)
    if ($ap.Count) {
        $sinAud = @()
        $tablaAud = foreach ($g in $subcats.Keys) {
            $fila = $ap | Where-Object { $_.'Subcategory GUID' -eq $g } | Select-Object -First 1
            $val = if ($fila) { $fila.'Inclusion Setting' } else { 'n/d' }
            if ($val -match '(?i)No Auditing|Sin auditor') { $sinAud += $subcats[$g] }
            [pscustomobject]@{ Subcategoria = $subcats[$g]; Configuracion = $val }
        }
        Add-Tabla $tablaAud
        if ($sinAud.Count) { Add-Hallazgo MEDIO 'Auditoría' "Subcategorías de auditoría importantes sin registrar ($($sinAud.Count))" ($sinAud -join ', ') $ENS.Registro 'Configurar la directiva de auditoría avanzada (correcto y error) para estas subcategorías.' } else { Add-OK 'Las subcategorías clave de auditoría están activas' }
    }
    $logSeg = Get-WinEvent -ListLog Security
    if ($logSeg) {
        Add-Dato 'Tamaño máximo del registro de Seguridad' ("{0:N0} MB" -f ($logSeg.MaximumSizeInBytes / 1MB))
        if ($logSeg.MaximumSizeInBytes -lt 100MB) { Add-Hallazgo BAJO 'Auditoría' 'El registro de Seguridad es pequeño (se sobrescribe rápido)' ("{0:N0} MB" -f ($logSeg.MaximumSizeInBytes / 1MB)) $ENS.Registro 'Ampliar a 1 GB o más en servidores y reenviar los eventos a un SIEM.' }
    }
    $sbl = Get-RegValor 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' 'EnableScriptBlockLogging'
    Add-Dato 'Registro de bloques de script PowerShell' $(if ($sbl -eq 1) { 'Activo' } else { 'No' })
    if ($sbl -ne 1) { Add-Hallazgo BAJO 'Auditoría' 'No está activo el registro de bloques de script de PowerShell' '' $ENS.Registro 'Activar ScriptBlockLogging por directiva.' }
    $ep = Get-ExecutionPolicy -Scope LocalMachine
    Add-Dato 'Directiva de ejecución PowerShell (equipo)' $ep
    if ($ep -in 'Unrestricted', 'Bypass') { Add-Hallazgo BAJO 'Configuración' "Directiva de ejecución de PowerShell permisiva ($ep)" '' $ENS.Config 'Configurar RemoteSigned o AllSigned.' }

    # Otros
    Add-Sub 'Otros'
    try { $sb = Confirm-SecureBootUEFI -ErrorAction Stop; Add-Dato 'Arranque seguro (Secure Boot)' $(if ($sb) { 'Activo' } else { 'Desactivado' }); if (-not $sb) { Add-Hallazgo BAJO 'Configuración' 'Arranque seguro (Secure Boot) desactivado' '' $ENS.Config 'Activar Secure Boot en la UEFI si el hardware lo soporta.' } } catch { Add-Dato 'Arranque seguro (Secure Boot)' 'No soportado (BIOS heredada) o no disponible' }
    $winrm = $Servicios | Where-Object { $_.Name -eq 'WinRM' }
    Add-Dato 'WinRM (administración remota)' $winrm.State
    if ($winrm.State -eq 'Running') {
        $lst = @(Get-ChildItem WSMan:\localhost\Listener -ErrorAction SilentlyContinue | ForEach-Object { ($_.Keys | Where-Object { $_ -like 'Transport=*' }) -replace 'Transport=' })
        if ($lst) { Add-Dato 'Escuchas WinRM' ($lst -join ', ') }
    }

    # Tareas programadas y arranque
    Add-Sub 'Tareas programadas que no son de Microsoft'
    $tareas = @(Get-ScheduledTask | Where-Object { $_.TaskPath -notlike '\Microsoft\*' -and $_.State -ne 'Disabled' })
    if ($tareas.Count) {
        $filasT = foreach ($t in $tareas) {
            $acc = ($t.Actions | ForEach-Object { ($_.Execute + ' ' + $_.Arguments).Trim() }) -join ' | '
            if ($t.Principal.UserId -match '(?i)SYSTEM|S-1-5-18' -and $acc -match '(?i)\\Users\\|\\Temp\\|\\AppData\\|\\Public\\') {
                Add-Hallazgo MEDIO 'Tareas programadas' "Tarea '$($t.TaskName)' se ejecuta como SYSTEM desde una ruta de usuario" $acc $ENS.Config 'Verificar la tarea: un usuario podría sustituir el ejecutable y escalar privilegios.'
            }
            [pscustomobject]@{ Tarea = $t.TaskName; Cuenta = $t.Principal.UserId; Estado = $t.State; Accion = $acc }
        }
        Add-Tabla $filasT
    } else { Add-Linea '   (ninguna)' }
    Add-Sub 'Programas que se ejecutan al iniciar'
    Add-Tabla (Get-CimInstance Win32_StartupCommand | Select-Object @{n='Nombre';e={$_.Name}}, @{n='Usuario';e={$_.User}}, @{n='Comando';e={$_.Command}})
} catch { Add-ErrorSeccion $_ }

# =====================================================================================
#  10. COHERENCIA CON LA FUNCIÓN
# =====================================================================================
Paso 'Coherencia con la función del equipo'
Add-Titulo '10. COHERENCIA ENTRE LA FUNCIÓN DECLARADA Y LO DETECTADO'
try {
    Add-Dato 'Tipo declarado' $TipoTexto
    Add-Dato 'Funciones declaradas' $(if ($RolesDecl.Count) { ($RolesDecl | ForEach-Object { Get-NombreRol $_ }) -join '; ' } else { '(ninguna)' })
    Add-Sub 'Funciones detectadas automáticamente'
    if ($Detectados.Count) { foreach ($k in $Detectados.Keys) { Add-Linea ("   - {0}: {1}" -f (Get-NombreRol $k), $Detectados[$k]) } } else { Add-Linea '   (ninguna función de servidor detectada)' }
    Add-Sub 'Diferencias'
    $dif = 0
    foreach ($k in $Detectados.Keys) {
        if ($RolesDecl -notcontains $k) {
            $dif++
            $sev = if ($TipoEquipo -eq 'PC') { 'MEDIO' } else { 'BAJO' }
            Add-Hallazgo $sev 'Coherencia' "Función detectada pero NO declarada: $(Get-NombreRol $k)" $Detectados[$k] $ENS.Inventario 'Si la función es necesaria, añadirla al inventario; si no, retirar el rol o servicio.'
        }
    }
    foreach ($k in $RolesDecl) {
        $r = $Catalogo | Where-Object { $_.Clave -eq $k }
        if (($r.Svc -or $r.Feat -or $k -in 'ARCHIVOS', 'IMPRESION') -and -not $Detectados.Contains($k)) {
            $dif++; Add-Hallazgo INFO 'Coherencia' "Función declarada pero no detectada: $($r.Nombre)" 'puede estar instalada con un producto no reconocido' $ENS.Inventario 'Verificar el inventario del equipo.'
        }
    }
    if ($TipoEquipo -eq 'PC' -and $EsSrvOS) { $dif++; Add-Hallazgo INFO 'Coherencia' 'Declarado como PC pero tiene sistema operativo de servidor' $OS.Caption $ENS.Inventario 'Revisar la clasificación del equipo.' }
    if ($TipoEquipo -eq 'SERVIDOR' -and -not $EsSrvOS) { $dif++; Add-Hallazgo MEDIO 'Coherencia' 'Declarado como servidor pero usa un sistema operativo de escritorio' $OS.Caption $ENS.Config 'Los servicios de servidor deberían ejecutarse en Windows Server (soporte, licencias y hardening).' }
    if ($dif -eq 0) { Add-OK 'Lo detectado coincide con la función declarada' }
    Add-Sub 'Registro del equipo'
    Add-Dato 'Estado' $EstadoRegistro
    Add-Dato 'Archivo de registro' $RutaRegistro
    if ($EstadoRegistro -match 'SIN REGISTRAR') { Add-Hallazgo INFO 'Coherencia' 'Equipo sin registrar: el tipo y las funciones se han deducido automáticamente' 'ejecución desatendida sin cuestionario previo' $ENS.Inventario 'Ejecutar una vez el script de forma manual para registrar el equipo.' }
    elseif ($EstadoRegistro -match 'pero:') { Add-Hallazgo MEDIO 'Coherencia' 'El equipo ha cambiado desde que se registró' $Motivo $ENS.GestConf 'Revisar el cambio y volver a registrar el equipo ejecutando el script manualmente con -Reconfigurar.' }
} catch { Add-ErrorSeccion $_ }

# =====================================================================================
#  ANEXOS
# =====================================================================================
Add-Titulo 'ANEXO A. SERVICIOS EN EJECUCIÓN (listado completo)'
Add-Tabla ($Servicios | Where-Object { $_.State -eq 'Running' } | Sort-Object Name | Select-Object @{n='Servicio';e={$_.Name}}, @{n='Nombre';e={$_.DisplayName}}, @{n='Inicio';e={$_.StartMode}}, @{n='Cuenta';e={$_.StartName}})
Add-Titulo 'ANEXO B. SOFTWARE INSTALADO (listado completo)'
Add-Tabla ($Software | Select-Object Nombre, Version, Fabricante, Instalado)

# =====================================================================================
#  MONTAJE DEL INFORME
# =====================================================================================
Paso 'Generando informe'
$fin = Get-Date
$hall = @($script:Hallazgos | Sort-Object @{e={$Orden[$_.Criticidad]}}, Categoria)
$cnt = @{}; foreach ($s in 'ALTO', 'MEDIO', 'BAJO', 'INFO') { $cnt[$s] = @($hall | Where-Object Criticidad -eq $s).Count }
$estado = if ($cnt.ALTO -gt 0) { 'DEFICIENTE - hay riesgos altos que requieren actuación prioritaria' }
          elseif ($cnt.MEDIO -gt 5) { 'MEJORABLE - varios riesgos medios a corregir' }
          elseif ($cnt.MEDIO -gt 0) { 'ACEPTABLE CON MEJORAS - pocos riesgos medios' }
          else { 'BUENO - solo observaciones menores' }

$cab = New-Object System.Text.StringBuilder
function Add-C { param([string]$T = '') [void]$cab.AppendLine($T) }
Add-C ('#' * 110)
Add-C '  INFORME DE HARDENING - ANÁLISIS DE SOLO LECTURA (no se ha modificado nada del equipo)'
Add-C ('#' * 110)
Add-C ('  {0,-28}: {1}' -f 'Equipo', $env:COMPUTERNAME)
Add-C ('  {0,-28}: {1}' -f 'Cliente / organización', $(if ($Resp.Cliente) { $Resp.Cliente } else { '(no indicado)' }))
Add-C ('  {0,-28}: {1}' -f 'Usuario responsable', $(if ($Resp.Responsable) { $Resp.Responsable } else { '(no indicado)' }))
Add-C ('  {0,-28}: {1}' -f 'Tipo de equipo', $TipoTexto)
Add-C ('  {0,-28}: {1}' -f 'Funciones declaradas', $(if ($RolesDecl.Count) { ($RolesDecl | ForEach-Object { Get-NombreRol $_ }) -join '; ' } else { '-' }))
Add-C ('  {0,-28}: {1}' -f 'Sistema operativo', "$($OS.Caption) ($($CV.DisplayVersion), compilación $Build.$($CV.UBR))")
Add-C ('  {0,-28}: {1}' -f 'Fecha del análisis', $Inicio.ToString('yyyy-MM-dd HH:mm'))
Add-C ('  {0,-28}: {1}' -f 'Registro del equipo', $EstadoRegistro)
Add-C ('  {0,-28}: {1}' -f 'Ejecutado por', "$env:USERDOMAIN\$env:USERNAME$(if (-not $EsAdmin) { '  (SIN privilegios de administrador: datos incompletos)' })")
Add-C ('  {0,-28}: {1:N0} segundos  (script v{2})' -f 'Duración', ($fin - $Inicio).TotalSeconds, $VersionScript)
Add-C ''
Add-C ('=' * 110)
Add-C ' RESUMEN'
Add-C ('=' * 110)
Add-C "  ESTADO GENERAL: $estado"
Add-C ''
Add-C ('  {0} ALTO : {1,3}   -> corregir cuanto antes' -f $Marcas.ALTO, $cnt.ALTO)
Add-C ('  {0} MEDIO: {1,3}   -> planificar su corrección' -f $Marcas.MEDIO, $cnt.MEDIO)
Add-C ('  {0} BAJO : {1,3}   -> mejoras recomendadas' -f $Marcas.BAJO, $cnt.BAJO)
Add-C ('  {0} INFO : {1,3}   -> para revisar / información' -f $Marcas.INFO, $cnt.INFO)
Add-C ''
Add-C '  Riesgos principales:'
$top = @($hall | Where-Object { $_.Criticidad -in 'ALTO', 'MEDIO' } | Select-Object -First 15)
if ($top.Count) { foreach ($h in $top) { Add-C ('   {0} {1}' -f $Marcas[$h.Criticidad], $h.Hallazgo) } } else { Add-C '   (ninguno alto o medio)' }
Add-C ''
Add-C '  Cómo leer este informe: cada apartado muestra primero los datos y después la valoración. Las líneas que'
Add-C '  empiezan por [!!!], [!! ] o [!  ] son problemas; [ OK] indica que la comprobación es correcta. Al final se'
Add-C '  incluye la lista completa de hallazgos con la medida del ENS afectada y la recomendación.'

$pie = New-Object System.Text.StringBuilder
function Add-P { param([string]$T = '') [void]$pie.AppendLine($T) }
Add-P ''
Add-P ('=' * 110)
Add-P ' 11. LISTA COMPLETA DE HALLAZGOS Y RECOMENDACIONES (ordenada por criticidad)'
Add-P ('=' * 110)
$i = 0
foreach ($h in $hall) {
    $i++
    Add-P ('{0,3}. {1} [{2}] {3}' -f $i, $Marcas[$h.Criticidad], $h.Categoria, $h.Hallazgo)
    if ($h.Detalle)       { Add-P ('       Detalle       : ' + $h.Detalle) }
    if ($h.MedidaENS)     { Add-P ('       Medida ENS    : ' + $h.MedidaENS) }
    if ($h.Recomendacion) { Add-P ('       Recomendación : ' + $h.Recomendacion) }
}
Add-P ''
Add-P ('#' * 110)
Add-P '  Nota: la detección de versiones vulnerables es offline (lista de referencia interna del script, actualizada a'
Add-P '  2026-11). No sustituye a un escáner de vulnerabilidades. Las fechas de fin de soporte deben verificarse.'
Add-P ('#' * 110)

# Ensamblar: cabecera + resumen + cuerpo (apartados 1-10) + lista de hallazgos, y los anexos al final
$cuerpoTxt = $script:Cuerpo.ToString()
$idxAnexo = $cuerpoTxt.IndexOf('ANEXO A.')
if ($idxAnexo -gt 0) {
    $corte = $cuerpoTxt.LastIndexOf(('=' * 110), $idxAnexo)
    $corte = $cuerpoTxt.LastIndexOf("`n", [Math]::Max(0, $corte - 2))
    $principal = $cuerpoTxt.Substring(0, $corte); $anexos = $cuerpoTxt.Substring($corte)
} else { $principal = $cuerpoTxt; $anexos = '' }
$textoFinal = $cab.ToString() + $principal + $pie.ToString() + $anexos

# Guardar
try {
    $nueva = -not (Test-Path $CarpetaSalida)
    if ($nueva) {
        New-Item -ItemType Directory -Path $CarpetaSalida -Force | Out-Null
        # El informe contiene información sensible: acceso solo para Administradores, SYSTEM y quien lo ejecuta
        $yo = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
        $null = icacls $CarpetaSalida /inheritance:r /grant:r '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' "*${yo}:(OI)(CI)F" 2>$null
    }
    $base = '{0}_{1}' -f $env:COMPUTERNAME, $Inicio.ToString('yyyy-MM-dd_HHmm')
    $rutaTxt = Join-Path $CarpetaSalida "$base.txt"
    $rutaCsv = Join-Path $CarpetaSalida "${base}_hallazgos.csv"
    [IO.File]::WriteAllText($rutaTxt, $textoFinal, (New-Object System.Text.UTF8Encoding $true))
    $hall | Select-Object @{n='Equipo';e={$env:COMPUTERNAME}}, @{n='Cliente';e={$Resp.Cliente}}, @{n='Fecha';e={$Inicio.ToString('yyyy-MM-dd')}},
        Criticidad, Categoria, Hallazgo, Detalle, MedidaENS, Recomendacion |
        Export-Csv -Path $rutaCsv -Delimiter ';' -NoTypeInformation -Encoding UTF8
    Write-Host ''
    Write-Host '  ANÁLISIS COMPLETADO' -ForegroundColor Green
    Write-Host ("  Estado general: {0}" -f $estado)
    Write-Host ("  ALTO: {0}   MEDIO: {1}   BAJO: {2}   INFO: {3}" -f $cnt.ALTO, $cnt.MEDIO, $cnt.BAJO, $cnt.INFO)
    Write-Host "  Informe  : $rutaTxt"
    Write-Host "  Hallazgos: $rutaCsv"
    if (-not $SinVentana -and $Interactivo) {
        try {
            Add-Type -AssemblyName System.Windows.Forms -ErrorAction Stop
            $r = [System.Windows.Forms.MessageBox]::Show("Análisis completado.`n`nEstado: $estado`nALTO: $($cnt.ALTO)   MEDIO: $($cnt.MEDIO)   BAJO: $($cnt.BAJO)   INFO: $($cnt.INFO)`n`nInforme: $rutaTxt`n`n¿Abrir el informe ahora?", 'Hardening', 'YesNo', 'Information')
            if ($r -eq 'Yes') { Start-Process notepad.exe -ArgumentList "`"$rutaTxt`"" }
        } catch {}
    }
} catch {
    Write-Host "  ERROR al guardar el informe en ${CarpetaSalida}: $($_.Exception.Message)" -ForegroundColor Red
}
