# Unidad 18 — Resolución de Laboratorios: Cyber Threat Intelligence y Threat Hunting

> **Nota de cumplimiento y ética:** Todas las prácticas aquí documentadas son ejercicios analíticos y defensivos basados en datos sintéticos y entornos controlados. Las consultas propuestas están diseñadas para ser ejecutadas únicamente en sistemas propios o expresamente autorizados.

---

## Laboratorio 01 — Evaluación de una fuente CTI

### Análisis de Observables
Al recibir inteligencia de amenazas externa, es fundamental evaluar la **confiabilidad de la fuente**, la **vigencia temporal** y la **especificidad técnica** antes de aplicar bloqueos preventivos que puedan afectar la operación.

| Observable | Tipo | Evaluación de Calidad | Acción Recomendada |
| :--- | :--- | :--- | :--- |
| `203.0.113.41` | Dirección IPv4 | **Media-Alta.** Proviene de una fuente primaria (CERT) y tiene fecha reciente (`2026-12-01`). Sin embargo, las IPs suelen ser volátiles o compartidas (NAT/Cloud). | Realizar *retro-hunting* en logs de proxy, firewall y DNS en una ventana acotada (ej. $\pm 7$ días alrededor del 2026-12-01). No aplicar bloqueo permanente sin validar impacto. |
| `portal-acceso.example.test` | Dominio | **Baja.** Carece de marca temporal (`No consta`) y proviene de una fuente secundaria (blog). Podría ser un indicador caducado o un dominio ya sinkholeado/reasignado. | Mantener en estado de observación (*watchlist*). Consultar registros Passive DNS y WHOIS para determinar su historial y confirmar la cita en el informe original del CERT antes de escalar. |
| `a6f3...` | Hash parcial | **Insuficiente.** Una huella truncada sufre de alto riesgo de colisión y no es utilizable en motores EDR, YARA o SIEM para búsquedas de integridad deterministas. | Descartar para detección automatizada. Solicitar al analista externo el hash criptográfico completo (preferiblemente SHA-256) y el contexto de ejecución del archivo. |

---

## Laboratorio 02 — Construir un PIR (Priority Intelligence Requirement)

### Definición del PIR
* **Pregunta Central:** ¿Se registraron inscripciones de nuevos factores de autenticación multifactor (MFA) asociadas a tickets de recuperación no verificados entre el 1 y el 14 de diciembre de 2026, seguidas de inicios de sesión desde dispositivos no corporativos y descargas anómalas de información?

### Plan de Recolección y Correlación
1. **Sistema de Ticketing (ITSM):** Filtrar solicitudes de categoría "Restablecimiento de MFA" o "Soporte de Acceso" creadas entre `2026-12-01T00:00:00Z` y `2026-12-14T23:59:59Z` que carezcan de registro de validación de identidad secundaria.
2. **Logs del Proveedor de Identidad (IdP):** Extraer eventos de tipo `mfa.factor.activate` o `user.mfa.enroll` para los usuarios identificados en el paso anterior.
3. **Registros de Autenticación e Inventario (MDM/EDR):** Cruzar los inicios de sesión exitosos posteriores al cambio de MFA con la base de datos de activos para identificar dispositivos con estado `unmanaged` o `unknown`.
4. **Logs de Aplicaciones SaaS / DLP:** Cuantificar operaciones de lectura, sincronización o descarga (`file_download`, `file_sync`) en las 24 horas posteriores al acceso desde el dispositivo no administrado.

### Criterio de Cierre y Entregable
* **Entregable:** Línea de tiempo unificada por identidad afectada con evidencia correlacionada.
* **Gestión de Brechas (Gaps):** Documentar explícitamente cualquier cuenta o período donde la telemetría esté incompleta (por ejemplo, usuarios sin licencia de auditoría avanzada en SaaS o logs de ticketing sin ID de agente).

---

## Laboratorio 03 — IOC frente a IOA

### Comparativa Analítica
* **Indicador de Compromiso (IOC):** El dominio `files.example.test` actúa como un artefacto forense estático. Dado que aloja servicios legítimos compartidos (modelo *Living off Trusted Sites* o infraestructura dual), su presencia en los logs de red tiene un alto índice de falsos positivos.
* **Indicador de Ataque (IOA):** La secuencia conductual observada en el segundo equipo (conexión a servicio compartido $\rightarrow$ descarga en ruta volátil/temporal $\rightarrow$ ejecución de binario no firmado/desconocido) describe la intención y mecánica del adversario, independientemente del dominio utilizado.

### Pasos de Corroboración Causal
Para confirmar el compromiso en el segundo equipo sin depender únicamente del dominio:
1. Verificar en la telemetría de EDR el **árbol de procesos** (ej. navegador o `curl.exe`/`powershell.exe` generando un proceso hijo en `%TEMP%` o `/tmp`).
2. Confirmar la **marca temporal exacta** entre la conexión TLS hacia `files.example.test` y la creación del archivo en disco (correlación de flujo de red y eventos de sistema de archivos).
3. Revisar mecanismos de **persistencia** inmediatos (tareas programadas, claves Run, servicios) generados por el proceso desconocido.

---

## Laboratorio 04 — Reconocer una limitación de atribución

### Evaluación de Atribución (Modelo Diamond / MITRE ATT&CK)
El uso de una herramienta legítima de administración remota (software RMM o binarios nativos del sistema, técnica **LOLBins / T1219**) representa una coincidencia a nivel de **Capacidad** y **TTP**, pero es insuficiente para realizar una **Atribución** a un grupo de amenazas específico.

### Redacción Sugerida para el Informe
> *"Durante la investigación se observó el uso anómalo de [Herramienta Legítima] para el movimiento lateral/administración remota, comportamiento consistente con la técnica MITRE ATT&CK T1219 (Remote Access Software). Si bien informes públicos documentan el uso de esta misma utilidad por parte del actor [Nombre del Grupo], dicha herramienta es de uso dual y ampliamente empleada tanto por administradores legítimos como por múltiples actores de amenazas. Por lo tanto, **no es posible atribuir este incidente a dicho grupo** basándose únicamente en este artefacto."*

### Evidencia Adicional Requerida para Atribución
* Infraestructura de comando y control (C2) exclusiva o con patrones de registro históricos vinculados al actor.
* Carga útil secundaria (*payloads* personalizados) con similitudes de código, certificados digitales robados o cadenas de compilación únicas.
* Victimología y objetivos alineados con la motivación conocida del actor, respaldados por inteligencia de múltiples fuentes.

---

## Laboratorio 05 — Línea temporal de incidentes

### Normalización a UTC
Para reconstruir la secuencia sin errores de zona horaria, se convierten todos los registros al estándar **UTC (Z)**:

1. `2026-12-10T12:03:00Z` $\rightarrow$ **12:03:00 UTC** (Sin conversión necesaria).
2. `2026-12-10T09:08:00-03:00` $\rightarrow$ Se suman 3 horas $\rightarrow$ **12:08:00 UTC**.
3. `2026-12-10T12:10:00Z` $\rightarrow$ **12:10:00 UTC** (Sin conversión necesaria).

### Línea de Tiempo Reconstruida

| Marca Temporal (UTC) | Usuario | Evento | Detalle / Activo |
| :--- | :--- | :--- | :--- |
| `2026-12-10 12:03:00` | `ana@example.test` | `mfa_factor_added` | Host: `idp` |
| `2026-12-10 12:08:00` | `ana@example.test` | `login_success` | Dispositivo: `unmanaged-7` |
| `2026-12-10 12:10:00` | `ana@example.test` | `file_download` | Cantidad: `210` archivos |

### Interpretación Analítica
La secuencia de 7 minutos entre el registro de un nuevo factor MFA, el acceso desde un equipo no gestionado y la descarga masiva de 210 archivos constituye una anomalía conductual de alta prioridad. No obstante, **la correlación temporal no prueba malicia por sí sola**: debe validarse con la usuaria si registró un nuevo teléfono personal y realizó un respaldo legítimo antes de declarar un incidente confirmado.

---

## Laboratorio 06 — Contar cuentas distintas con Python

### Implementación Mejorada del Script
Además de replicar el conteo base, en un entorno de *Threat Hunting* resulta útil calcular la ventana de tiempo entre el primer y último fallo para distinguir automatización rápida de errores humanos.

```python
import csv
from collections import defaultdict
from datetime import datetime

# Estructura para almacenar fallos, cuentas únicas y marcas de tiempo
analisis_ip = defaultdict(lambda: {"fallos": 0, "cuentas": set(), "tiempos": []})

with open("eventos.csv", encoding="utf-8", newline="") as archivo:
    lector = csv.DictReader(archivo)
    for fila in lector:
        if fila["outcome"] != "fail":
            continue
        
        ip = fila["ip"]
        analisis_ip[ip]["fallos"] += 1
        analisis_ip[ip]["cuentas"].add(fila["user"])
        analisis_ip[ip]["tiempos"].append(datetime.fromisoformat(fila["time"].replace("Z", "+00:00")))

print(f"{'IP Origen':<15} | {'Fallos':<6} | {'Cuentas':<7} | {'Duración (seg)':<14} | {'Patrón Sugerido'}")
print("-" * 70)

for ip, datos in sorted(analisis_ip.items()):
    duracion = (max(datos["tiempos"]) - min(datos["tiempos"])).total_seconds()
    num_cuentas = len(datos["cuentas"])
    
    # Heurística básica de clasificación
    patron = "Posible Password Spraying" if num_cuentas >= 3 else "Fallo puntual / Posible olvido"
    
    print(f"{ip:<15} | {datos['fallos']:<6} | {num_cuentas:<7} | {duracion:<14.0f} | {patron}")
```

### Resultados y Análisis
* **`192.0.2.30`**: 4 fallos distribuidos en 3 cuentas (`ana`, `luis`, `vero`) en un lapso de 300 segundos (5 minutos). Este comportamiento horizontal (una IP contra múltiples usuarios) es característico de **Password Spraying** (MITRE ATT&CK T1110.003).
* **`192.0.2.31`**: 2 fallos sobre una única cuenta (`ana`) en 60 segundos. Sugiere un error tipográfico de contraseña por parte del usuario legítimo.
* **Contexto necesario:** Antes de bloquear `192.0.2.30`, se debe verificar en el inventario de red si corresponde a una puerta de enlace NAT corporativa, un proxy de salida o una VPN compartida por múltiples empleados.

---

## Laboratorio 07 — Probar una hipótesis con un contraejemplo

### Ciclo de Refinamiento de Hipótesis (Threat Hunting)
* **Hipótesis Inicial (H1):** *Todo endpoint interno que establezca conexiones HTTPS salientes con intervalos regulares de 60 segundos está ejecutando un implant C2 (Beaconing).*
* **Resultado de la Prueba:** Refutada por contraejemplo. El tráfico pertenece a un agente de monitoreo autorizado cuya huella TLS (JA3/JA4), dominio de destino y proceso padre coinciden con la línea base de software aprobado.

### Hipótesis Rediseñada (H2)
> *"Los procesos no firmados o ejecutados desde rutas de usuario (`AppData`, `Temp`, `/tmp`) que realicen conexiones HTTPS periódicas hacia dominios recién registrados (< 30 días) o sin categorización en el proxy corporativo representan actividad potencial de Comando y Control (C2)."*

**Variables incorporadas para reducir falsos positivos:**
1. Integridad y firma digital del binario que origina el socket.
2. Ruta de ejecución en disco y antigüedad del archivo.
3. Reputación, antigüedad y prevalencia del destino en la organización (buscando destinos raros o únicos).

---

## Laboratorio 08 — Hunting en Windows

### Consulta PowerShell Estructurada para Análisis
Para facilitar el análisis sin depender de cadenas de texto sin procesar en el campo `Message`, se puede extraer directamente las propiedades XML del evento (`Properties`) para separar el usuario objetivo, el tipo de logon (`LogonType`) y la IP de origen:

```powershell
# Consulta de lectura local para eventos 4624 (Éxito) y 4625 (Fallo) en las últimas 24 horas
$Eventos = Get-WinEvent -FilterHashtable @{
    LogName   = 'Security'
    Id        = 4624, 4625
    StartTime = (Get-Date).AddDays(-1)
} -MaxEvents 200 -ErrorAction SilentlyContinue

$Resultados = foreach ($Ev in $Eventos) {
    $Xml = [xml]$Ev.ToXml()
    $Datos = @{}
    foreach ($Node in $Xml.Event.EventData.Data) {
        $Datos[$Node.Name] = $Node.'#text'
    }

    [PSCustomObject]@{
        FechaUTC     = $Ev.TimeCreated.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
        EventoID     = $Ev.Id
        Resultado    = if ($Ev.Id -eq 4624) { "Éxito" } else { "Fallo" }
        Usuario      = $Datos['TargetUserName']
        Dominio      = $Datos['TargetDomainName']
        TipoLogon    = $Datos['LogonType']
        IPOrigen     = $Datos['IpAddress']
        Proceso      = $Datos['ProcessName']
    }
}

$Resultados | Format-Table -AutoSize
```

### Guía de Interpretación y Límites Operativos
* **Tipos de Logon Clave:**
  * `LogonType 2`: Interactivo (local en consola).
  * `LogonType 3`: Red (acceso a carpetas compartidas SMB, WMI, PSRemoting).
  * `LogonType 10`: Interactivo remoto (RDP).
* **Detección de Automatizaciones:** Filtrar cuentas de servicio (`SYSTEM`, `LOCAL SERVICE` o cuentas terminadas en `$`) que generan cientos de eventos `LogonType 3` o `5` de forma regular para aislarlas de la actividad humana.
* **Registro de Limitaciones:** Si la consulta no devuelve resultados o arroja acceso denegado, debe documentarse si la sesión carece de privilegios de Administrador/Lector de registros de eventos o si la política de auditoría local (`auditpol /get /category:"Logon/Logoff"`) tiene deshabilitado el registro de fallos.

---

## Laboratorio 09 — Hunting en Linux

### Comandos de Investigación en `systemd-journald`
Dependiendo de la distribución (ej. Debian/Ubuntu usan `ssh`, mientras que RHEL/CentOS/Fedora usan `sshd`), se recomienda consultar ambas unidades o filtrar por identificador de proceso:

```bash
# 1. Consultar eventos del servicio SSH en las últimas 24 horas (compatible con Debian y RHEL)
journalctl -u ssh -u sshd --since "24 hours ago" --no-pager

# 2. Buscar intentos de autenticación fallidos o usuarios inválidos
journalctl -u ssh -u sshd --since "24 hours ago" --no-pager | grep -E "Failed password|Invalid user|Accepted publickey"

# 3. Auditar ejecuciones de elevación de privilegios (sudo)
journalctl _COMM=sudo --since "24 hours ago" --no-pager
```

### Criterios de Correlación
Una única línea de fallo SSH desde Internet es ruido habitual en servidores expuestos. Para establecer una hipótesis de intrusión se debe correlacionar:
1. Un evento `Accepted password` o `Accepted publickey` precedido de múltiples fallos desde la misma IP.
2. El inicio de sesión interactivo (`pam_unix(sshd:session): session opened`) seguido en pocos segundos por ejecución de comandos administrativos vía `sudo` o creación de archivos en `/tmp` o `~/.ssh/authorized_keys`.
3. Verificar `/etc/ssh/sshd_config` para confirmar si `PermitRootLogin` o `PasswordAuthentication` están habilitados, evaluando la exposición real del sistema.

---

## Laboratorio 10 — Un esquema STIX conceptual

### Objeto STIX 2.1 Validado
El objeto JSON proporcionado cumple con la estructura base de un **STIX Domain Object (SDO)** de tipo `indicator` bajo la especificación **STIX 2.1**:

* **`type` / `spec_version`:** Define el esquema estructural (`indicator` v2.1).
* **`id`:** Identificador único universal (UUIDv4) prefijado por el tipo de objeto (`indicator--...`).
* **`pattern_type` y `pattern`:** Utiliza la sintaxis de observación STIX (`[domain-name:value = '...']`) para describir el observable técnico.

### Diferencia entre STIX y TAXII
* **STIX (Structured Threat Information Expression):** Es el *lenguaje* y formato de serialización (JSON) que describe la inteligencia de amenazas (indicadores, actores, campañas, relaciones).
* **TAXII (Trusted Automated Exchange of Intelligence Information):** Es el *protocolo de transporte* a nivel de aplicación (sobre HTTPS) utilizado para compartir, publicar y suscribirse a colecciones de objetos STIX entre organizaciones.

---

## Laboratorio 11 — Cuándo una regla necesita tuning

### Diagnóstico del Problema
Una regla de correlación que dispara 800 alertas/hora agrupadas bajo la IP de un concentrador VPN sufre de **ceguera de origen** (NAT/Proxy), mezclando actividad legítima de cientos de usuarios con posibles ataques reales. Aplicar una lista blanca (*allowlist*) a toda la IP del concentrador VPN crearía un punto ciego crítico.

### Estrategia de Ajuste (Tuning)
1. **Extracción de IP Real:** Modificar el *parsing* de los logs de aplicación/IdP para extraer el campo `X-Forwarded-For` o `Client-IP` original antes del concentrador VPN, o bien correlacionar el evento de autenticación con el log de asignación de IP interna del propio servidor VPN.
2. **Agregación por Identidad y Sesión:** Cambiar la lógica de la regla de *"Contar fallos por IP > Umbral"* a *"Contar cuentas distintas fallidas por IP real en ventana de 10 minutos"* (detección de *Password Spraying*) y *"Contar fallos consecutivos por Usuario en ventana de 5 minutos"* (detección de fuerza bruta).
3. **Exclusiones Estrechas:** Si existen procesos automatizados detrás de la VPN que generan fallos conocidos (ej. un servidor de pruebas), excluir únicamente la combinación exacta de `(IP_Origen + User_Agent + Cuenta_Servicio)` documentada bajo un ticket de cambio aprobado.

---

## Laboratorio 12 — Informe CTI de una página

### Evaluación de Riesgo: Campañas de Ingeniería Social contra Help Desk

* **Fecha:** 11 de diciembre de 2026  
* **Destinatario:** Gerencia de Seguridad de la Información y Operaciones IT  
* **Clasificación:** TLP:GREEN  

#### 1. Pregunta de Inteligencia
¿Representan las campañas activas de suplantación de identidad telefónica (*vishing*) dirigidas a mesas de ayuda un riesgo material de intrusión para nuestra organización en el corto plazo?

#### 2. Hallazgos Clave
* **Superficie de Exposición Interna:** El procedimiento actual de la mesa de ayuda permite el restablecimiento de factores MFA mediante llamada telefónica validando únicamente datos estáticos del empleado (número de legajo y fecha de nacimiento), sin exigir verificación por un segundo canal independiente.
* **Telemetría Histórica:** Durante la revisión de los últimos 14 días de registros de auditoría del IdP y tickets de soporte, **no se identificaron compromisos confirmados** ni patrones de inscripción anómala de dispositivos asociados a este vector.

#### 3. Valoración Analítica
Existe una **probabilidad media-alta** de éxito en caso de que un actor dirija esta técnica contra nuestra organización, debido a la brecha procedimental en el flujo de recuperación de credenciales. Sin embargo, con **confianza media**, afirmamos que no existe evidencia de explotación activa en el entorno analizado hasta la fecha.

#### 4. Recomendaciones Accionables
1. **Inmediato (Proceso):** Exigir verificación por video o aprobación de un supervisor directo antes de ejecutar cualquier restablecimiento de MFA por vía telefónica.
2. **Corto Plazo (Detección):** Implementar una alerta de alta prioridad en el SIEM que correlacione eventos de `MFA Reset` seguidos de `Login from Unmanaged Device` en menos de 24 horas.
3. **Concienciación:** Realizar simulaciones de *vishing* y capacitación específica para los operadores del Help Desk sobre técnicas de presión psicológica.

#### 5. Limitaciones y Brechas de Inteligencia
Esta evaluación se basa únicamente en 14 días de retención de logs detallados. Adicionalmente, se detectó una pérdida de telemetría de 3 horas en la ingesta de logs del IdP el día 8 de diciembre, lo que impide descartar al 100% actividad ocurrida exclusivamente en esa ventana.

---

## Laboratorio 13 — Reconstruir un evento histórico

### Caso Seleccionado: Campaña de *Living off the Land* atribuida a Volt Typhoon (Advisory CISA AA23-144a)

| Dimensión | Detalle Documentado (Fuente Primaria: CISA / NSA / FBI) |
| :--- | :--- |
| **Fecha del Hecho** | Actividad observada desde al menos mediados de 2021 hasta mayo de 2023. |
| **Fecha del Informe** | 24 de mayo de 2023 (Advisory conjunto AA23-144a, actualizado posteriormente en febrero de 2024 como AA24-038A). |
| **Conductas Documentadas** | Acceso inicial a través de dispositivos de borde (routers/firewalls SOHO vulnerables), recolección de credenciales mediante volcado de `ntds.dit` usando utilidades nativas (`ntdsutil.exe`, `vssadmin.exe`), y movimiento lateral mediante comandos nativos de Windows (`wmic`, `netsh`, `powershell`) evitando el despliegue de malware tradicional en disco. |
| **Señales Defensivas Observables** | 1. Ejecución de `ntdsutil.exe` o `vssadmin create shadow` en controladores de dominio fuera de ventanas de respaldo.<br>2. Reglas de redirección de puertos configuradas mediante `netsh interface portproxy`.<br>3. Inicios de sesión administrativos en horas inusuales desde IPs residenciales o nodos de borde comprometidos. |

### Hipótesis de Hunting Derivada y Logs Necesarios
* **Hipótesis:** *Un adversario con acceso válido está utilizando utilidades administrativas nativas de Windows para extraer la base de datos de Active Directory (`ntds.dit`) o crear túneles de red ocultos mediante `netsh`.*
* **Telemetría Requerida:**
  * Logs de creación de procesos con línea de comandos completa (**Windows Event ID 4688** con auditoría de línea de comandos habilitada o **Sysmon Event ID 1**).
  * Logs de seguridad de Controladores de Dominio para detectar accesos anómalos a servicios de directorio.
  * Configuración histórica y cambios en el registro de `HKLM\SYSTEM\CurrentControlSet\Services\PortProxy\v4tov4`.

---

## Laboratorio 14 — Proyecto Integrador: Investigación de Posible Compromiso de Identidad

### Informe Técnico de Investigación y Respuesta

* **ID de Caso:** HUNT-2026-1211-01  
* **Analista:** Equipo de Threat Hunting / CTI  
* **Estado:** Escalado a Respuesta a Incidentes (IR) e Identidad  

#### 1. Resumen Ejecutivo
Se detectó una secuencia anómala en la cuenta corporativa `ana@example.test` el 10 de diciembre de 2026, consistente en la adición de un nuevo factor MFA, seguida a los 5 minutos por un inicio de sesión desde un equipo no administrado y la descarga masiva de 210 documentos en los 2 minutos posteriores. Aunque existe un reporte reciente de CTI que advierte sobre campañas de suplantación de soporte telefónico, aún no se confirma si el evento responde a un compromiso externo o a una acción legítima no documentada de la usuaria. Se recomienda la contención preventiva inmediata y el escalamiento a Incident Response.

#### 2. Cronología Unificada (UTC)

| Marca Temporal (UTC) | Fuente de Log | Identidad | Evento / Acción | Artefactos Técnicos |
| :--- | :--- | :--- | :--- | :--- |
| `2026-12-10T12:03:00Z` | IdP Audit Log | `ana@example.test` | Inscripción de nuevo factor MFA (`mfa_factor_added`) | Host origen: `idp` (Falta IP cliente en log) |
| `2026-12-10T12:08:00Z` | IdP Sign-in Log | `ana@example.test` | Autenticación exitosa (`login_success`) | Dispositivo: `unmanaged-7` (SO no corporativo) |
| `2026-12-10T12:10:00Z` | SaaS / DLP Log | `ana@example.test` | Descarga masiva (`file_download`) | Volumen: 210 archivos en < 60 segundos |

#### 3. Análisis de Hipótesis

* **Hipótesis A (Compromiso por Ingeniería Social / Account Takeover):** Un atacante persuadió al soporte técnico o a la usuaria para registrar un dispositivo MFA propio (`12:03Z`), accedió desde su infraestructura (`unmanaged-7` a las `12:08Z`) y exfiltró información sensible (`12:10Z`).
* **Hipótesis B (Actividad Legítima Anómala):** La usuaria adquirió un nuevo teléfono móvil, configuró su aplicación autenticadora de forma legítima, accedió temporalmente desde su computadora personal (`unmanaged-7`) y descargó una carpeta de trabajo necesaria para una presentación externa.

#### 4. Relación Prudente con Inteligencia de Amenazas (CTI)
El comportamiento observado coincide tácticamente con los reportes recientes sobre campañas de suplantación de soporte (MITRE ATT&CK **T1556.006 - Modify Authentication Process: Multi-Factor Authentication** y **T1530 - Data from Cloud Storage**). Sin embargo, siguiendo las buenas prácticas de inteligencia, **no se atribuye este incidente a ningún grupo de amenazas específico**, ya que las técnicas empleadas son genéricas y carecemos de indicadores de infraestructura exclusivos del actor.

#### 5. Limitaciones de Visibilidad
* El registro de alta de MFA (`12:03Z`) únicamente reporta el servidor interno (`idp`) y no conserva la dirección IP de origen ni el ID del agente de soporte que autorizó el cambio.
* No se dispone de registros del sistema de tickets de soporte cruzados automáticamente para verificar si existió una llamada previa.

#### 6. Decisión de Escalamiento y Próximos Pasos
Debido al riesgo de exfiltración de 210 documentos hacia un activo fuera del control corporativo (`unmanaged-7`), el caso cumple con los criterios de severidad para **escalar inmediatamente al equipo de Incident Response (IR) y Administración de Identidades (IAM)** bajo los siguientes pasos:
1. **Contención (IAM):** Revocar las sesiones activas de `ana@example.test`, suspender temporalmente el factor MFA añadido a las `12:03Z` y forzar un restablecimiento de contraseña.
2. **Validación (IR):** Contactar a la usuaria `ana@example.test` a través de su teléfono corporativo registrado o vía su supervisor directo (nunca por el canal potencialmente comprometido) para confirmar si reconoce la actividad.
3. **Alcance (Forense SaaS):** Auditar los metadatos de los 210 archivos descargados para determinar su nivel de clasificación de confidencialidad.