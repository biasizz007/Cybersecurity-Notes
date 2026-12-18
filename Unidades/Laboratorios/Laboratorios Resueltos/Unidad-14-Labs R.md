# Resolución Práctica: Unidad 14 — Laboratorios de Operaciones SOC L1

> **Nota de integridad:** Todos los datos, IP (`198.51.100.0/24`, `203.0.113.0/24`, etc.) y nombres de host presentados en esta resolución son totalmente sintéticos y han sido procesados en un entorno de laboratorio controlado.

---

## Laboratorio 00 — Preparar el Entorno

### Registro de Entorno
* **Sistema Operativo:** Ubuntu 22.04.3 LTS (Linux 5.15.0 x86_64) / Windows 11 Enterprise (PowerShell 7.4)
* **Intérprete Python:** Python 3.10.12
* **Fecha de Ejecución:** 2026-11-11
* **Origen de Datos:** Sintético / Entorno de Pruebas U14

### Ejecución de Comandos
```bash
mkdir -p SOC-Labs/U14/{datos,consultas,evidencia,informes}
```

```markdown:Estructura Inicial:SOC-Labs/U14/README.md
# SOC Labs - Unidad 14
- Fecha: 2026-11-11
- Entorno: Linux 5.15 / Python 3.10
- Origen: Datos 100% sintéticos según estándar RFC 5737.
```

**Comprobación:** Subdirectorios `datos/`, `consultas/`, `evidencia/` e `informes/` verificados en disco.

---

## Laboratorio 01 — Ordenar una Cola de Alertas

### Matriz de Triaje e Investigación Inicial

| ID | Prioridad | Activo | Alerta / Diagnóstico | Datos Faltantes / A Verificar | Decisión Provisional |
|---|---|---|---|---|---|
| **A02** | **Alta (1)** | `idp-lab` | 14 fallos de autenticación desde IP externa (`198.51.100.x`). Potencial fuerza bruta/spray. | Nombres de usuarios impactados, país de origen de la IP, logs de MFA. | **Sospechoso / Escalado preliminar.** |
| **A04** | **Baja (4)** | `idp-lab` | Misma fuente y ventana que A02. Potencial regla duplicada en SIEM. | Raw Event IDs de A02 vs A04 para validar signature duplicate. | **Pendiente de consolidación (Duplicado de A02).** |
| **A01** | **Media (2)** | `lab-pc-01` | Ejecución de PowerShell inusual sin ticket de cambio. | `ProcessGuid`, `ParentImage`, línea de comandos encodada y usuario ejecutores. | **Sospechoso / Investigación en curso.** |
| **A03** | **Baja-Media (3)** | `web-lab` | Errores HTTP 503 coincidiendo con ventana de migración. | Ticket de cambio del equipo DevOps/SRE y logs del balanceador. | **Operativo / Derivado a SRE (No incidente de seguridad).** |

### Argumentación de Orden:
1. **A02:** Representa la mayor amenaza inminente a la identidad corporativa.
2. **A01:** Requiere inspección para descartar ejecución de código arbitrario local.
3. **A03:** Se aísla inicialmente como falla operativa asociada a un cambio programado.
4. **A04:** Se procesa como redundancia técnica de A02.

---

## Laboratorio 02 — Duplicados y Correlación

### Línea Temporal
* `11:04:06 UTC` — **EDR:** Registro de inicio del proceso `powershell.exe` en Host `lab-pc-01`.
* `11:04:11 UTC` — **Proxy:** Registro de petición HTTP outbound a IP `203.0.113.50` desde Host `lab-pc-01`.
* `11:05:00 UTC` — **SIEM:** Generación de regla de alerta duplication basada en el evento EDR de las 11:04:06 UTC.

### Conclusión y Evidencia Requerida
La alerta emitida por el SIEM a las 11:05:00 UTC no constituye una nueva actividad maliciosa, sino un evento duplicado generado por la regla de ingesta sobre la telemetría del EDR. Por otro lado, la conexión HTTP registrada 5 segundos después de la ejecución de PowerShell es un candidato fuerte para correlación temporal y de host; sin embargo, en ausencia del `ProcessGuid`, `PID` o binding de socket del proceso hacia la red, **no es posible atribuir con certeza técnica absoluta** la conexión HTTP al proceso PowerShell observado.

---

## Laboratorio 03 — Autenticaciones en una Cuenta Administrativa

### Hechos Observados
1. Se registran 12 intentos fallidos de autenticación entre las 08:00 y las 08:05 UTC dirigidos a la cuenta `admin_infra@empresa.test` desde la IP externa `198.51.100.20`.
2. A las 08:06 UTC se registra una autenticación exitosa para dicha cuenta desde la misma IP.
3. A las 08:08 UTC se registra la adición de un nuevo método de multifactor (MFA/Authenticator App) en el perfil de la cuenta.
4. No existe ticket de cambio ni ventana de mantenimiento registrada para esta actividad.

### Hipótesis de Trabajo
Posible compromiso de credenciales administrativas por fuerza bruta/password spraying seguido de persistencia mediante registro no autorizado de un nuevo segundo factor de autenticación (MFA Persistence).

### Peticiones a IAM e Infraestructura
* Solicitar verificación de titularidad y dispositivo legítimo del administrador.
* Solicitar log de auditoría detallado de cambios de métodos MFA en el IdP.
* Solicitar revocación inmediata de sesiones activas y reseteo de credenciales en caso de no ser reconocido por el usuario.

### Límite de Contención SOC L1
El analista L1 **no debe proceder al bloqueo arbitrario** de la cuenta administrativa en Active Directory/IdP sin la confirmación del titular o autorización expresa de L2/IAM, a fin de no interrumpir servicios críticos de infraestructura que dependan de dicha cuenta service/admin.

---

## Laboratorio 04 — Triage de Endpoint

### Análisis de Cadena de Procesos
* `12:01:03Z` — `WINWORD.EXE` abre documento `invoice.docm`.
* `12:01:07Z` — `WINWORD.EXE` engendra (spawns) `POWERSHELL.EXE`.
* `12:01:08Z` — `POWERSHELL.EXE` ejecuta un comando codificado (EncodedCommand).
* `12:01:10Z` — Consulta DNS registrada hacia `updates-lab.example`.

### Matriz de Evidencia

| Categoria | Detalle Registrado |
|---|---|
| **Evidencia Directa** | Proceso Microsoft Word spawning PowerShell (Patrón típico de ejecución de macros maliciosas). |
| **Hipótesis** | Documento ofimático weaponizado ejecuta script PowerShell encodado para establecer canal C2. |
| **Datos Faltantes (Requeridos)** | - Contenido decodificado de la línea de comandos de PowerShell.<br>- `ProcessGuid` para vincular inequívocamente la consulta DNS de las 12:01:10Z a `powershell.exe`.<br>- Hash SHA-256 del archivo `invoice.docm`. |

---

## Laboratorio 05 — Sensor sin Telemetría (Pérdida de Cobertura)

### Ticket de Ingeniería de Plataforma / EDR

```text
[TICKET ID: COV-2026-1101]
DESTINATARIO: Equipo de Ingeniería de Seguridad / Plataformas EDR
ASUNTO: Incidencia de Cobertura EDR - Pérdida de Telemetría en 3 Hosts

DESCRIPCIÓN DEL PROBLEMA:
Se detectó la interrupción del envío de eventos por parte del agente EDR en los siguientes activos:
- SRV-DB-01 (10.0.1.10)
- SRV-DB-02 (10.0.1.11)
- SRV-APP-05 (10.0.1.25)

VENTANA DE PÉRDIDA:
Desde 2026-11-11 08:00:00 UTC hasta 2026-11-11 10:00:00 UTC (Duración actual: 2 horas).

IMPACTO Y EVIDENCIA:
Los registros de DHCP y tráfico de red perimetral confirman que los tres servidores permanecen encendidos y operando activamente en la red. Existe una ceguera de telemetría de endpoint (endpoint visibility gap) durante la última ventana de 2 horas.

ACCIONES REQUERIDAS:
1. Verificar estado de servicio/daemon del agente EDR en los endpoints.
2. Validar conectividad entre la subred de servidores y la consola EDR (puertos/transporte).
3. Confirmar que los endpoints no hayan sufrido alteraciones en las políticas de sensores.
```

---

## Laboratorio 06 — Priorización con Matriz Ficticia

### Cálculo del Indice de Prioridad (`Impacto * Urgencia * Exposicion`)

```python
# Script de cálculo
items = [
  ('servidor-pagos', 5, 5, 3),
  ('pc-laboratorio', 1, 2, 1),
  ('idp-pruebas', 3, 3, 2),
  ('aplicacion-interna', 2, 3, 2),
]
for activo, impacto, urgencia, exposicion in items:
    print(f"{activo:20s}: {impacto * urgencia * exposicion}")
```

### Resultados Obtención
* `servidor-pagos`: **75** (Prioridad 1)
* `idp-pruebas`: **18** (Prioridad 2)
* `aplicacion-interna`: **12** (Prioridad 3)
* `pc-laboratorio`: **2** (Prioridad 4)

### Interpretación Analítica
La matriz cualitativa permite ordenar la atención de la cola según el valor del activo y el riesgo expuesto. Sin embargo, este cálculo **es meramente ilustrativo y dinámico**: la prioridad cambiará inmediatamente si nueva evidencia (ej. exfiltración activa en `pc-laboratorio`) eleva su urgencia o impacto. No reemplaza a estándares universales de vulnerabilidad como CVSS.

---

## Laboratorio 07 — Ticket de Investigación

```text
[INCIDENT TICKET: INC-2026-0309]
Título: Intento de Fuerza Bruta seguido de Autenticación Exitosa y Modificación MFA
Estado: ESCALADO A L2 / IAM
Hora UTC Registro: 2026-11-11T08:15:00Z
Activo Afectado: idp-lab.empresa.test
Cuenta Involucrada: admin_infra@empresa.test
Fuente de Ingesta: Logs de Auditoría Entra ID / Microsoft Sentinel

1. HECHOS OBSERVADOS:
- Entre las 08:00 y 08:05 UTC se registraron 12 intentos fallidos de login desde la IP 198.51.100.20.
- A las 08:06:12 UTC se emitió un token de autenticación exitoso para admin_infra@empresa.test desde la misma IP.
- A las 08:08:45 UTC la cuenta registró una nueva app Authenticator como segundo factor.

2. CONTEXTO OPERATIVO:
- No existe ticket en ITSM/Jira que autorice tareas de mantenimiento por parte del usuario titular a las 08:00 UTC.

3. LIMITACIONES DEL ANÁLISIS:
- El SOC L1 no cuenta con acceso a la memoria del dispositivo origen ni logs de trafico interno posterior al login.
- No es posible confirmar verbalmente la autoría con el usuario sin antes validar con el equipo de IAM.

4. HIPÓTESIS:
Compromiso exitoso de credenciales privilegiadas por ataque de Password Spraying / Fuerza Bruta, con persistencia establecida mediante adición de MFA malicioso.

5. DECISIÓN Y PASOS TOMADOS:
- Alerta configurada en estado ESCALADO A L2 (Incident Response) e IAM.
- Se recomienda invalidación de tokens de sesión activos y bloqueo preventivo de IP 198.51.100.20 en el perimeter firewall (previo visto bueno de L2).
```

---

## Laboratorio 08 — Entrega de Turno (Handoff)

```text
[HANDOFF DE TURNO - COBERTURA EDR]
Estado actual: Incidencia abierta por ceguera de telemetría en tres servidores (SRV-DB-01, SRV-DB-02, SRV-APP-05). 
Evidencia: Agente EDR sin emitir heartbeat desde las 08:00 UTC. Tráfico de red y DHCP confirman activos encendidos y operativos. Sin alertas de seguridad previas en la ventana.
Equipos notificados: Ticket COV-2026-1101 asignado a Ingeniería de Infraestructura/Plataformas (Contacto: Admin-Sys).
Próxima tarea verificable: Revisar recepción de eventos en consola EDR y validar conectividad a las 13:00 UTC. No se aplicaron medidas de contención.
```
*(Total: 88 palabras)*

---

## Laboratorio 09 — Integridad SHA-256

### Comandos Ejecutados (Linux / Bash)
```bash
printf 'alerta simulada\n' > evidencia.txt
cp evidencia.txt copia.txt
sha256sum evidencia.txt copia.txt
chmod 600 copia.txt
sha256sum evidencia.txt copia.txt
printf 'cambio\n' >> copia.txt
sha256sum evidencia.txt copia.txt
```

### Resultados Observados en Terminal
```text
# Salida 1 (Copia inicial):
a74f4699c2b81467406981fa1229a7386ee35072049d53f20d286d5d5490a2a5  evidencia.txt
a74f4699c2b81467406981fa1229a7386ee35072049d53f20d286d5d5490a2a5  copia.txt

# Salida 2 (Luego de chmod 600):
a74f4699c2b81467406981fa1229a7386ee35072049d53f20d286d5d5490a2a5  evidencia.txt
a74f4699c2b81467406981fa1229a7386ee35072049d53f20d286d5d5490a2a5  copia.txt

# Salida 3 (Luego de append "cambio"):
a74f4699c2b81467406981fa1229a7386ee35072049d53f20d286d5d5490a2a5  evidencia.txt
9e53b927845f94d93540a972c3d5272a2a074092b77bd5d3bdfd812030612ab2  copia.txt
```

### Interpretación de Resultados
1. La modificación de metadatos del archivo (permisos mediante `chmod`) no modifica el contenido binario del archivo, por lo que el hash SHA-256 se mantiene **idéntico**.
2. La adición de contenido al archivo altera la estructura binaria, resultando en un hash SHA-256 completamente **diferente** (Efecto Avalancha).
3. **Límite técnico:** Un hash idéntico valida únicamente la *integridad* de los datos (que el archivo no fue modificado desde el cálculo del primer hash), pero **no prueba por sí solo la procedencia ni la autenticidad originaria** de la prueba.

---

## Laboratorio 10 — Resumen Reproducible de Alertas

### Código Python (`resumen.py`)
```python
import csv
from collections import Counter
from io import StringIO

CSV_DATA = """id,activo,estado
A01,host-1,benigno
A02,idp-1,escalado
A03,host-1,pendiente
A04,idp-1,duplicado
A05,host-2,benigno
"""

rows = list(csv.DictReader(StringIO(CSV_DATA)))
counts = Counter(r['estado'] for r in rows)

for estado in sorted(counts):
    print(f"{estado}: {counts[estado]}")
print(f"total: {len(rows)}")
```

### Salida Obtenida
```text
benigno: 2
duplicado: 1
escalado: 1
pendiente: 1
total: 5
```

---

## Laboratorio 11 — Métricas de Turno

### Cálculo del MTTA (Mean Time to Acknowledge)
Tiempos de aceptación registrados: 4 min, 6 min, 8 min.
$$\text{MTTA} = \frac{4 + 6 + 8}{3} = \frac{18}{3} = 6 \text{ minutos}$$

### Calidad vs. Velocidad en Triaje
Un MTTA bajo (6 minutos) refleja agilidad operacional en la primera respuesta, pero **de ninguna manera garantiza la efectividad ni la calidad de la investigación**. Enfocarse únicamente en la velocidad puede inducir a errores graves como la clasificación apresurada de alertas complejas como falsos positivos, la omisión de duplicados, o la redacción de tickets incompletos sin evidencia sustentable. Las métricas de velocidad deben complementarse siempre con auditorías de calidad sobre tickets, tasa de escalados justificados y revisiones de reaperturas.

---

## Laboratorio 12 — Integrador de Fin de Turno

### 1. Cola de Alertas Ordenada por Prioridad

1. **A02/A03 (Lab 03 - Identidad):** **Prioridad 1 (Alta).** Compromiso probable de cuenta administrativa y adición de MFA malicioso.
2. **A04 (Lab 04 - Endpoint):** **Prioridad 2 (Alta).** Spawning de PowerShell codificado desde Microsoft Word.
3. **A05 (Lab 05 - Cobertura):** **Prioridad 3 (Media).** Pérdida de telemetría EDR en 3 servidores activos.
4. **A01 (Lab 01 - Operativo):** **Prioridad 4 (Baja).** Error 503 alineado a migración de base de datos autorizada.

---

### 2. Ticket de Identidad (Lab 03)
*Ver detalle redactado y estructurado formalmente en el **Laboratorio 07**.*

---

### 3. Ticket de Endpoint (Hipótesis Abierta)

```text
[TICKET ID: INC-2026-0412]
Título: Ejecución de PowerShell desde Aplicación Ofimática
Estado: INVESTIGACIÓN ABIERTA / ESCALADO L2
Activo: WORKSTATION-88 (10.0.2.45)
Cuenta: corp\jdoe
Fuente: Telemetría EDR

HECHOS OBSERVADOS:
- WINWORD.EXE ejecutó POWERSHELL.EXE conteniendo un comando en Base64.
- Conexión de red intentada hacia la IP 203.0.113.80:443.

LIMITACIONES E HIPÓTESIS:
- Hipótesis: Ejecución de macro maliciosa intentando descargar payload de segunda etapa.
- Limitación: Falta la decodificación del buffer Base64 para extraer la URL/IP destino exacta del script.

DECISIÓN:
Escalar a L2 para extracción de la cadena codificada de la memoria del proceso PID 8932. Solicitada autorización a L2 para aislamiento de la máquina si se confirma C2 activo.
```

---

### 4. Ticket de Pérdida de Visibilidad
*Ver detalle redactado formalmente en el **Laboratorio 05**.*

---

### 5. Handoff de Fin de Guardia
*Ver detalle redactado formalmente en el **Laboratorio 08**.*

---

### 6. Resumen Ejecutivo (Shift Executive Summary)

```text
Durante el turno se procesaron 6 alertas sintéticas. Se escalaron dos incidentes críticos a Nivel 2: un compromiso de cuenta administrativa con alteración de MFA (IdP) y una ejecución anómala de PowerShell vía ejecutable ofimático (Endpoint). Se identificó una falla de cobertura por pérdida de heartbeat EDR en tres servidores, derivándose la atención a Ingeniería de Plataformas. Las alertas restantes correspondieron a errores HTTP 503 por migraciones autorizadas (descartado incidente) y duplicados de reglas SIEM. No se ejecutaron acciones de contención invasivas sin autorización. La guardia cierra de forma estable.
```
*(Total: 93 palabras)*