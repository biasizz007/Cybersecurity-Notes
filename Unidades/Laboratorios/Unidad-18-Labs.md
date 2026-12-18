# Unidad 18 — Laboratorios de Cyber Threat Intelligence y Threat Hunting

> Prácticas defensivas, reproducibles y con información sintética. Estas actividades son propuestas: **no figuran como ejecutadas por el estudiante**. Trabajar únicamente en sistemas propios o autorizados. No compartir evidencias corporativas ni muestras sensibles en servicios públicos.

## Preparación del entorno

Algunos ejercicios se pueden completar con Python 3 y un editor de texto, sin SIEM comercial. Otros contienen consultas KQL o SPL que deberán adaptarse a las tablas disponibles. Los rangos `192.0.2.0/24`, `198.51.100.0/24` y `203.0.113.0/24`, así como `example.test`, están reservados para documentación.

## Laboratorio 01 — Evaluación de una fuente CTI

**Situación.** Un feed informa una IP, un dominio y un hash de una campaña, pero no ofrece fecha para el dominio.

**Datos de ejemplo:**

| Observable | Última observación | Fuente | Alcance |
|---|---|---|---|
| `203.0.113.41` | 2026-12-01 | CERT ficticio | Campaña de phishing |
| `portal-acceso.example.test` | No consta | Blog que cita al CERT | Imitación de SSO |
| `a6f3...` (huella abreviada) | 2026-10-01 | Analista externo | Archivo desconocido |

**Resolución de referencia.** La IP merece búsqueda retrospectiva con fecha acotada, no bloqueo ciego. El dominio queda en revisión hasta comprobar procedencia y vigencia. La huella abreviada no es suficiente para una búsqueda de integridad exacta: se requiere SHA-256 completo.

## Laboratorio 02 — Construir un PIR

**Contexto.** Una organización detecta llamadas para recuperar MFA y desea saber si existen accesos no autorizados posteriores.

**PIR resuelto.** ¿Entre el 1 y el 14 de diciembre de 2026 se inscribieron factores MFA nuevos después de tickets de recuperación no validados, seguidos de sesiones desde dispositivos no administrados y acceso masivo a documentos?

**Fuentes.** Tickets, auditoría de MFA, registros de inicio de sesión, inventario de dispositivos y registros SaaS.

**Criterio de cierre.** Se entrega una cronología por identidad, y se dejan explícitas las cuentas sin logs completos.

## Laboratorio 03 — IOC frente a IOA

**Datos simulados.** El dominio `files.example.test` fue marcado como sospechoso, pero corresponde a un servicio compartido. Dos equipos lo visitaron: uno ejecutó una actualización aprobada, el otro inició un proceso desconocido desde una carpeta temporal.

**Resultado.** El dominio aislado no permite concluir compromiso; la combinación de árbol de procesos, origen de descarga, ejecución y persistencia ofrece una hipótesis más fuerte para el segundo equipo. Aun así debe corroborarse la conexión causal.

## Laboratorio 04 — Reconocer una limitación de atribución

**Escenario.** Un proceso legítimo fue utilizado para administrar remotamente un servidor durante un acceso anómalo. Un informe público afirma que un actor conocido ha usado la misma herramienta.

**Resultado esperado.** Se puede identificar una técnica o patrón compatible, pero **no** asignar un grupo sólo por coincidencia de herramienta. El informe debe indicar qué evidencia adicional sería necesaria.

## Laboratorio 05 — Línea temporal de incidentes

Se reciben tres eventos sintéticos:

```json
{"time":"2026-12-10T12:03:00Z","user":"ana@example.test","event":"mfa_factor_added","host":"idp"}
{"time":"2026-12-10T09:08:00-03:00","user":"ana@example.test","event":"login_success","device":"unmanaged-7"}
{"time":"2026-12-10T12:10:00Z","user":"ana@example.test","event":"file_download","count":210}
```

**Orden correcto (UTC):** 12:03 alta MFA, 12:08 autenticación, 12:10 descarga. La proximidad temporal sostiene una secuencia a investigar; no demuestra que la descarga haya sido maliciosa.

## Laboratorio 06 — Contar cuentas distintas con Python

Guardá lo siguiente como `eventos.csv`:

```csv
time,ip,user,outcome
2026-12-10T10:00:00Z,192.0.2.30,ana,fail
2026-12-10T10:01:00Z,192.0.2.30,luis,fail
2026-12-10T10:02:00Z,192.0.2.30,vero,fail
2026-12-10T10:03:00Z,192.0.2.31,ana,fail
2026-12-10T10:04:00Z,192.0.2.31,ana,fail
2026-12-10T10:05:00Z,192.0.2.30,ana,fail
```

El script siguiente agrupa únicamente resultados fallidos:

```python
import csv
from collections import defaultdict

por_ip = defaultdict(lambda: {"fallos": 0, "cuentas": set()})
with open("eventos.csv", encoding="utf-8", newline="") as archivo:
    for e in csv.DictReader(archivo):
        if e["outcome"] != "fail":
            continue
        item = por_ip[e["ip"]]
        item["fallos"] += 1
        item["cuentas"].add(e["user"])
for ip, v in sorted(por_ip.items()):
    print(ip, v["fallos"], len(v["cuentas"]))
```

**Salida esperada:** `192.0.2.30 4 3` y `192.0.2.31 2 1`.

**Interpretación.** Un origen afecta tres cuentas y el otro una sola. La cantidad por sí sola no prueba password spraying: se requiere saber si son IP de clientes, NAT o proxies y evaluar ventana temporal.

## Laboratorio 07 — Probar una hipótesis con un contraejemplo

**Hipótesis.** Un endpoint que hace una petición HTTPS cada 60 segundos participa en C2.

**Contraejemplo.** El proceso pertenece a un monitor autorizado y el certificado, destino y mantenimiento coinciden con registros de inventario.

**Conclusión.** La periodicidad no alcanza. Rediseñar el hunting con contexto de proceso, destino, instalación reciente y secuencia anterior de actividad.

## Laboratorio 08 — Hunting en Windows

**Consulta de lectura local:**

```powershell
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4624,4625; StartTime=(Get-Date).AddDays(-1)} -MaxEvents 100 |
    Select-Object TimeCreated, Id, Message
```

**Análisis esperado.** Separar éxitos de fallos, distinguir cuentas y tipos de inicio de sesión, buscar automatizaciones y registrar si la auditoría o los permisos limitan los resultados. No se proporciona una salida ficticia atribuida a tu equipo.

## Laboratorio 09 — Hunting en Linux

```bash
journalctl --since '24 hours ago' --no-pager
journalctl -u ssh --since '24 hours ago' --no-pager
```

**Interpretación.** Las unidades pueden llamarse `ssh` o `sshd` según la distribución. Un evento de `sudo` o SSH debe relacionarse con usuario, sesión y configuración; no se presume compromiso por una sola línea.

## Laboratorio 10 — Un esquema STIX conceptual

```json
{
  "type": "indicator",
  "spec_version": "2.1",
  "id": "indicator--00000000-0000-4000-8000-000000000001",
  "created": "2026-12-10T12:00:00Z",
  "modified": "2026-12-10T12:00:00Z",
  "name": "Indicador educativo de dominio",
  "pattern_type": "stix",
  "pattern": "[domain-name:value = 'sospechoso.example.test']",
  "valid_from": "2026-12-10T12:00:00Z"
}
```

**Revisión.** Comprobar estructura y versión con un validador STIX 2.1 antes de utilizarlo en una integración. No constituye IOC real. TAXII sería el medio de intercambio, no otro nombre para este objeto.

## Laboratorio 11 — Cuándo una regla necesita tuning

**Escenario.** La regla de fallos de autenticación detecta 800 eventos por hora, concentrados en un concentrador VPN legítimo.

**Resolución.** Identificar la IP original del cliente y sesiones, agrupar diversidad de cuentas, comparar con cambios autorizados y definir exclusiones estrechas. Una exclusión total del concentrador ocultaría ataques reales.

## Laboratorio 12 — Informe CTI de una página

**Producto modelo (simulado):**

**Pregunta:** ¿Una campaña de suplantación de soporte plantea un riesgo relevante?

**Hallazgos:** la organización utiliza un help desk con recuperación telefónica; no exige siempre segundo canal de verificación. No se observaron incidentes confirmados en el dataset acotado.

**Valoración:** existe una oportunidad plausible de abuso; no hay prueba de intrusión.

**Recomendaciones:** verificación por canal independiente, auditoría de inscripciones MFA, registros de dispositivo y capacitación del equipo de soporte.

**Limitaciones:** sólo se revisaron 14 días de eventos, con una interrupción de ingesta de tres horas.

## Laboratorio 13 — Reconstruir un evento histórico

Elegí un advisory institucional sobre Volt Typhoon, Scattered Spider o una fase de Operation Endgame. Construí una tabla con **fecha del hecho**, **fecha del informe**, **conductas documentadas** y **señales defensivas que podrían observarse**. La verificación del caso se hace con la fuente original, no con titulares repetidos.

**Resolución de referencia:** un informe público sobre un actor no prueba su presencia local. La conclusión correcta explica qué hipótesis produce y qué logs serían necesarios para comprobarla.

## Laboratorio 14 — Proyecto integrador

Una cuenta recibió nuevo MFA, inició sesión desde equipo no administrado y descargó gran cantidad de documentos. Se recibe además un reporte de CTI sobre campañas de suplantación de soporte.

**Resultado final esperado:** informe con cronología UTC, fuentes, tabla de observaciones, hipótesis alternativas, límites, relación prudente con el reporte CTI y decisión de escalar a identidad/IR según procedimientos. No atribuir actividad a un grupo por TTP similar.

## Referencias

- MITRE ATT&CK: https://attack.mitre.org/
- OASIS CTI: https://oasis-open.github.io/cti-documentation/
- NIST SP 800-61 Rev. 3: https://csrc.nist.gov/pubs/sp/800/61/r3/final
- Sigma: https://sigmahq.io/docs/
