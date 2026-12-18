# Unidad 14 — Laboratorios de Operaciones SOC L1

> Material práctico separado de la guía teórica. Todos los datos son sintéticos. Los ejercicios **no se presentan como ejecutados por el estudiante**. Usar solamente entornos propios o autorizados.

## Objetivos

- Practicar el triage de alertas y los cambios de estado.
- Priorizar según activo, evidencia y urgencia.
- Redactar tickets útiles y handoffs.
- Identificar duplicados y correlacionar ventanas temporales.
- Mantener integridad de datos y separar hechos de hipótesis.
- Escalar sin ejecutar contención no autorizada.

## Preparación

Basta Python 3.10 o posterior, un editor de texto y una terminal. Para consultas Windows o SIEM usar sistemas personales o de laboratorio autorizados. Los comandos de la guía teórica son ejemplos y pueden exigir adaptar campos.

**Convención:** `192.0.2.0/24`, `198.51.100.0/24` y `203.0.113.0/24` son redes reservadas para documentación; las cuentas `empresa.test` son ficticias.

## Índice de prácticas

| Número | Tema | Producto esperado |
|---|---|---|
| 00 | Entorno y trazabilidad | Carpeta de evidencias |
| 01 | Cola de alertas | Clasificación inicial |
| 02 | Duplicados | Consolidación de incidentes |
| 03 | Identidad | Triage de autenticaciones |
| 04 | Endpoint | Análisis de cadena de procesos |
| 05 | Cobertura | Detección de sensor sin eventos |
| 06 | Prioridad | Evaluación con matriz ficticia |
| 07 | Ticket | Redacción técnica |
| 08 | Handoff | Entrega de turno |
| 09 | SHA-256 | Verificación de copias |
| 10 | Automatización segura | Script de resumen de alertas |
| 11 | Métricas | MTTA y calidad |
| 12 | Simulación de turno | Caso integrador |

Cada laboratorio explica qué se busca observar, un conjunto de datos de práctica, cómo analizarlo y cómo registrar el resultado. No hace falta modificar equipos productivos.

## Laboratorio 00 — Preparar el entorno

Crear un directorio local `SOC-Labs/U14/` con subdirectorios `datos/`, `consultas/`, `evidencia/` e `informes/`. Guardar un archivo `README.md` que indique fecha, sistema usado y origen sintético de los datos.

En Linux/macOS:

```bash
mkdir -p SOC-Labs/U14/{datos,consultas,evidencia,informes}
```

En PowerShell:

```powershell
'datos','consultas','evidencia','informes' | ForEach-Object {
  New-Item -ItemType Directory -Path (Join-Path 'SOC-Labs/U14' $_) -Force | Out-Null
}
```

**Comprobación:** las cuatro carpetas deben existir. **Registro:** indicar sistema, versión de Python y fecha real de ejecución. No inventar resultados.

## Laboratorio 01 — Ordenar una cola de alertas

Analizar los registros ficticios:

```csv
id,hora_utc,activo,alerta,criticidad_activo,contexto
A01,2026-10-20T10:01:00Z,lab-pc-01,PowerShell inusual,2,sin cambio conocido
A02,2026-10-20T10:04:00Z,idp-lab,fallos en 14 cuentas,5,origen externo
A03,2026-10-20T10:05:00Z,web-lab,HTTP 503,4,migracion autorizada
A04,2026-10-20T10:07:00Z,idp-lab,fallos en 14 cuentas,5,misma fuente y ventana que A02
```

**Tarea:** definir qué investigar primero y por qué, separar A03 como problema posiblemente operativo y comprobar si A04 es duplicado de A02.

**Resolución orientativa:** A02 merece atención inmediata por identidad y múltiples cuentas; A04 puede ser duplicado hasta contrastar IDs/eventos raw; A01 requiere contexto del proceso; A03 exige comparar métricas y ticket de migración antes de llamarlo ataque.

**Evidencia:** una tabla con ID, prioridad argumentada, datos faltantes y decisión provisional.

## Laboratorio 02 — Duplicados y correlación

Se reciben dos alertas del mismo host: EDR registra ejecución de PowerShell a las 11:04:06 UTC; proxy registra conexión HTTP a las 11:04:11; la regla SIEM duplica la alerta EDR a las 11:05.

**Trabajo:** marcar qué eventos pueden relacionarse por host/tiempo, cuál es duplicado de la misma telemetría y qué evidencia faltaría para vincular la conexión al proceso.

**Resolución:** la alerta SIEM duplicada no representa una segunda ejecución. La conexión a los cinco segundos es candidata a correlación; sin PID/ProcessGuid, no debe atribuirse de forma definitiva al PowerShell observado.

**Producto:** mini línea temporal y conclusión de un párrafo.

## Laboratorio 03 — Autenticaciones en una cuenta administrativa

Datos ficticios: 12 fallos desde `198.51.100.20` hacia una cuenta administrativa entre 08:00 y 08:05 UTC; éxito a las 08:06; incorporación de un nuevo método MFA a las 08:08. Sin ticket autorizado.

**Trabajo:** escribir hechos observados y una hipótesis. Especificar qué pedirías a IAM y qué contención no deberías ejecutar por tu cuenta.

**Resolución orientativa:** indicios suficientes para escalamiento prioritario; la secuencia no prueba autoría. IAM debería verificar dispositivo, sesión, titular, MFA y revocación autorizada.

**Producto:** ticket con cronología y decisión.

## Laboratorio 04 — Triage de endpoint

Eventos sintéticos:

```text
12:01:03Z  WINWORD.EXE  opens invoice.docm
12:01:07Z  WINWORD.EXE -> POWERSHELL.EXE
12:01:08Z  POWERSHELL.EXE  encoded command (valor no incluido)
12:01:10Z  DNS lookup updates-lab.example
```

**Análisis esperado:** la cadena de procesos merece investigación, pero no se dispone del contenido del comando ni de evidencia que atribuya DNS a ese proceso. Se debe solicitar ProcessGuid, línea de comandos y conexiones de red antes de concluir ejecución de payload.

**Producto:** identificación de evidencia directa, hipótesis y faltantes.

## Laboratorio 05 — Sensor sin telemetría

Situación: el EDR deja de enviar eventos de tres hosts durante dos horas, pero los registros de DHCP muestran actividad. El analista debe identificar un **problema de cobertura**.

**Resolución:** los hosts podrían estar activos mientras el sensor falla. Revisar salud de agente, transporte, últimas señales y cambios recientes. No declarar que están libres de amenazas.

**Producto:** ticket dirigido a ingeniería de plataforma con impacto y ventana de pérdida.

## Laboratorio 06 — Priorizar con una matriz ficticia

Definir para cuatro alertas impacto y urgencia de 1 a 5, exposición de 1 a 3. Calcular un producto ilustrativo, sin confundirlo con CVSS.

```python
items = [
  ('servidor-pagos', 5, 5, 3),
  ('pc-laboratorio', 1, 2, 1),
  ('idp-pruebas', 3, 3, 2),
  ('aplicacion-interna', 2, 3, 2),
]
for activo, impacto, urgencia, exposicion in items:
    print(activo, impacto * urgencia * exposicion)
```

**Resultado esperado:** 75, 2, 18 y 12. **Interpretación:** el orden cambia si aparece nueva evidencia, no es un cálculo universal de riesgo.

## Laboratorio 07 — Ticket de investigación

Redactar un ticket que contenga: ID, título, estado, UTC, activo, cuenta, fuente, hechos, contexto, limitaciones, hipótesis y decisión. Usar la secuencia de accesos del laboratorio 03.

**Criterio de corrección:** cada afirmación debe estar sustentada por el dataset; no escribir “confirmado” si falta evidencia. El ticket debe permitir que otra persona continúe el análisis sin preguntarte qué hiciste.

## Laboratorio 08 — Entrega de turno

Preparar un handoff de máximo 160 palabras sobre el laboratorio 05. Incluir estado actual, evidencia recopilada, personas/equipos responsables y próxima tarea verificable.

**Ejemplo de enfoque:** “Los hosts A, B y C dejaron de enviar eventos EDR desde 10:15 UTC; DHCP registra actividad. Ingeniería revisa conectividad del agente. No se aplicaron cambios. Próxima verificación: estado de sensores a las 13:00 UTC”.

**Producto:** handoff sin datos personales reales.

## Laboratorio 09 — Integridad SHA-256

En Linux:

```bash
printf 'alerta simulada\n' > evidencia.txt
cp evidencia.txt copia.txt
sha256sum evidencia.txt copia.txt
chmod 600 copia.txt
sha256sum evidencia.txt copia.txt
printf 'cambio\n' >> copia.txt
sha256sum evidencia.txt copia.txt
```

En Windows PowerShell usar `Get-FileHash -Algorithm SHA256` para calcular hashes después de crear los archivos.

**Interpretación:** una modificación solo de permisos no altera necesariamente los bytes; agregar contenido sí altera el hash. Guardar las salidas reales y registrar fechas y herramientas usadas. La coincidencia no demuestra procedencia legítima.

## Laboratorio 10 — Resumen reproducible de alertas

Guardar como `resumen.py`:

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

**Salida esperada:** benigno: 2; duplicado: 1; escalado: 1; pendiente: 1; total: 5. Estos números resumen estados, no incidentes confirmados. No agregar al script rutas de datos sensibles reales.

## Laboratorio 11 — Métricas de turno

Tiempos ficticios de aceptación de tres tickets: 4, 6 y 8 minutos. Calcular MTTA y discutir por qué una media baja no garantiza un buen análisis.

**Resultado:** 6 minutos. Revisar también tickets incompletos, errores, reaperturas, volumen de duplicados y cobertura de logs.

**Producto:** un párrafo que explique la diferencia entre velocidad y calidad.

## Laboratorio 12 — Integrador de fin de turno

Reunir alertas de los laboratorios 01, 03, 04 y 05 en un turno ficticio. Entregar:

1. Una cola ordenada con justificación de prioridad.
2. Un ticket desarrollado de identidad.
3. Un ticket de endpoint con una hipótesis aún abierta.
4. Un ticket de pérdida de visibilidad.
5. Un handoff a la siguiente guardia.
6. Un resumen ejecutivo de no más de 120 palabras.

**Regla principal:** nunca afirmar que se aisló, bloqueó o erradicó algo que no se ejecutó. Si se recomienda una acción, dejar explícito quién debe aprobarla.

## Cómo presentar las prácticas en GitHub

Cada práctica puede tener un README breve con objetivo, entorno, comandos ejecutados, salidas reales, análisis, conclusión y límites. Marcar claramente los ejemplos sintéticos; no incorporar capturas o eventos corporativos sin autorización.

## Referencias

- [NIST SP 800-61 Rev. 3](https://csrc.nist.gov/pubs/sp/800/61/r3/final)
- [CISA Incident Response Playbooks](https://www.cisa.gov/resources-tools/resources/federal-government-cybersecurity-incident-and-vulnerability-response-playbooks)
- [MITRE ATT&CK](https://attack.mitre.org/)
- [Microsoft Sentinel triage](https://learn.microsoft.com/en-us/azure/sentinel/incident-navigate-triage)

