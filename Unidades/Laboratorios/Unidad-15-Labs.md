# Unidad 15 — Laboratorios de Respuesta a Incidentes y DFIR

> Prácticas defensivas para equipos propios, máquinas virtuales o datasets sintéticos. **No se presentan como realizadas.** Los resultados marcados como "esperados" se deducen de los datos del ejercicio y deben contrastarse al ejecutarlo.

## Antes de empezar

Material recomendado: Python 3.10 o superior; editor de texto; Windows o Linux en VM opcional; Excel/LibreOffice no son necesarios; entorno con permisos explícitos. Para consultas reales, no modificar ni borrar artefactos y registrar procedimiento. Si el sistema es de producción, seguir el playbook de tu organización y autorización formal.

### Organización sugerida de evidencias

```text
SOC-Labs/
└── Unidad-15/
    ├── LAB-01-timeline/
    │   ├── datos-sinteticos.csv
    │   ├── analisis.md
    │   └── evidencias/
    └── LAB-02-hashes/
        ├── datos/
        └── informe.md
```

Estos directorios son **una estructura sugerida**, no carpetas ya creadas en el repositorio. El archivo de teoría sigue en `Unidad-15/README.md`; los laboratorios se documentan acá.

## LAB 01 — Reconstruir una línea de tiempo

**Objetivo:** normalizar eventos de fuentes diferentes, ordenarlos y distinguir tiempo de evento de tiempo de recepción.

Crear `eventos.csv` con el siguiente contenido:

```csv
event_time,ingest_time,source,host,event
2026-11-11T12:03:10Z,2026-11-11T12:04:02Z,edr,WIN07,file_created
2026-11-11T12:00:00Z,2026-11-11T12:00:10Z,email,MAIL01,delivered
2026-11-11T12:05:05Z,2026-11-11T12:05:06Z,firewall,WIN07,outbound
2026-11-11T12:04:22Z,2026-11-11T12:06:00Z,sysmon,WIN07,powershell_started
2026-11-11T12:02:00Z,2026-11-11T12:03:00Z,proxy,WIN07,url_visit
```

Script `timeline.py`:

```python
import csv
from datetime import datetime, timezone

with open('eventos.csv', newline='', encoding='utf-8') as f:
    events = list(csv.DictReader(f))

for event in events:
    event['parsed_time'] = datetime.fromisoformat(
        event['event_time'].replace('Z', '+00:00')
    )

events.sort(key=lambda item: item['parsed_time'])
for event in events:
    print(event['event_time'], event['source'], event['host'], event['event'])
```

**Resultado esperado:** entrega, visita, creación de archivo, PowerShell, conexión de red. La ingesta de Sysmon es posterior a algunos eventos y no debería alterar el orden causal supuesto. **Límite:** orden temporal no demuestra causa por sí solo.

**Evidencia a registrar:** captura de resultado y explicación de por qué no ordenaste por `ingest_time`.

## LAB 02 — Integridad de archivos

**Objetivo:** comprobar cómo cambia un hash cuando cambia el contenido, y distinguir metadatos de contenido.

```python
from pathlib import Path
from hashlib import sha256

file = Path('evidencia_sintetica.txt')
file.write_text('evento=4625\nusuario=ana\n', encoding='utf-8')
initial = sha256(file.read_bytes()).hexdigest()
file.write_text('evento=4624\nusuario=ana\n', encoding='utf-8')
final = sha256(file.read_bytes()).hexdigest()
print('Hash antes:', initial)
print('Hash después:', final)
print('¿Coinciden?', initial == final)
```

**Resultado esperado:** hashes distintos y `False`. La evidencia fue modificada deliberadamente en el laboratorio; nunca repetir esto sobre evidencia real. En Linux, un cambio de permisos `chmod` normalmente no modifica el contenido del archivo y no debería cambiar su SHA-256; sí cambia metadatos.

**Explicación para el informe:** un hash coincidente verifica integridad de contenido con una seguridad práctica muy fuerte; no demuestra autoría ni elimina el requisito de cadena de custodia.

## LAB 03 — Crear un manifiesto de evidencias

**Objetivo:** documentar nombre, tamaño, hash y hora de adquisición de copias sintéticas.

```python
from pathlib import Path
from hashlib import sha256
from datetime import datetime, timezone
import json

folder = Path('muestras')
folder.mkdir(exist_ok=True)
(folder / 'sample-a.txt').write_text('Security 4624\n', encoding='utf-8')
(folder / 'sample-b.txt').write_text('Sysmon ID 1\n', encoding='utf-8')

manifest = []
for file in sorted(folder.iterdir()):
    if file.is_file():
        raw = file.read_bytes()
        manifest.append({
            'file': str(file),
            'size_bytes': len(raw),
            'sha256': sha256(raw).hexdigest(),
            'recorded_utc': datetime.now(timezone.utc).isoformat()
        })

Path('manifest.json').write_text(
    json.dumps(manifest, indent=2, ensure_ascii=False), encoding='utf-8'
)
print(json.dumps(manifest, indent=2, ensure_ascii=False))
```

**Resultado esperado:** dos entradas. El manifiesto no reemplaza el registro de custodios, autorizaciones y transferencias. **Punto técnico:** `recorded_utc` es la hora a la que este script escribió el registro, no la hora real de creación del archivo.

## LAB 04 — Contrastar tres hipótesis sobre una alerta

**Situación sintética:** equipo con PowerShell iniciado desde explorador, una conexión a un destino externo y trabajo programado de mantenimiento.

**Hipótesis A:** ejecución maliciosa. **B:** automatización autorizada. **C:** coincidencia de fuentes no relacionadas.

Con los datos disponibles, elaborar qué evidencia podría favorecer cada hipótesis. Resolución didáctica: si el comando coincide con script firmado, ticket de cambio y horario, B gana fuerza; si crea tarea no autorizada y descarga un binario sospechoso, A gana fuerza; si ProcessGuid y tiempos no coinciden, C resulta plausible. La conclusión **no debe convertirse en “malware confirmado” sin pruebas nuevas**.

## LAB 05 — Triage de identidad y sesiones

**Datos sintéticos:** 20 fallos de sesión desde `198.51.100.20`, contra 16 cuentas; un éxito posterior sobre `operaciones`; alta de método MFA no reconocido; acceso de API desde nueva aplicación.

**Resolución:** hay un patrón compatible con password spraying y evidencia posterior que eleva el riesgo de compromiso de cuenta. Proponer revisión autorizada de inicios de sesión, MFA, tokens, consentimientos, permisos y accesos a datos. Distinguir observaciones de inferencias. **No realizar revocaciones reales en el laboratorio**.

## LAB 06 — Consultar Windows Event Logs sin modificar

En una máquina Windows de práctica con permisos:

```powershell
Get-WinEvent -ListLog Security, System
Get-WinEvent -FilterHashtable @{
  LogName='Security'; Id=4624,4625;
  StartTime=(Get-Date).AddHours(-24)
} -MaxEvents 30 | Select-Object TimeCreated,Id,Message
```

**Resultado esperado:** depende de la política de auditoría, permisos y eventos existentes. Una consulta vacía no es prueba de ausencia de autenticaciones. Documentar zona horaria, filtros, mensajes de error y permisos disponibles.

**Pregunta resuelta:** ¿qué diferencia hay entre 4624 y 4625? 4624 registra autenticación exitosa; 4625 una fallida. Ninguno demuestra por sí solo identidad legítima o ataque.

## LAB 07 — Leer journal de Linux

En una VM Linux propia:

```bash
journalctl --list-boots
journalctl --since '1 hour ago' -p warning
journalctl -u ssh --since '24 hours ago'
```

Si la unidad se llama `sshd`, adaptar el nombre. Si no hay datos, revisar permisos, retención y si se utiliza journald. Explicar por qué la salida no equivale a un historial completo del sistema.

**Resultado:** variable según la VM. No inventar registros para publicar capturas.

## LAB 08 — Resolver una atribución con NAT

Tabla de ejemplo:

| Hora UTC | IP pública:puerto | Traducción interna |
|---|---|---|
| 13:03:00 | 203.0.113.10:51001 | 10.0.0.8:40211 |
| 13:03:01 | 203.0.113.10:51002 | 10.0.0.9:42001 |

Una alerta externa indica `203.0.113.10:51002` a las 13:03:01 UTC. **Resolución:** corresponde a `10.0.0.9` según esta tabla, no a `10.0.0.8`. Si falta el puerto, no hay atribución inequívoca. Documentar precisión horaria y expiración de mapeos.

## LAB 09 — Decidir contención sin ejecutar cambios

**Escenario:** servidor de archivos presenta renombrados masivos mientras dos endpoints envían escrituras. El negocio necesita el servicio.

El ejercicio consiste en redactar decisión para un responsable: proponer medidas reversibles e irreversibles, indicar impacto y verificaciones. **Resolución:** ante posible cifrado activo, la contención rápida puede ser prioritaria; coordinar aislamiento y restricciones con dueños, preservar logs y validar resultados. No existe un orden rígido que justifique dejar la amenaza activa sin atender.

## LAB 10 — Plan de recuperación de una aplicación

Sistema de entrenamiento con dependencias: DNS → identidad → base de datos → aplicación web. Hay backups verificados de base de datos y una imagen confiable de la aplicación.

**Resolución:** revisar integridad y fecha de respaldo, seguridad de identidad, red aislada para pruebas, restaurar dependencias, comprobar funciones y logging, habilitar progresivamente y observar. La recuperación falla si la aplicación responde HTTP 200 pero autentica con credenciales comprometidas.

## LAB 11 — Analizar un supuesto caso de exfiltración

**Datos:** 3 GB salientes a un dominio de respaldo corporativo, tarea autorizada a las 02:00 UTC, cuenta de servicio conocida y logs del proxy completos para esa ventana.

**Resolución:** la transferencia tiene explicación operativa y no demuestra exfiltración. Guardar validación del dueño y comprobar integridad de destino. Si falta la aprobación o aparece un segundo destino no reconocido, la evaluación cambia.

## LAB 12 — Escribir un reporte ejecutivo

A partir del LAB 05, producir un texto de máximo 160 palabras: hechos confirmados, impacto potencial, acciones solicitadas, incertidumbres y estado.

**Modelo resuelto:**

> Se observó una serie de intentos de autenticación fallidos desde un mismo origen contra múltiples cuentas. Posteriormente se registró acceso exitoso a una de ellas y alta de un método MFA no reconocido en los datos del escenario. La actividad es consistente con un posible compromiso de identidad. No se ha establecido acceso a datos sensibles. Se recomienda revisión prioritaria por IAM, validación con el titular y evaluación autorizada de revocación de sesiones y credenciales, además de determinar el alcance en aplicaciones asociadas.

No afirmar que esas medidas fueron ejecutadas: son recomendaciones del ejercicio.

## LAB 13 — Handover entre analistas

**Situación:** turno saliente deja endpoint aislado, dos cuentas todavía en análisis y una restauración pendiente.

Redactar una entrega de turno con: estado confirmado, evidencias, responsables, permisos, acciones pendientes, ventana de observación y próxima actualización.

**Resolución modelo:** `WIN07` aislado confirmado a las 12:10 UTC según EDR; evidencia original guardada con manifiesto; identidad `ana` revisándose por IAM; sin confirmación de exfiltración; no restaurar hasta autorización del responsable de recuperación; próxima actualización 14:00 UTC. El estado de cada acción debe ser inequívoco.

## LAB 14 — Analizar incidentes sin caer en sesgos

Cuatro afirmaciones:

1. “No hubo intrusión porque SIEM no registró alertas”. **Incorrecta:** puede faltar cobertura o detección.
2. “Dos hashes SHA-256 iguales prueban quién creó el archivo”. **Incorrecta:** hablan de contenido, no autoría.
3. “Se restableció el servicio, por eso termina la investigación”. **Incorrecta:** falta seguridad y monitoreo.
4. “Hay una conexión externa, entonces hubo robo de datos”. **Incorrecta:** no establece contenido ni intención.

Reescribir cada frase con un nivel de certeza compatible con la evidencia.

## LAB 15 — Proyecto final DFIR con dataset sintético

Reutilizar el CSV del proyecto integrador del README. Preparar:

- Un resumen ejecutivo de menos de 200 palabras.
- Una tabla con `event_time`, fuente, host y lo que realmente demuestra.
- Hipótesis principal y al menos una alternativa razonable.
- Alcance confirmado y alcance que queda sin analizar.
- Medidas de contención propuestas vs. confirmadas.
- Plan de preservación de evidencia.
- Propuesta de recuperación con criterios verificables.

**Resultado guía:** la secuencia es compatible con ejecución no autorizada originada tras acceso a enlace, con persistencia potencial. El aislamiento figura confirmado; no hay prueba de exfiltración ni de propagación en los datos. Evitar atribuir actor o familia de malware sin evidencia.

### Cómo documentar el aprendizaje

Separar `Lo que muestra el dataset`, `Lo que inferí`, `Qué podría falsar la hipótesis` y `Qué haría con autorización`. Adjuntar código y salidas realmente ejecutadas; no presentar estas simulaciones como experiencia de respuesta en producción.

## LAB 16 — Priorización de evidencia volátil

**Escenario A:** equipo con proceso malicioso activo y propagación probable.

**Escenario B:** VM aislada, sin actividad maliciosa activa, con indicios de ejecución de un binario no aprobado.

**Resolución:** A puede requerir contención urgente antes que una adquisición extensa, según impacto y responsables; B permite planificar captura de estado y adquisición con menor urgencia. En ambos casos documentar decisión y cambios. No convertir el “orden de volatilidad” en una regla que impida proteger al entorno.

## LAB 17 — Separar causa raíz de causa aparente

**Escenario:** usuario abrió un adjunto, se ejecutó un programa y luego apareció una tarea programada.

La ejecución es una causa cercana; la causa raíz puede incluir falla de controles, permisos, un proceso de correo o software vulnerable. **Resolución:** no atribuir el problema entero al usuario. Registrar vector observado y factores técnicos/comerciales a investigar, sin inventar la causa raíz definitiva.

## LAB 18 — Métricas en un incidente

Dataset: primer evento conocido 11:05, detección 11:29, primer analista 11:34, aislamiento confirmado 11:47, recuperación validada 15:10 (UTC).

- Tiempo hasta detección: 24 minutos.
- Tiempo hasta atención desde detección: 5 minutos.
- Tiempo desde detección hasta contención: 18 minutos.
- Tiempo desde detección hasta recuperación: 3 horas y 41 minutos.

**Importante:** un único caso no tiene un “promedio”. Para MTTD/MTTA/MTTR hacen falta múltiples incidentes y definiciones consistentes del evento inicial y final.

## Cierre de los laboratorios

Los ejercicios enseñan a interpretar pruebas y documentar decisiones sin tocar sistemas ajenos. Para convertirlos en portfolio, lo que agrega valor no es el número de capturas sino el razonamiento: fuentes, límites, hipótesis, decisiones y pruebas de resultados.

**Referencias:** [NIST 800-61r3](https://csrc.nist.gov/pubs/sp/800/61/r3/final), [NIST 800-86](https://csrc.nist.gov/pubs/sp/800/86/final), [CISA Incident Response Playbooks](https://www.cisa.gov/resources-tools/resources/federal-government-cybersecurity-incident-and-vulnerability-response-playbooks).

