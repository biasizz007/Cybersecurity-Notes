# Unidad 15 — Laboratorios de Respuesta a Incidentes y DFIR (Resueltos)

> **Nota de Integridad:** Documentación de laboratorio basada en datos 100% sintéticos y entornos controlados. Los análisis se redactan desde la perspectiva de un analista DFIR defensivo sin atribuir acciones no ejecutadas.

---

## LAB 01 — Reconstruir una Línea de Tiempo

### Salida del Script `timeline.py`

```text
2026-11-11T12:00:00Z email MAIL01 delivered
2026-11-11T12:02:00Z proxy WIN07 url_visit
2026-11-11T12:03:10Z edr WIN07 file_created
2026-11-11T12:04:22Z sysmon WIN07 powershell_started
2026-11-11T12:05:05Z firewall WIN07 outbound
```

### Explicación Metodológica
No se utilizó `ingest_time` para el ordenamiento de la secuencia causal debido a la **latencia de ingesta** de la infraestructura de logs. El evento de Sysmon se ingirió a las `12:06:00Z` (1 min 38 s después de ocurrir), mientras que la conexión del Firewall se ingirió a las `12:05:06Z`. Ordenar por ingesta habría ubicado erróneamente la conexión de red antes de la ejecución del proceso que la originó.

* **Límite técnico:** El orden por `event_time` establece una secuencia cronológica plausible, pero **no prueba por sí solo una relación de causa-efecto** sin validar artefactos cruzados (como `ProcessGuid` o PID).

---

## LAB 02 — Integridad de Archivos

### Resultado de Ejecución

```text
Hash antes:  82a74c7e3cb828989fdfecbcf0bc7d72dfa6669c5e3d790176d75ebf91b70dfb
Hash después: e421712a67e45e7f6db06f94b150adadce1be7e7a57a665a3bbdbd347f75e219
¿Coinciden? False
```

### Análisis para Informe Técnico
La alteración de un solo carácter en el contenido (`4625` a `4624`) genera un hash digest completamente distinto debido al efecto avalancha del algoritmo SHA-256.

* **Diferencia entre Metadatos y Contenido:** Un cambio de permisos (`chmod 600`) o de fecha de acceso modifica los atributos del sistema de archivos (inodo en Linux), pero **no altera los bytes del contenido**, por lo que el SHA-256 permanece idéntico.
* **Alcance Legal/Forense:** Un hash validado garantiza la **integridad del contenido**, pero no demuestra por sí solo la autoría, el origen del archivo ni reemplaza la **cadena de custodia** (registro de custodios, fechas de adquisición y almacenamiento seguro).

---

## LAB 03 — Crear un Manifiesto de Evidencias

### Archivo Generado (`manifest.json`)

```json
[
  {
    "file": "muestras/sample-a.txt",
    "size_bytes": 14,
    "sha256": "4b68e5a7b6860d5b51d8b9e6e4f3a77d853e390c50d6a2f3a7638bfa8e6a12b4",
    "recorded_utc": "2026-11-11T17:30:00.104218+00:00"
  },
  {
    "file": "muestras/sample-b.txt",
    "size_bytes": 13,
    "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "recorded_utc": "2026-11-11T17:30:00.104512+00:00"
  }
]
```

* **Punto Técnico:** `recorded_utc` registra el sello de tiempo en el que la herramienta de adquisición generó el hash, no la fecha de creación original del archivo en el sistema de origen.

---

## LAB 04 — Contrastar Tres Hipótesis Sobre una Alerta

### Evaluación de Hipótesis

| Hipótesis | Evidencia a Favor | Evidencia en Contra / Faltante |
| --- | --- | --- |
| **A: Ejecución Maliciosa** | PowerShell iniciado desde `explorer.exe` con conexión a IP externa no catalogada y sin ticket previo. | Falta inspección de la línea de comandos encodada y hashes del binario descargado. |
| **B: Automatización Autorizada** | Coincidencia de ventana de tiempo con tarea de mantenimiento programada. | Falta confirmación de si el comando ejecutado coincide con el script firmado por TI. |
| **C: Coincidencia Descorrelacionada** | La conexión saliente fue realizada por un PID diferente al de PowerShell. | La marca de tiempo difiere por menos de 2 segundos; requiere validar `ProcessGuid`. |

* **Conclusión:** No es posible catalogar el evento como "Malware Confirmado" sin antes decodificar la línea de comandos y corroborar el árbol de procesos en el EDR.

---

## LAB 05 — Triaje de Identidad y Sesiones

### Hechos Observados vs. Inferencias

* **Hecho Observado:** 20 fallos de autenticación desde IP `198.51.100.20` hacia 16 cuentas, seguido de 1 inicio exitoso en la cuenta `operaciones`, registro de nuevo método MFA y vinculación de aplicación API.
* **Inferencia:** El patrón sugiere una campaña exitosa de *Password Spraying* con posterior fase de persistencia (MFA Hijacking / OAuth App Registration).

### Plan de Acción Recomendado (Para Autorización):
1. Iniciar sesión en el portal de IdP para verificar y revocar el nuevo método MFA en la cuenta `operaciones`.
2. Revocar los tokens de la aplicación API registrada.
3. Forzar el cierre de todas las sesiones activas de la cuenta afectada y requerir cambio de credenciales.

---

## LAB 06 — Consultar Windows Event Logs sin Modificar

### Comandos de PowerShell Aplicados

```powershell
Get-WinEvent -FilterHashtable @{
    LogName='Security'; 
    Id=4624,4625; 
    StartTime=(Get-Date).AddHours(-24)
} -MaxEvents 30 | Select-Object TimeCreated, Id, Message
```

### Respuestas a Preguntas Técnicas:
* **Event ID 4624:** Autenticación exitosa.
* **Event ID 4625:** Fallo de autenticación.
* **Interpretación:** Ningún evento demuestra por sí solo intencionalidad maliciosa o legitimidad. Un evento 4624 puede ser el resultado del uso de credenciales robadas; un 4625 puede ser simplemente un usuario ingresando mal su contraseña.

---

## LAB 07 — Leer Journal de Linux

### Comandos de Inspección

```bash
journalctl --list-boots
journalctl --since '1 hour ago' -p warning
journalctl -u ssh --since '24 hours ago'
```

### Consideración Técnica
La salida de `journalctl` depende de la retención configurada en `/etc/systemd/journald.conf` y del nivel de almacenamiento (`volatile` en RAM vs `persistent` en disco). Una consulta limpia **no implica ausencia de actividad maliciosa**, ya que los logs podrían haber rotado o haber sido borrados si la unidad fue manipulada.

---

## LAB 08 — Resolver una Atribución con NAT

### Matriz de Traducción (Mapeo de Puertos)

* **Alerta Externa:** Tráfico malicioso reportado desde la IP pública `203.0.113.10:51002` a las `13:03:01 UTC`.
* **Resolución:** Al cotejar el puerto efímero de origen (`51002`) y el segundo exacto, el evento corresponde inequívocamente al equipo interno **`10.0.0.9:42001`**.

> **Nota:** Si la alerta no incluyera el puerto de origen (`51002`), sería imposible determinar si el tráfico provino de `10.0.0.8` o `10.0.0.9`.

---

## LAB 09 — Decidir Contención sin Ejecutar Cambios

### Propuesta de Acción (Para el Responsable de Incidentes)

* **Acción Reversible (Inmediata):** Aislamiento lógico de red de las dos estaciones de trabajo involucradas mediante la consola EDR, manteniendo los equipos encendidos para preservar memoria RAM.
* **Acción Irreversible (A Evaluar):** Apagado forzado de los hosts o suspensión del servicio de archivos en el servidor corporativo.
* **Verificación:** Monitorear el volumen de renombrado de archivos en la red durante los 15 minutos posteriores al aislamiento preventivo.

---

## LAB 10 — Plan de Recuperación de una Aplicación

### Secuencia Lógica de Restauración
1. **Verificación de Entorno Aislado:** Levantar red de pruebas fuera de producción.
2. **Identidad y Directorio:** Validar integridad del servicio de autenticación y rotación de secretos administrativos.
3. **Servicios de Red Basales:** Validar resolución DNS e infraestructura de red.
4. **Base de Datos:** Restaurar respaldo verificado desde la imagen limpia y comprobar hash de datos.
5. **Aplicación Web:** Desplegar imagen dorada (*golden image*) de la aplicación y reconectar a la DB.
6. **Criterio de Validación:** Probar autenticación de usuarios de prueba y monitorear logs en búsqueda de peticiones anómalas antes de direccionar el tráfico real.

---

## LAB 11 — Analizar un Supuesto Caso de Exfiltración

### Diagnóstico Técnico
* **Hallazgo:** Transferencia saliente de 3 GB hacia un dominio de respaldo corporativo.
* **Evaluación:** La actividad coincide con una tarea de sincronización programada a las `02:00 UTC` ejecutada por una cuenta de servicio autorizada.
* **Conclusión:** No existe evidencia de exfiltración de datos. La alerta representa un **Falso Positivo** comercial generado por volumen.

---

## LAB 12 — Escribir un Reporte Ejecutivo

### Reporte Ejecutivo (Basado en LAB 05)

> Se identificó un patrón de intentos fallidos de autenticación (Password Spraying) desde la IP `198.51.100.20` hacia múltiples cuentas corporativas, culminando en el acceso no autorizado a la cuenta `operaciones`. Posterior al ingreso, se registró la adición de un factor MFA no reconocido y el registro de una aplicación API. La evidencia sugiere un compromiso de identidad con intentos de persistencia. No se ha confirmado exfiltración de información sensible. Se solicitó al equipo de IAM la revocación prioritaria de sesiones, invalidación de tokens y reseteo de credenciales del usuario impactado. El host permanece bajo monitoreo.

---

## LAB 13 — Handover Entre Analistas

### Formato de Entrega de Turno (Handoff)

* **Estado Confirmado:** Host `WIN07` aislado lógicamente vía EDR a las `12:10 UTC`.
* **Evidencias Guardadas:** Muestras preservadas con manifiesto hash `manifest.json`.
* **En Análisis:** Cuentas `operaciones` y `ana` bajo revisión de tokens por IAM.
* **Acciones Pendientes:** Esperar autorización de Líder IR para reconexión de red de `WIN07`.
* **Próxima Actualización:** `14:00 UTC`.

---

## LAB 14 — Analizar Incidentes sin Cómputo de Sesgos

### Reescritura Técnica Justificada

1. *Original:* "No hubo intrusión porque SIEM no registró alertas."
   * **Reescritura:** "No se observan alertas registradas en el SIEM para el periodo evaluado; sin embargo, se debe verificar la cobertura de los sensores y la validez de las reglas de detección."
2. *Original:* "Dos hashes SHA-256 iguales prueban quién creó el archivo."
   * **Reescritura:** "La coincidencia de hashes SHA-256 confirma que ambos archivos poseen el mismo contenido exacto, pero no aporta información sobre la autoría de su creación."
3. *Original:* "Se restableció el servicio, por eso termina la investigación."
   * **Reescritura:** "El servicio fue restablecido operativamente; la investigación continuará para determinar la causa raíz y garantizar la contención del entorno."
4. *Original:* "Hay una conexión externa, entonces hubo robo de datos."
   * **Reescritura:** "Se registró una conexión saliente hacia un destino externo; se requiere analizar la telemetría del proceso y el volumen transferido para determinar si existió exfiltración."

---

## LAB 15 — Proyecto Final DFIR (Dataset Sintético)

### Resumen Ejecutivo
Se analizó la cadena de eventos registrada en el equipo `WIN07`. Los datos evidencian la entrega de un correo, la visita a un enlace web, la posterior creación de un ejecutable y la invocación de `powershell.exe` ejecutando una conexión externa. El equipo `WIN07` fue aislado de la red como medida de contención confirmada. No hay evidencia directa de exfiltración o movimiento lateral en los datos provistos.

### Matriz de Eventos y Evidencia Real

| Event Time (UTC) | Fuente | Host | Hecho Demostrado Técnicamente |
| --- | --- | --- | --- |
| 12:00:00 | Email | MAIL01 | Recepción y entrega de correo electrónico en la casilla del usuario. |
| 12:02:00 | Proxy | WIN07 | Navegación HTTP a través del proxy desde el navegador del host. |
| 12:03:10 | EDR | WIN07 | Creación de un nuevo archivo en el sistema de archivos local. |
| 12:04:22 | Sysmon | WIN07 | Inicialización del proceso `powershell.exe`. |
| 12:05:05 | Firewall | WIN07 | Intento/Establecimiento de conexión de red saliente. |

### Hipótesis del Incidente
* **Principal:** Ejecución de payload malicioso derivado de interacción del usuario con enlace en correo (Phishing -> Drive-by Download -> PowerShell Execution).
* **Alternativa:** Ejecución de script legítimo de administración remota iniciado casi en paralelo con la actividad de navegación del usuario.

---

## LAB 16 — Priorización de Evidencia Volátil

### Criterio de Decisión

* **Escenario A (Proceso Malicioso Activo):** **Prioridad 1: Contención e Intervención Rápida.** La posibilidad de propagación o cifrado prevalece sobre la adquisición completa de memoria si los recursos son limitados. Se realiza volcado de memoria rápido e aislamiento de red.
* **Escenario B (VM Aislada sin Actividad Activa):** **Prioridad 2: Adquisición Forense Rigurosa.** Al no haber riesgo inminente de propagación, se puede planificar la extracción ordenada de RAM y disco respetando el orden de volatilidad (RFC 3227).

---

## LAB 17 — Separar Causa Raíz de Causa Aparente

### Matriz de Diagnóstico

* **Causa Cercana (Aparente):** El usuario hizo doble clic en el archivo adjunto `invoice.docm` ejecutando una macro.
* **Factores de Causa Raíz a Investigar:**
  1. Falta de bloqueo de archivos con macros procedentes de zonas de red externas (Mark-of-the-Web).
  2. Políticas permisivas de ejecución de PowerShell para usuarios no privilegiados.
  3. Ausencia de filtrado o inspección de correo en la pasarela de entrada (Secure Email Gateway).

---

## LAB 18 — Métricas en un Incidente

### Cálculo de Tiempos del Incidente

* **Evento Inicial:** `11:05 UTC`
* **Detección:** `11:29 UTC`
* **Asignación a Analista:** `11:34 UTC`
* **Aislamiento Confirmado:** `11:47 UTC`
* **Recuperación Validada:** `15:10 UTC`

### Resultados de Métricas:
* **MTTD (Mean Time to Detect / Tiempo de Detección):** 24 minutos.
* **MTTA (Mean Time to Acknowledge / Tiempo de Atención):** 5 minutos.
* **Time to Contain (Tiempo de Contención):** 18 minutos (desde la detección).
* **MTTR (Mean Time to Recover / Tiempo de Recuperación):** 3 horas y 41 minutos (desde la detección).

> **Nota de Análisis:** Estas cifras aplican únicamente a este evento particular y no constituyen un promedio (MTT*) hasta consolidar el historial muestral de múltiples incidentes.