# Unidad 14 — Operaciones SOC Analyst L1

> Guía de estudio y consulta técnica. Operaciones defensivas, análisis de alertas, gestión de casos, coordinación y comunicación de incidentes.
>
> Los casos de esta guía son **sintéticos y resueltos**: los eventos y organizaciones representados son ficticios. Las prácticas ejecutadas en un entorno propio se documentan por separado, sin presentar simulaciones como experiencia laboral real.

## Índice

1. [Qué hace realmente un SOC](#1-qué-hace-realmente-un-soc)
2. [La vida de una alerta](#2-la-vida-de-una-alerta)
3. [Roles, turnos y acuerdos de servicio](#3-roles-turnos-y-acuerdos-de-servicio)
4. [Triage de extremo a extremo](#4-triage-de-extremo-a-extremo)
5. [Severidad, prioridad y riesgo](#5-severidad-prioridad-y-riesgo)
6. [Investigaciones de identidad](#6-investigaciones-de-identidad)
7. [Investigaciones de endpoint](#7-investigaciones-de-endpoint)
8. [Investigaciones de red y aplicaciones](#8-investigaciones-de-red-y-aplicaciones)
9. [Tickets y documentación profesional](#9-tickets-y-documentación-profesional)
10. [Escalamiento y comunicación](#10-escalamiento-y-comunicación)
11. [Playbooks y toma de decisiones](#11-playbooks-y-toma-de-decisiones)
12. [Evidencia y límites de la investigación](#12-evidencia-y-límites-de-la-investigación)
13. [Métricas y calidad](#13-métricas-y-calidad)
14. [Higiene operativa, fatiga y mejora continua](#14-higiene-operativa-fatiga-y-mejora-continua)
15. [Operaciones en herramientas](#15-operaciones-en-herramientas)
16. [Casos de SOC L1 resueltos](#16-casos-de-soc-l1-resueltos)
17. [Proyecto integrador](#17-proyecto-integrador)
18. [Mapas conceptuales finales](#18-mapas-conceptuales-finales)
19. [Glosario y referencias](#19-glosario-y-referencias)

## Antes de empezar

**cuando una alerta aparece a las tres de la mañana, ¿qué hago, a quién se la paso y cómo dejo todo documentado?**

Un SOC no es solamente una pantalla llena de alertas. Es un equipo que toma decisiones con información incompleta. Una parte del trabajo es técnica; otra, igual de importante, consiste en organizar el turno, evitar errores, coordinarse con otras áreas y describir lo ocurrido sin exagerar las conclusiones.

La forma de trabajar depende del empleador y del servicio. No existe una lista universal de severidades, tiempos de respuesta ni permisos de contención. Los ejemplos de política interna incluidos acá son **ficticios** y sirven para entender cómo pensar esas decisiones.

### Lo ideal al terminar seria poder:

- Leer una alerta y separar el hecho observado de la explicación de la regla.
- Identificar usuarios, dispositivos, eventos, procesos y ventanas temporales que importan.
- Investigar con búsquedas acotadas y registrar la evidencia que respalda cada afirmación.
- Distinguir falso positivo, actividad benigna, sospecha plausible e incidente confirmado.
- Estimar severidad y prioridad de acuerdo con el contexto del activo.
- Elaborar un ticket que otro analista pueda retomar sin empezar de cero.
- Escalar cuando corresponde y proponer contención sin exceder la autorización asignada.
- Comunicar incertidumbre de manera clara tanto a personal técnico como a responsables del negocio.

---

# 1. Qué hace un SOC

## Centro de operaciones de seguridad: el problema que intenta resolver

SOC significa *Security Operations Center*. Segun vi aveces es un espacio físico con personal por turnos; muchas veces es una operación distribuida. Su objetivo práctico es detectar actividad que pueda afectar los activos de la organización, investigar señales relevantes, coordinar la respuesta y aprender de los incidentes.

Un SOC puede trabajar con eventos de autenticación, EDR, antivirus, correo, DNS, firewalls, proxies, aplicaciones, nube, identidades y herramientas de inteligencia. Cada una de esas fuentes cuenta una parte de la historia. Ninguna es una verdad absoluta aislada.

**Ejemplo:** una detección marca una conexión desde un proceso de Windows hacia una IP desconocida. Esa observación por sí sola no confirma malware. Si además aparece una ejecución inusual desde un documento, una tarea programada nueva y tráfico periódico hacia el mismo destino, el escenario cambia. El valor del SOC está en unir esas piezas con criterio.

## Qué no hace un SOC L1

Un analista inicial no debería modificar sistemas críticos sin una autorización explícita, borrar evidencias, reiniciar equipos para “probar”, ejecutar archivos sospechosos fuera de un sandbox controlado ni atribuir ataques por intuición. Tampoco reemplaza automáticamente a equipos de infraestructura, sistemas, legales, privacidad o continuidad de negocio.

En varias organizaciones L1 hace **monitorización, clasificación y triage**; L2 se encarga de investigaciones profundas y L3 de especialización, threat hunting o ingeniería. En otras, los límites son distintos. Un buen hábito es mirar siempre la matriz de responsabilidades real del servicio.

## SOC interno, MSSP y MDR

| Modelo | Qué significa en la práctica | Diferencia que conviene recordar |
|---|---|---|
| SOC interno | Equipo de la propia organización | Mayor proximidad al negocio y a sus activos |
| MSSP | Proveedor de servicios gestionados de seguridad | Puede operar servicios para múltiples clientes |
| MDR | Detección y respuesta gestionadas | Suele incluir investigación y algunas acciones de respuesta acordadas |

No suponer que un proveedor ofrezca “monitoreo 24/7” con que pueda **contener equipos automáticamente**. Esa cuestion tiene que figurar en el alcance contractual.

## historia del NOC al SOC moderno

Los centros de operación de red (NOC) crecieron para vigilar disponibilidad y rendimiento. Con la digitalización y los ataques, las organizaciones necesitaron operaciones enfocadas en seguridad. Los SIEM hicieron posible concentrar eventos de varias fuentes; los EDR aportaron visibilidad detallada de endpoints. Después aparecieron capacidades SOAR, UEBA y servicios gestionados de detección.

Esto explica por qué el SOC de hoy mezcla observación técnica, procedimientos, automatización y comunicación. Tener mucha telemetría ayuda, pero sin personal, procesos y decisiones claras puede producir más ruido que seguridad.

# 2. La vida de una alerta

## Dato crudo, evento, detección, alerta, incidente

La secuencia suele entenderse así:

```mermaid
flowchart LR
 A[Actividad del sistema] --> B[Evento registrado]
 B --> C[Regla o analítica]
 C --> D[Alerta]
 D --> E[Triage]
 E --> F{¿Qué sabemos?}
 F -->|Benigno| G[Cierre documentado]
 F -->|Falta contexto| H[Ampliar investigación]
 F -->|Riesgo fundado| I[Escalar / coordinar respuesta]
```

Un **evento** no es necesariamente una amenaza; una **alerta** tampoco es automáticamente un incidente. Un **incidente** supone un hecho que afecta o pone en riesgo la seguridad conforme a criterios de la organización. La clasificación si o si tiene que tener evidencia y contexto.

## Alertas creadas por SIEM, EDR, nube y correo

Una regla de SIEM puede contar inicios fallidos durante cinco minutos. Un EDR puede alertar por un árbol de procesos inusual. Un servicio cloud puede emitir una alerta por un token o acceso anómalo. El correo puede marcar un adjunto malicioso. Cada productor tiene sus campos, limitaciones y posibles errores.

Al abrir una alerta conviene ubicar **quién la generó**, **qué regla exacta disparó**, **qué ventana temporal cubre** y **qué datos originales la sustentan**. La descripción en lenguaje natural es una pista para investigar, no necesariamente una transcripción fiel del evento.

## Duplicados y agrupación

Una misma actividad puede aparecer como tres alertas: una desde un EDR, otra desde un proxy y otra desde el SIEM. Son tres observaciones, no tres ataques distintos. A veces agruparlas permite ver una campaña. Otras veces agrupar demasiado oculta incidentes independientes.

Una agrupación razonable considera entidad, período, relación causal y fuente. Nunca une casos únicamente porque coinciden dos IPs durante todo el día.

## Estados de un ticket

Flujos típicos: `Nuevo → En triage → En investigación → Escalado / Contenido → Resuelto → Cerrado`.

Estos nombres no son estándares universales. Algunos sistemas separan “pending customer”, “waiting for evidence”, “false positive”, “benign positive”, “duplicate” y “true positive”. Conviene no mezclar el **estado operativo** (qué está haciendo el equipo) con el **veredicto analítico** (qué representa el evento).

## Ejemplo resuelto: dos alertas, un solo episodio

**Datos sintéticos:** el EDR observa `winword.exe → powershell.exe` a las 11:04:06 UTC; el proxy registra una solicitud saliente a `updates-check.example` desde el mismo host a las 11:04:11; el SIEM genera dos alertas separadas.

**Interpretación:** el tiempo cercano y el mismo host justifican investigar una relación. Pero el proxy no muestra el PID y podría tratarse de otro proceso. Si un registro de conexión del EDR confirma que el ProcessGuid observado inició esa conexión, la correlación mejora notablemente.

**Resultado:** se abre un único caso con dos alertas relacionadas, se preservan los identificadores y se documenta que la atribución de la conexión al proceso depende de la telemetría disponible. No se declara compromiso por tener dos alertas.

# 3. Roles, turnos y acuerdos de servicio

## L1, L2, L3 y funciones cercanas

**L1** recibe, filtra, investiga patrones conocidos, mantiene tickets y escala con contexto. **L2** suele profundizar en hipótesis complejas, buscar alcance lateral y coordinar investigación. **L3** puede especializarse en ingeniería de detecciones, malware, hunting o plataformas. **Incident commander** coordina una crisis; **IT/Infra** opera la infraestructura; **IAM** controla cuentas y privilegios; **Legal/Privacidad** asesora sobre obligaciones y riesgo.

No todas las empresas utilizan estas categorías. Lo importante es que cada actividad tenga dueño claro.

## Qué es una matriz RACI

RACI distingue: **Responsible** (quien ejecuta), **Accountable** (quien responde por el resultado), **Consulted** (quien aporta contexto) e **Informed** (quien recibe información). Puede ayudar cuando un incidente requiere reiniciar servidores, aislar endpoints o contactar clientes.

Ejemplo inventado: ante una sospecha de cuenta comprometida, L1 investiga y documenta; L2 valida la hipótesis; IAM ejecuta un bloqueo autorizado; el responsable del incidente coordina; el área de negocio es informada según la criticidad.

## Recepción y entrega de turno

El cambio de turno es un momento sensible: una alerta puede quedar sin seguimiento si no se transfiere contexto. Un *handoff* útil contiene estado, última evidencia consultada, próximas comprobaciones, dependencias y fecha prevista de revisión.

**Ejemplo de handoff breve, resuelto:**

> Ticket SOC-2048. Accesos fallidos desde 198.51.100.24 contra varias cuentas entre 01:12 y 01:17 UTC. Hasta el momento no encontramos éxitos asociados a ese origen. Consultadas fuentes de identidad y VPN; pendiente revisión de accesos a aplicaciones federadas. No se aplicó contención. L2 asignado a partir de las 07:00 UTC. Próxima acción: revisar logs del IdP durante 01:00–01:30 UTC.

El handoff no necesita un ensayo, pero tiene que permitir continuar la investigación sin adivinar.

## SLA, OLA, SLO y tiempos operativos

- **SLA:** compromiso de servicio frente a un cliente o contraparte.
- **OLA:** acuerdo operativo entre equipos internos que soportan el servicio.
- **SLO:** objetivo medible de desempeño.
- **MTTA:** tiempo medio hasta aceptación de alertas, según definición local.
- **MTTD:** tiempo medio hasta detección; definir desde qué instante se mide.
- **MTTR:** término ambiguo si no se aclara si significa respuesta, recuperación o resolución.

**Ejemplo con números ficticios:** política de demostración: alertas críticas deben ser aceptadas en 15 minutos y escaladas en 30 cuando se sostienen indicios de compromiso. Eso **no es un estándar NIST**; es una regla organizativa hipotética. El cálculo de cumplimiento requiere registrar timestamps consistentes y excepciones verificables.

## Trabajo de turno y fatiga

Los turnos prolongados, la presión y las falsas alarmas aumentan riesgo de errores. La mitigación no es pedirle a alguien que “preste más atención”; es mejorar reglas, automatizar enriquecimientos, establecer revisiones y distribuir carga. Las pausas y una rotación razonable son parte de la calidad operativa.

# 4. Triage de extremo a extremo

## Una forma ordenada de abrir una alerta

El triage sirve para responder preguntas concretas con evidencia suficiente para tomar la siguiente decisión. No es investigación forense exhaustiva ni exige “resolver” un incidente que todavía no está confirmado.

**Primero, integridad del contexto:** identificador de alerta, fuente, regla, hora del evento frente a hora de ingesta, versión de la detección, cuenta, IP, host, procesos y severidad calculada.

**Segundo, alcance inmediato:** ¿la actividad afecta un equipo aislado, una cuenta privilegiada, varios hosts o un sistema crítico? ¿Hay actividad anterior o posterior que cambie la interpretación?

**Tercero, explicación alternativa:** tareas programadas, mantenimiento, herramientas de IT, procesos de backup, cambios de contraseña, escáneres autorizados o ruido conocido.

**Cuarto, riesgo:** impacto potencial, evidencia disponible, urgencia y facultades para actuar.

**Quinto, salida:** cierre razonado, seguimiento, solicitud de contexto o escalamiento. Un ticket sin decisión operativa sigue abierto sin avanzar.

## Hecho, inferencia, hipótesis y veredicto

| Categoría | Ejemplo |
|---|---|
| Hecho registrado | El SIEM recibió 18 fallos de inicio de sesión para una cuenta |
| Inferencia razonable | Los fallos están concentrados en un intervalo breve |
| Hipótesis | Una automatización desactualizada podría estar usando credenciales viejas |
| Conclusión sustentada | Se confirmó la tarea de backup con credencial vencida mediante su log y cambio aprobado |

Un analista no escribe “ataque de fuerza bruta confirmado” solo porque hay 18 fallos. Eso puede ser una hipótesis, no necesariamente un veredicto.

## Identificar la fuente del dato

En Windows, `4624`, `4625` y `4688` pueden ayudar, pero dependen de auditoría habilitada y contexto de campo. En Linux, `journalctl`, registros SSH y auditd pueden aportar evidencia. En la nube, la semántica y la retención cambian según el proveedor. Las reglas no reemplazan la validación del log *raw*.

## Ventana temporal

Investigar únicamente el segundo exacto de una alerta deja fuera las causas y consecuencias. Una ventana inicial de minutos u horas puede ser suficiente para un primer triage; se amplía si la secuencia lo exige. Lo importante es expresar siempre **inicio y fin**, **zona horaria** y **fuente de la hora**.

## Hipótesis competidoras: por qué ayudan

Cuando veo acceso fuera de horario pienso en compromiso, pero también en soporte remoto, cambio programado, sistema en otra zona horaria o sesión persistente. Comparar hipótesis evita el sesgo de confirmación.

**Caso sintético resuelto:** login administrativo a las 03:10 UTC, IP corporativa de VPN y cambio de configuración. El ticket de cambio aprobado cubre 03:00–04:00 UTC y el usuario asignado figura como ejecutor. Los logs de la consola confirman que el cambio fue exactamente el autorizado. Se clasifica como actividad benigna verificada. Que el horario sea inusual no vuelve malicioso el cambio.

# 5. Severidad, prioridad y riesgo

## Tres palabras que suelen mezclarse

**Severidad** expresa gravedad potencial o estimada. **Prioridad** es el orden de atención considerando gravedad, urgencia y recursos. **Confianza analítica** indica cuánto respaldo tiene la hipótesis. Una alerta con alta severidad pero evidencia escasa requiere acción cuidadosa, no una afirmación categórica.

La criticidad del activo también cuenta. Un patrón leve en un servidor de pagos puede ser más urgente que uno parecido en una máquina de pruebas, según exposición y capacidad de daño.

## Modelo ilustrativo de priorización

Supongamos una organización ficticia que puntúa impacto en escala 1–5, urgencia 1–5 y exposición 1–3. Una función sencilla puede ayudar a ordenar: `prioridad relativa = impacto × urgencia × exposición`. No hay que presentarla como CVSS ni como norma universal; es una **herramienta local de discusión**.

| Caso ficticio | Impacto | Urgencia | Exposición | Producto | Interpretación |
|---|---:|---:|---:|---:|---|
| Cambio no aprobado en servidor crítico | 5 | 5 | 3 | 75 | Revisión inmediata |
| Un error de contraseña en equipo de laboratorio | 1 | 1 | 1 | 1 | Baja urgencia |
| Adjuntos sospechosos en varias casillas | 4 | 4 | 2 | 32 | Escalamiento y análisis rápido |

La fórmula no reemplaza el criterio, porque omite variables como controles existentes, vulnerabilidad real, recuperación y obligaciones legales.

## La trampa de la confianza alta

Un detector puede tener alta confianza en que ocurrió una ejecución específica, pero eso no confirma el propósito de la ejecución. A la inversa, una detección con confianza baja puede involucrar un riesgo alto si compromete una credencial de administrador global. Lo correcto es comunicar ambas dimensiones.

## Por qué evitar una lista universal de P1, P2, P3

Cada empresa define sus prioridades y SLA. En una organización, P1 exige interrupción inmediata del turno; en otra, P1 se reserva para indisponibilidad masiva. En documentación pública conviene describir criterios, no fingir que una escala inventada representa a todos los SOC.

# 6. Investigaciones de identidad

## Inicios fallidos y exitosos

En Windows, 4625 registra fallos de inicio de sesión y 4624 eventos exitosos cuando las políticas de auditoría aplican. Es indispensable revisar `LogonType`, cuenta, origen y contexto. Un éxito técnico no demuestra legitimidad de la persona que utilizó las credenciales.

## Fuerza bruta, password spraying y credenciales viejas

- **Fuerza bruta concentrada:** muchas pruebas hacia una o pocas cuentas.
- **Password spraying:** pruebas sobre varias cuentas, buscando evitar bloqueos por usuario.
- **Credenciales desactualizadas:** fallos repetidos desde un servicio o tarea legítima.

Un mismo contador no identifica automáticamente cuál de las tres ocurre. Para spraying es importante el número de **cuentas distintas**, no solamente el número total de errores.

## Accesos desde ubicaciones y dispositivos atípicos

Una IP de un país inesperado no demuestra fraude. VPN, proxies, infraestructura cloud y geolocalización imperfecta introducen incertidumbre. Cuando el IdP aporta resultado MFA, dispositivo, identidad, aplicación y sesión, esos campos ayudan más que un país aislado.

## Tokens y sesiones

Una sesión puede seguir activa aunque cambie una contraseña, dependiendo del proveedor y sus políticas. Revisar revocación, duración, eventos de autenticación y actividad posterior permite entender el alcance. La contención —bloqueo o revocación— requiere procedimiento y autorización, en especial para cuentas de servicio.

## Ejemplo de consulta KQL defensiva (ilustrativa)

```kusto
// Ejemplo pedagógico: esquema tipo SigninLogs de Entra ID.
// Adaptar tablas, permisos, retención y nombres antes de usar.
SigninLogs
| where TimeGenerated > ago(1h)
| where ResultType != 0
| summarize Failures=count(), Users=dcount(UserPrincipalName) by IPAddress, bin(TimeGenerated, 10m)
| where Failures >= 10 and Users >= 5
| order by Failures desc
```

La búsqueda produce **candidatos** a investigar. Antes de etiquetar una IP como spraying revisaría usuarios concretos, origen autorizado, códigos de error y autenticaciones exitosas posteriores.

## Caso resuelto: acceso exitoso después de fallos

Dataset sintético: `192.0.2.33` produce 14 fallos para `analista@empresa.test` entre 12:00 y 12:03 UTC; a las 12:04 hay un éxito desde `192.0.2.33`; a las 12:05 se crea un nuevo método MFA sin cambio programado. La correlación de usuario, IP, tiempos y acción posterior incrementa el riesgo. El hallazgo justifica escalamiento prioritario al equipo de identidad y preservación de evidencia. **No demuestra por sí mismo quién actuó ni cómo obtuvo el acceso.**

# 7. Investigaciones de endpoint

## Árboles de procesos y contexto

Sysmon Event ID 1 permite conocer creación de procesos y relaciones padre-hijo; Event ID 3 puede aportar conexiones de red cuando está habilitado; Event ID 11, creación de archivos; Event ID 22, consultas DNS. En Windows Security, Event ID 4688 puede registrar creación de procesos según política.

La ruta, firma digital, hash, usuario, ProcessGuid, argumentos y proceso padre son pistas complementarias. Un ejecutable firmado sigue siendo capaz de realizar acciones peligrosas, y un archivo sin firma no es necesariamente malware.

## Living off the land

Los atacantes pueden abusar de utilidades legítimas como PowerShell, tareas programadas y herramientas administrativas. El desafío es distinguir un uso esperado de uno inesperado. La clasificación por nombre de binario genera demasiados falsos positivos.

## Señales de persistencia

Tareas programadas, claves Run, servicios y ciertos mecanismos de inicio son relevantes en Windows. En Linux, unidades systemd, cron y archivos de inicialización pueden cumplir funciones equivalentes. En ambos casos se valida quién hizo el cambio, si existía un ticket y qué se ejecuta.

## Ejemplo de investigación de procesos

```powershell
# Solo lectura: procesos actuales. No ejecuta ni detiene software.
Get-CimInstance Win32_Process |
  Select-Object ProcessId, ParentProcessId, Name, CommandLine |
  Sort-Object ParentProcessId
```

Esto ofrece una foto del momento. Para eventos históricos hacen falta logs retenidos, EDR o una adquisición forense. No hay que confundir el proceso actual con el proceso que existía al dispararse una alerta.

## Caso resuelto: binario con nombre conocido

Dataset sintético: un archivo `svchost.exe` aparece en `C:/Users/Public/Temp/` y fue iniciado por `cmd.exe` a las 15:26 UTC. En el mismo minuto Sysmon registra una conexión saliente hacia `203.0.113.80`. El nombre no valida el archivo: se investiga su ruta, hash, firma, argumentos y relación con el proceso padre. La ruta atípica y la secuencia justifican escalamiento, **aunque todavía no haya atribución de familia de malware**.

# 8. Investigaciones de red y aplicaciones

## Firewall, DNS, proxy e IDS

El firewall muestra decisiones de permitir o bloquear, orígenes, destinos y a veces sesiones. DNS muestra consultas y respuestas. Proxy puede mostrar URL, dominio, usuario y acción web. IDS/IPS emite coincidencias con reglas, no juicios definitivos. Un analista combina estas fuentes teniendo en cuenta NAT, proxies compartidos y límites de retención.

## Beaconing

Una conexión periódica puede ser C2, pero también puede ser telemetría legítima, sincronización de actualizaciones o un agente de monitorización. Para investigarla conviene observar intervalo, proceso originador, destino, volumen, DNS y cambios recientes.

## Exfiltración

Una conexión hacia Internet no demuestra salida de datos sensibles. Harían falta indicios de transferencia real, cantidad de bytes, acceso previo a archivos, protocolo, destino y posible contenido según autorizaciones y visibilidad. En tráfico cifrado el SOC puede ver metadatos sin conocer el contenido.

## NAT y atribución

Varios equipos pueden compartir una IP pública. Sin puerto de origen, traducción NAT, sesión y marcas horarias precisas, la atribución puede fallar. Este problema aparece en oficinas, hoteles y proveedores de Internet.

## Caso resuelto: pico de errores HTTP

Dataset ficticio de un servicio: entre 14:00 y 14:05 UTC se observan 3200 respuestas 503; el servicio de base de datos informa agotamiento de conexiones; el balanceador no registra aumento significativo de solicitudes respecto a la línea base. Lo más compatible es un problema de capacidad o dependencia interna, no un DDoS confirmado. Se deriva a operaciones con la evidencia del backend y se mantiene vigilancia por si aparece presión externa adicional.

# 9. Tickets y documentación profesional

## Qué distingue un ticket útil

Un ticket profesional responde, sin llenar páginas innecesarias: **qué pasó, dónde, cuándo, qué observé, cómo lo comprobé, qué impacto veo, qué falta investigar y qué decisión tomé**. Idealmente contiene enlaces a consultas reproducibles y referencias a evidencias conservadas.

No hay que incluir credenciales, tokens, datos personales innecesarios ni contenido sensible que no corresponde divulgar. En GitHub se publican solo **casos sintéticos o totalmente anonimizados y autorizados**.

## Ejemplo de ticket bien redactado (sintético)

```text
Ticket: SOC-2026-014
Título: Múltiples inicios fallidos seguidos por acceso exitoso a cuenta privilegiada
Estado: Escalado a IAM/L2
Primer evento: 2026-10-20T02:12:09Z
Último evento consultado: 2026-10-20T02:32:44Z
Activo: idp-lab-01 (inventado)
Cuenta: admin-lab@empresa.test
Fuente: IdP + logs VPN de laboratorio
Hechos: 12 fallos desde 192.0.2.44; un éxito posterior desde igual IP.
Contexto: cuenta con rol privilegiado; no se identificó cambio aprobado.
Hipótesis: credencial reutilizada, prueba automatizada o acceso no autorizado.
Limitaciones: falta revisar telemetría de dispositivo y actividad posterior.
Acción: preservar eventos y escalar; sin revocar sesiones automáticamente.
Próximo paso: IAM verificará propietario, MFA y sesiones activas.
```

El ticket no afirma compromiso sin respaldo. Identifica claramente lo que se conoce y la decisión operativa.

## Títulos y resúmenes

Evitar títulos como “ALERTA URGENTE!!!”. Mejor: `Acceso privilegiado inusual desde IP externa — host x — 02:12 UTC`. Son más fáciles de buscar, agrupar y leer durante un cambio de turno.

## Evidencia adjunta

Un archivo de log exportado debe tener origen, ventana, método de extracción, nombre, hash cuando corresponda y una ubicación protegida. La captura de pantalla puede complementar, pero normalmente no sustituye la evidencia en formato estructurado.

## Qué NO escribir

- “Hackearon todo” si solo hay un evento inusual.
- “Falso positivo” cuando en realidad faltan datos.
- “No hay riesgo” cuando la fuente estuvo caída.
- “Se aisló el equipo” si la acción no está confirmada por la herramienta y por el responsable.

La precisión vale más que una redacción espectacular.

# 10. Escalamiento y comunicación

## Escalar no significa perder el caso

Un escalamiento útil transfiere el contexto necesario para que la siguiente persona tome decisiones. L1 debe indicar la urgencia, qué se verificó, cuáles son las evidencias, qué se descartó y qué decisión necesita el equipo receptor.

## Escalamiento técnico, funcional y jerárquico

- **Técnico:** L1 → L2 / DFIR / ingeniería cuando se necesita análisis más profundo.
- **Funcional:** SOC → IAM / correo / infraestructura / nube cuando se requiere una acción especializada.
- **Jerárquico:** responsables y gerencia cuando la criticidad, continuidad o comunicaciones externas lo exigen.

Un mismo incidente puede involucrar los tres caminos.

## Mensaje breve para L2

> Tenemos eventos de autenticación fallida y exitosa sobre una cuenta privilegiada, seguidos por una modificación de métodos MFA no asociada a un cambio aprobado. Fuente: registros del IdP, 02:12–02:18 UTC. Se preservaron identificadores y consultas. Solicitamos evaluación de compromiso y autorización para medidas de identidad según playbook. No se ejecutaron acciones de contención.

## Comunicación a no técnicos

Un responsable de negocio suele necesitar impacto y decisión, no 25 IDs de eventos. En vez de explicar todo el árbol de procesos, se informa que se investiga el posible uso no autorizado de una cuenta con permisos elevados, que los accesos se están verificando y que todavía no hay confirmación del alcance.

## Evidencia y lenguaje de certeza

Expresiones útiles: `confirmado por la fuente X`, `compatible con`, `no encontramos evidencia en las fuentes consultadas`, `pendiente de validación`, `no puede descartarse`. Evitar frases absolutas cuando hay huecos de logging.

## Comunicación durante un incidente importante

El SOC debe acordar canal seguro, frecuencia, destinatarios y responsable de aprobar mensajes externos. No corresponde publicar detalles técnicos o indicadores sensibles en redes sociales mientras se investiga un incidente real.

# 11. Playbooks y toma de decisiones

## Playbook vs runbook

Un **playbook** describe decisiones y coordinación para un escenario; un **runbook** suele detallar acciones operativas reproducibles dentro de un proceso. La diferencia no siempre se utiliza igual en todas las organizaciones, pero ayuda separar la lógica de decisión del comando puntual.

Ejemplo: el playbook de cuenta comprometida define criterios de gravedad, escalamiento y autorizaciones. El runbook puede mostrar cómo consultar sesiones, exportar logs o revocar tokens una vez aprobada la acción.

## Árbol de decisión: alerta de autenticación

```mermaid
flowchart TD
 A[Alerta de identidad] --> B[Validar evento original]
 B --> C{¿Cuenta privilegiada?}
 C -->|Sí| D[Elevar criticidad potencial]
 C -->|No| E[Revisar contexto del usuario]
 D --> F[Correlacionar MFA, origen, dispositivo]
 E --> F
 F --> G{¿Uso autorizado verificado?}
 G -->|Sí| H[Cerrar con evidencia]
 G -->|No / incierto| I[Escalar según playbook]
 I --> J[Contención solo si autorizada]
```

## Acciones de respuesta y autorización

Aislar un endpoint, revocar sesiones, bloquear cuentas, cambiar reglas de firewall o detener servicios puede proteger a la organización, pero también causar una interrupción severa. El analista tiene que conocer quién autoriza, quién ejecuta y cómo se comprueba que la acción funcionó.

## Automatización responsable

SOAR puede asignar tickets, enriquecer IPs o solicitar confirmación a un responsable. Las acciones automáticas de alto impacto requieren pruebas, registro, manejo de errores y controles de aprobación. Una automatización que deshabilita indiscriminadamente cuentas puede provocar un incidente de disponibilidad.

## Diferencia con Incident Response profundo

La Unidad 15 profundizará en adquisición, contención, erradicación y recuperación. En esta unidad el foco es el **funcionamiento del SOC L1 y su papel en ese proceso**. Es fundamental no presentar a un L1 como dueño de decisiones que corresponden a dirección de incidentes.

# 12. Evidencia y límites de la investigación

## Integridad no es procedencia

SHA-256 permite comprobar que dos contenidos coinciden con muy alta confianza práctica, pero no demuestra que el archivo sea legítimo ni que no haya sido alterado antes de ser adquirido. La integridad de las copias, la procedencia, los timestamps, las herramientas y la cadena de custodia son dimensiones diferentes.

## Metadatos y tiempos

Una modificación de permisos Linux con `chmod` puede alterar metadatos como ctime sin cambiar el contenido ni el SHA-256. Los timestamps pueden diferir entre sistemas; conviene normalizar UTC y conservar el valor original.

## Logs ausentes

Un `journalctl` sin resultados puede indicar que el servicio no generó eventos, que hubo rotación, que el filtro es incorrecto, que faltan permisos o que el sistema no retuvo los registros. La falta de datos no prueba inocencia.

## Datos sensibles

Un SIEM suele contener correos, nombres, IPs, identidades, rutas y eventos relacionados con usuarios. Para un portfolio público, los casos deben ser sintéticos y los datasets no deben contener secretos reales. La retención y divulgación de datos deben ajustarse a políticas y legislación aplicable.

## Evitar modificar la fuente

La observación inicial debe ser preferentemente de solo lectura. No borrar logs ni ejecutar muestras desconocidas en equipos productivos. Cuando haya una necesidad legítima de alterar un sistema durante respuesta, se documenta qué cambió, cuándo, quién autorizó y el efecto esperado.

# 13. Métricas y calidad

## Qué conviene medir

- Volumen de alertas por fuente y regla.
- Tiempo de aceptación y de primer triage.
- Tasa de reclasificación y de escalamiento.
- Porcentaje de tickets con datos mínimos completos.
- Detecciones con pérdida de telemetría o retraso de ingesta.
- Falsos positivos validados con criterios explícitos.
- Casos reabiertos por cierre prematuro.
- Carga por turno y tiempo dedicado a investigación.

Los números solos pueden engañar. Cerrar 200 alertas en una hora no es un éxito si se cerraron mal. Por eso es útil combinar métricas de velocidad con **calidad analítica**.

## Ejemplo de cálculo con datos sintéticos

En un turno se recibieron 40 alertas: 12 duplicados confirmados, 18 actividades benignas documentadas, 7 sospechas aún en estudio y 3 incidentes escalados con evidencia. Si la organización distingue claramente esas categorías, se puede revisar la carga y el tuning. Pero no tiene sentido sumar los 12 duplicados como “ataques evitados”.

## Métrica de tiempo medio

Si tres alertas se aceptaron en 4, 6 y 8 minutos, MTTA ilustrativo = `(4 + 6 + 8) / 3 = 6 minutos`. La fórmula es simple; definir correctamente cuándo comienza y termina la medición es lo difícil.

## Sesgos de métricas

Si se cambia el umbral de una regla, el volumen de alertas puede bajar sin que el riesgo haya disminuido. Si el SIEM dejó de recibir registros, también bajarán alertas. Por eso se revisa **cobertura**, **latencia**, **salud de agentes** y **cambios de detección** antes de felicitarse por menos incidentes.

# 14. Higiene operativa, fatiga y mejora continua

## Aprender de cada ticket

Una investigación puede revelar que faltaba un campo, que el activo estaba mal etiquetado, que la regla generaba duplicados o que la documentación de un sistema era insuficiente. Anotar esos hallazgos y transformarlos en mejoras de plataforma o procedimiento tiene valor incluso cuando la alerta resultó benigna.

## Ruido y fatiga de alertas

Si una regla marca cada ejecución de PowerShell como crítica, el equipo termina ignorando señales reales. La solución puede incluir líneas base, correlación, excepciones documentadas, mejores filtros y validación con datos históricos. No debería consistir en apagar sin más una detección relevante.

## Aprendizaje del turno

Una revisión corta posterior al caso puede responder: ¿qué evidencia fue decisiva?, ¿qué nos demoró?, ¿qué automatizaríamos?, ¿qué documentación faltaba?, ¿qué riesgo introdujo la propia respuesta?

## Salud del sensor

Un sensor desactualizado o sin conexión genera puntos ciegos. La ausencia de alertas en un host sin telemetría no es una señal de seguridad. Los equipos SOC maduros vigilan la integridad de su propia observabilidad.

## Cuidado del equipo humano

No se resuelve el cansancio únicamente con mensajes motivacionales. Una operación sostenible necesita turnos razonables, formación, procedimientos claros, escalamiento disponible y herramientas que eviten tareas mecánicas innecesarias.

# 15. Operaciones en herramientas

## Microsoft Sentinel

Sentinel permite trabajar con incidentes, alertas relacionadas, entidades y líneas temporales. En un SOC, la pregunta central no es “qué botón toco” sino qué evidencias originales sostienen una alerta. Los detalles exactos de interfaz evolucionan; conviene revisar la documentación vigente antes de reproducir una guía de clics.

Una búsqueda KQL debe usar las tablas y campos disponibles en el workspace. El siguiente ejemplo es **ilustrativo** y requiere un entorno que reciba `SecurityEvent`:

```kusto
SecurityEvent
| where TimeGenerated > ago(24h)
| where EventID in (4624, 4625)
| project TimeGenerated, Computer, Account, EventID, IpAddress
| order by TimeGenerated desc
```

## Splunk

SPL facilita filtros, agregaciones y líneas temporales. El nombre de índice, sourcetype y campos varía según el despliegue. No corresponde presentar una consulta genérica como ejecutable en cualquier instalación.

```spl
index=windows sourcetype=WinEventLog:Security (EventCode=4624 OR EventCode=4625)
| stats count by EventCode, Account_Name, host
| sort - count
```

## Wazuh

Wazuh combina colección y análisis de eventos con reglas y agentes. El SOC consulta alertas, revisa eventos originales, estado de agentes y configuración del decoder. Una alerta de integridad de archivos puede registrar un cambio legítimo por actualización; corresponde verificar proceso, usuario, ventana de cambio y metadatos.

## EDR y XDR

La utilidad más valiosa suele ser relacionar ejecución, usuario, firma, hash, conexiones y cambios de persistencia. Los productos difieren en lo que muestran y en sus acciones disponibles. Ante la posibilidad de aislar un equipo, importa el alcance de autorización y el impacto operativo.

## ITSM / tickets

Una herramienta de tickets es parte de la investigación, no mero trámite administrativo. La trazabilidad permite saber quién tomó la alerta, qué verificó, qué comunicó y quién aprobó acciones. Los IDs de casos y enlaces entre sistemas facilitan auditoría posterior.

## El límite de una demo

Un video donde alguien cierra una alerta con un clic no demuestra capacidad de triage. La práctica real exige verificar los eventos, justificar clasificación y redactar un caso que otra persona pueda revisar.

# 16. Casos de SOC L1 resueltos

Los escenarios siguientes son **simulaciones educativas completas**. Los indicadores de las redes `192.0.2.0/24`, `198.51.100.0/24` y `203.0.113.0/24` se utilizan como ejemplos. No se trata de incidentes reales ni de hallazgos ejecutados en equipos personales.

No todos los casos terminan en “ataque confirmado”. Una parte importante del trabajo consiste en descartar con evidencia, reconocer límites y saber cuándo escalar.

## Caso 01 — MFA fatigue sobre una cuenta privilegiada

**Datos observados (escenario ficticio).** Entre 08:10 y 08:18 UTC se registraron 23 solicitudes MFA push para una cuenta administrativa; 22 rechazadas y una aprobada. La aprobación se relaciona con inicio exitoso desde un dispositivo no reconocido.

**Cómo lo interpreto.** La concentración de solicitudes y el dispositivo nuevo justifican tratar la secuencia como posible abuso de MFA, no como una simple contraseña incorrecta. El registro de aprobación no identifica por sí solo a la persona que tocó el dispositivo.

**Resolución y criterio SOC.** Se eleva inmediatamente a identidad y L2 por la criticidad de la cuenta. Se solicitan validación con el titular, revisión de sesiones y revocación según autorización. No se afirma compromiso confirmado hasta validar atribución y acciones posteriores.

**Qué enseña este caso.** La prioridad no se decide solo por el número de alertas.

## Caso 02 — Servicio de respaldo con credencial vencida

**Datos observados (escenario ficticio).** Un servidor de backup genera un 4625 cada 15 minutos desde la misma dirección interna. Hay un cambio de contraseña de la cuenta de servicio esa mañana y no existe autenticación exitosa posterior.

**Cómo lo interpreto.** El patrón periódico y el cambio autorizado apuntan a una tarea que conserva una credencial antigua. No hay dispersión de usuarios ni origen externo que sugiera spraying.

**Resolución y criterio SOC.** Se documenta como fallo operativo vinculado al backup, se deriva a su propietario para actualizar la credencial mediante proceso aprobado y se valida que el evento desaparezca. No se clasifica como ataque.

**Qué enseña este caso.** La repetición regular puede ser un error operativo, no un atacante.

## Caso 03 — Phishing con ejecución desde adjunto

**Datos observados (escenario ficticio).** El gateway entrega un mensaje con adjunto a una cuenta; el EDR registra `outlook.exe → excel.exe → powershell.exe` al abrirlo. Minutos después, PowerShell conecta a un dominio desconocido.

**Cómo lo interpreto.** La cadena de procesos y la proximidad temporal son señales fuertes de actividad sospechosa posterior al correo. Sin embargo, el EDR debe validar PID/ProcessGuid y el contenido del comando antes de atribuir una descarga maliciosa concreta.

**Resolución y criterio SOC.** Se escala como posible compromiso de endpoint, se preservan correo y telemetría, y se plantea aislamiento sujeto a aprobación. No se ejecuta el adjunto fuera de un entorno controlado.

**Qué enseña este caso.** Los procesos deben relacionarse con evidencia adicional.

## Caso 04 — Actividad RDP durante soporte autorizado

**Datos observados (escenario ficticio).** Windows registra 4624 Logon Type 10 a las 21:03 UTC. El host de origen coincide con la VPN de soporte y hay un ticket de mantenimiento aprobado para ese servidor.

**Cómo lo interpreto.** El horario fuera del habitual es una señal débil si se observa aisladamente. La identidad del técnico, el activo y la ventana de cambio respaldan uso legítimo.

**Resolución y criterio SOC.** Se cierra como actividad autorizada después de confirmar que las acciones efectuadas coinciden con el ticket. Se adjuntan evidencias verificables y se evita cerrar únicamente por coincidencia de IP.

**Qué enseña este caso.** Una ventana autorizada puede explicar un acceso nocturno.

## Caso 05 — Pérdida de telemetría EDR

**Datos observados (escenario ficticio).** Doce endpoints dejan de enviar eventos simultáneamente, pero el inventario muestra que siguen encendidos. El proxy y la red registran actividad normal de esos hosts.

**Cómo lo interpreto.** La ausencia simultánea de alertas no indica seguridad: hay una pérdida de visibilidad. Una actualización de agente o problema de transporte puede explicarlo, pero también debe considerarse sabotaje.

**Resolución y criterio SOC.** Se abre incidencia de cobertura y se contacta a ingeniería EDR; se conservan timestamps del último evento y se revisa cambio de configuración. Se eleva la criticidad según exposición de los equipos.

**Qué enseña este caso.** Sin telemetría no se puede medir cobertura real.

## Caso 06 — Posible password spraying en VPN

**Datos observados (escenario ficticio).** Una IP de documentación ficticia, 198.51.100.25, provoca 31 fallos sobre 19 cuentas distintas en cinco minutos; no hay éxitos observados desde el mismo origen.

**Cómo lo interpreto.** La diversidad de cuentas y la ventana breve son compatibles con spraying. Sin embargo, la VPN registra también errores por un servicio federado, por lo que hay que validar resultados del IdP.

**Resolución y criterio SOC.** Se crea alerta de intento sospechoso, se comprueba ausencia de éxito en las fuentes disponibles y se escala si se confirma el patrón. No se sostiene que hubo ingreso exitoso.

**Qué enseña este caso.** La diversidad de cuentas cambia la interpretación.

## Caso 07 — Nueva tarea programada en un equipo de desarrollo

**Datos observados (escenario ficticio).** Se crea una tarea `NightlyBuild` que ejecuta un script firmado desde una ruta conocida. El sistema CI, el repositorio y el ticket de despliegue reflejan el cambio previsto.

**Cómo lo interpreto.** La tarea es un posible mecanismo de persistencia desde el punto de vista técnico, pero ese mecanismo también lo usan aplicaciones y operaciones legítimas.

**Resolución y criterio SOC.** Se clasifica como cambio benigno documentado, se registra la correlación con CI y se recomienda mantener auditoría del mecanismo de tareas.

**Qué enseña este caso.** Un mecanismo de persistencia no implica por sí mismo abuso.

## Caso 08 — Exfiltración presunta desde endpoint

**Datos observados (escenario ficticio).** El firewall registra 900 MB de tráfico saliente hacia un servicio cloud conocido. El usuario participa en un backup y el cliente corporativo generó una tarea programada de sincronización.

**Cómo lo interpreto.** El volumen saliente no confirma exfiltración: puede responder a operaciones esperadas. Se valida si el destino, la aplicación, la identidad y el volumen coinciden con políticas de negocio.

**Resolución y criterio SOC.** Se determina actividad autorizada por el servicio de respaldo una vez corroborados logs del cliente y la tarea. El caso no se cierra solo por reputación del destino.

**Qué enseña este caso.** El volumen de tráfico no es sinónimo de robo de datos.

## Caso 09 — DNS anómalo en impresora

**Datos observados (escenario ficticio).** Un dispositivo de impresión realiza cientos de consultas a nombres con cadenas extensas y variables. El administrador confirma una actualización reciente del firmware.

**Cómo lo interpreto.** Un patrón DNS inusual puede deberse a descubrimiento de servicios, telemetría o incluso C2. La actualización temporalmente relacionada es contexto, no absolución.

**Resolución y criterio SOC.** Se compara el comportamiento con firmware de referencia y con otro dispositivo idéntico; el fabricante documenta esas consultas como telemetría. Se cierra benigno con evidencia y recomendación de control de egreso.

**Qué enseña este caso.** La reputación o rareza aislada tiene límites.

## Caso 10 — Intento de ocultar auditoría Windows

**Datos observados (escenario ficticio).** El Security Log registra un evento 1102 en un controlador de dominio; la cuenta que lo ejecutó no está asociada a mantenimiento aprobado.

**Cómo lo interpreto.** Borrar un registro de seguridad puede ocultar acciones, aunque también puede realizarse por error administrativo. La falta de cambio aprobado eleva el riesgo.

**Resolución y criterio SOC.** Se preservan fuentes remotas y otros canales, se alerta a L2/IR y se verifica actividad privilegiada anterior. No se intenta reconstruir hechos inexistentes a partir de un log ya borrado.

**Qué enseña este caso.** Una anomalía de auditoría exige preservar fuentes alternativas.

## Caso 11 — Nuevo servicio systemd no reconocido

**Datos observados (escenario ficticio).** `journalctl` muestra el inicio de `telemetry-sync.service`; la unidad apareció en `/etc/systemd/system/` tras un despliegue de un agente comercial.

**Cómo lo interpreto.** La aparición de una unidad implica una vía de ejecución persistente potencial. La relación con un despliegue solo se considera suficiente si la ruta, hash, firma y documentación de cambio coinciden.

**Resolución y criterio SOC.** Se confirma que el agente forma parte del cambio aprobado y se documenta como benigno. No se elimina la unidad por tener un nombre poco familiar.

**Qué enseña este caso.** Los cambios deben compararse con documentación autorizada.

## Caso 12 — Pico de 503 en aplicación web

**Datos observados (escenario ficticio).** Un reverse proxy entrega cientos de respuestas 503; las métricas de solicitudes no suben, mientras la base de datos muestra conexiones agotadas tras una migración.

**Cómo lo interpreto.** La ausencia de aumento de solicitudes debilita la hipótesis de ataque volumétrico. La saturación interna de conexiones es una explicación más consistente.

**Resolución y criterio SOC.** Se deriva con urgencia a SRE/operaciones y se mantiene monitoreo de red. No se clasifica DDoS sin evidencia de tráfico atacante.

**Qué enseña este caso.** Disponibilidad y seguridad requieren diagnóstico conjunto.

## Caso 13 — IOC de IP compartida

**Datos observados (escenario ficticio).** Un indicador de inteligencia marca 203.0.113.70 como potencialmente malicioso. La IP corresponde a una infraestructura CDN utilizada por varias aplicaciones.

**Cómo lo interpreto.** Una coincidencia de IOC no significa que toda comunicación con esa dirección sea hostil. El destino compartido exige revisar host, URL o SNI, proceso y período del indicador.

**Resolución y criterio SOC.** Se baja la confianza de la alerta genérica y se plantea enriquecerla por dominio y contexto. No se bloquea masivamente la IP sin evaluar impacto.

**Qué enseña este caso.** Los IOC compartidos requieren contexto.

## Caso 14 — Cuenta nueva con privilegios elevados

**Datos observados (escenario ficticio).** El evento de creación de cuenta se relaciona con membresía nueva en un grupo administrativo. No se identifica ticket, y la cuenta aparece en dos servidores en menos de diez minutos.

**Cómo lo interpreto.** La combinación de alta de cuenta, privilegios y uso inmediato justifica considerar acceso no autorizado. No hay que concluir que fue un actor externo sin revisar orígenes y aprobaciones.

**Resolución y criterio SOC.** Se escala prioritariamente a IAM y L2, se preservan eventos y se solicita validar propietario. Cualquier revocación corresponde al equipo autorizado.

**Qué enseña este caso.** Los privilegios y el alcance pueden elevar la urgencia.

## Caso 15 — Escáner autorizado versus reconocimiento

**Datos observados (escenario ficticio).** Un conjunto de hosts recibe cientos de conexiones TCP desde 192.0.2.99, distribuidas sobre varios puertos, durante una ventana de cambio conocida.

**Cómo lo interpreto.** El patrón es compatible con escaneo. El origen se correlaciona con el sistema oficial de gestión de vulnerabilidades y el calendario de ejecución.

**Resolución y criterio SOC.** La actividad se clasifica como exploración autorizada tras validar inventario y ticket. Se recomienda etiquetar la fuente para reducir falsos positivos sin excluirla indiscriminadamente del monitoreo.

**Qué enseña este caso.** Las actividades autorizadas también generan alertas.

## Caso 16 — Conexión periódica a destino desconocido

**Datos observados (escenario ficticio).** Un endpoint realiza conexiones HTTPS cada 60 segundos a un destino externo. Los registros EDR muestran que el proceso corresponde al agente de inventario aprobado.

**Cómo lo interpreto.** La periodicidad por sí sola se parece a beaconing C2, pero también es común en agentes legítimos. La identidad del proceso y del destino resulta decisiva.

**Resolución y criterio SOC.** Se confirma mediante documentación del proveedor y política de egreso, se clasifica como benigno y se conserva la línea base temporal.

**Qué enseña este caso.** La línea base ayuda a distinguir automatizaciones de C2.

## Caso 17 — Acceso de servicio fuera de horario

**Datos observados (escenario ficticio).** Una cuenta de servicio accede a datos sensibles durante la madrugada. El proceso responsable coincide con un job de consolidación y el ticket establece la ejecución nocturna.

**Cómo lo interpreto.** El horario es esperado en procesos batch. Se valida que el volumen y las rutas accedidas correspondan al job, no solamente la identidad de la cuenta.

**Resolución y criterio SOC.** Se registra actividad esperada con evidencia de la ejecución y límites de alcance; se recomienda restringir permisos al mínimo necesario.

**Qué enseña este caso.** El comportamiento del negocio importa para el triage.

## Caso 18 — Ransomware sospechado por renombrado masivo

**Datos observados (escenario ficticio).** Un sensor detecta cientos de renombrados de archivos en un recurso compartido. El servidor registra además una tarea de migración documental que transforma nombres por lotes.

**Cómo lo interpreto.** El comportamiento coincide superficialmente con actividad destructiva. La ausencia de cifrado, la documentación de migración y los logs del proceso sostienen una explicación operativa.

**Resolución y criterio SOC.** Se descarta ransomware en el alcance verificado, pero se comprueba que los archivos sigan accesibles y que existan backups. El cierre documenta exactamente qué se validó.

**Qué enseña este caso.** Una explicación legítima debe comprobarse, no suponerse.

# Profundización operativa — situaciones que aparecen en un SOC real

Este bloque complementa los capítulos anteriores con decisiones técnicas que suelen necesitar más análisis. La intención no es memorizar frases, sino aprender por qué una decisión es razonable y qué dato podría hacerla cambiar.

## 20. Cómo validar que una alerta no es solamente un problema de formato

Una regla puede dispararse porque un campo llegó mal parseado: un `Account` vacío, una IP asignada al campo equivocado o un evento convertido incorrectamente desde JSON. Si el SIEM muestra “usuario desconocido”, eso puede significar un intento anónimo real o una falla del pipeline.

Para revisar la hipótesis conviene comparar el evento normalizado con la fuente original, mirar la versión del decoder, comprobar cuándo cambió el formato y revisar si otras fuentes sufrieron el mismo problema. Un error de parsing puede cambiar la cantidad de usuarios distintos y producir falsos positivos de password spraying.

**Ejemplo resuelto:** un parser separa `DOMINIO\\usuario` como si fueran dos cuentas. La regla detecta diez usuarios distintos, pero en los datos raw solo existen cinco. Se corrige el parser en un entorno controlado, se reevalúa el período afectado y se registra la limitación de las alertas históricas. El SOC no descarta simplemente las alertas previas: primero verifica si hay otros indicios.

## 21. Diferenciar una detección de comportamiento de una coincidencia de inteligencia

Una regla conductual mira patrones: un proceso inesperado que abre un intérprete, luego crea persistencia y establece conexiones periódicas. Una coincidencia de inteligencia puede ser un hash, dominio o IP reportados en una fuente externa. Ambas son útiles, pero responden a preguntas diferentes.

El IOC puede dejar de ser relevante porque la infraestructura cambió, fue compartida o la reputación caducó. Un comportamiento suele ser más resistente al cambio de indicadores, aunque requiere más campos de telemetría. En triage, una coincidencia con reputación se considera **contexto**, no prueba concluyente.

**Ejemplo resuelto:** un proveedor clasifica una IP de CDN como sospechosa durante una campaña. Miles de usuarios legítimos se conectan a esa misma IP. Si el evento no muestra la URL o el proceso, la atribución es demasiado débil. La acción responsable es enriquecer la evidencia y revisar el alcance de un eventual bloqueo.

## 22. Entender ventanas móviles y ventanas fijas

Una detección que cuenta intentos en bloques fijos de cinco minutos puede dividir una actividad entre las 09:59 y las 10:01 en dos grupos; una ventana móvil puede captarla como una sola secuencia. Esta diferencia afecta los resultados y el comportamiento del umbral.

Los analistas L1 no suelen reescribir la lógica de todas las reglas, pero sí deben conocer su ventana de tiempo, si hay tolerancia a retrasos y qué significa “últimos diez minutos”. Si un SIEM ingiere eventos con quince minutos de atraso, una regla basada en tiempo de ingesta puede representar un orden distinto al real.

**Ejemplo resuelto:** se registran seis fallos a las 09:58 y seis a las 10:02. Una regla de diez intentos por ventana fija de cinco minutos no dispara, pero una consulta de diez minutos sí encuentra doce. No es una contradicción de los logs: es una consecuencia de la ventana de análisis.

## 23. Estado, clasificación y causa raíz no son lo mismo

Un ticket puede estar `Cerrado` y clasificado como `Benigno`; otro puede estar `Escalado` y todavía `Pendiente de atribución`. La causa raíz es una explicación más profunda, que puede estar fuera del alcance L1.

Conviene dejar separados los campos:

| Campo | Ejemplo ficticio | Qué representa |
|---|---|---|
| Estado | Escalado | Quién sigue trabajando el caso |
| Disposición | Sospechoso | Evaluación técnica actual |
| Severidad | Alta | Gravedad potencial |
| Confianza | Media | Nivel de respaldo de la hipótesis |
| Causa raíz | No determinada | Explicación final, si ya se estableció |

Si el sistema obliga a marcar un veredicto prematuro para cerrar una alerta, es un problema de flujo de trabajo que debería corregirse.

## 24. Qué hacer cuando una alerta coincide con un cambio aprobado

El ticket de cambio es evidencia de autorización planificada, pero no significa que cualquier actividad dentro de la ventana sea legítima. Un atacante también podría aprovechar un mantenimiento para mezclarse con operaciones normales.

**Ejemplo resuelto:** existe mantenimiento de firewall entre 22:00 y 23:00, pero la alerta corresponde a una modificación de un grupo administrador que no figura en el plan. El hecho de que ambos ocurrieran a las 22:30 no los vuelve equivalentes. Se valida el alcance específico del cambio y se escala la modificación de privilegios.

## 25. Prioridad de una cuenta privilegiada frente a múltiples eventos pequeños

Diez fallos sobre un usuario estándar pueden ser menos urgentes que un único acceso anómalo a una cuenta con capacidad de administrar toda la organización. El conteo ayuda, pero el impacto potencial depende de qué permisos tiene esa identidad y qué sistemas alcanza.

**Ejemplo resuelto:** una cuenta de administrador de identidad inicia sesión desde un dispositivo no administrado; no hay fallos previos. La ausencia de fallos no la vuelve inocua. Se prioriza revisar dispositivo, factores MFA, actividad y cambios de credenciales, porque el riesgo está en el privilegio y el contexto.

## 26. Conexiones desde procesos legítimos

Un proceso con firma válida puede verse involucrado en una cadena maliciosa. La firma acredita una relación criptográfica con un publicador, no garantiza que el proceso se use correctamente ni que el dispositivo esté libre de compromiso. También existen binarios legítimos vulnerables.

**Ejemplo resuelto:** un proceso de navegador firmado realiza una conexión HTTPS a un dominio externo. No basta para clasificar malware. Si la navegación comenzó tras abrir un correo y provocó una descarga ejecutada por un proceso hijo, la secuencia requiere más atención. Si se trata de una actualización corporativa con telemetría coincidente, la clasificación puede ser benigna.

## 27. La diferencia entre no ver ataques y tener visibilidad confiable

Si un host estuvo desconectado del EDR durante cuatro horas, el SOC no puede sostener que no existió actividad de procesos en ese período. Puede investigar con otras fuentes como DNS, proxy, DHCP, firewall o logs locales retenidos, pero debe declarar el vacío.

**Ejemplo resuelto:** un caso se cierra con “no se detectaron conexiones sospechosas en EDR”. Luego se descubre que la telemetría de conexiones del sensor estaba deshabilitada. La conclusión correcta debe ajustarse: no se hallaron conexiones en las fuentes consultadas, **pero no hubo cobertura suficiente para descartarlas**.

## 28. Escalamiento cuando el activo es crítico

Si un servidor de pagos muestra posible ejecución no autorizada, el L1 puede necesitar alertar de inmediato al responsable, incluso con evidencia incompleta, conforme a la política. La criticidad del activo influye en la urgencia. Esto no habilita, por sí solo, a aislarlo sin coordinación: interrumpir servicios también causa impacto.

**Ejemplo resuelto:** se detecta un binario no reconocido en un servidor de facturación. No se confirma amenaza, pero existen señales de persistencia. Se preservan registros y se convoca a L2/IR, además de informar al equipo de aplicaciones para evaluar opciones de contención y continuidad.

## 29. Cómo verificar que una contención se completó

A veces un ticket dice “equipo aislado” porque se envió la orden a la consola EDR. Una orden solicitada no significa necesariamente una acción aplicada: el endpoint podría estar desconectado o la operación podría haber fallado.

Una documentación precisa separa **solicitud**, **aprobación**, **ejecución**, **confirmación técnica** y **verificación operativa**. No corresponde pasar por alto ninguna de esas etapas si el resultado cambia el riesgo.

**Ejemplo resuelto:** el EDR informa comando de aislamiento `pending` durante quince minutos. El SOC no escribe “host contenido”. Registra “aislamiento solicitado; confirmación pendiente” y coordina con el responsable la alternativa autorizada.

## 30. Cómo tratar un falso positivo sin perder información

Un falso positivo no es tiempo perdido si ayuda a mejorar una regla. La clasificación debería indicar cuál era la señal, cuál fue la causa legítima y qué evidencia permitió resolverla.

Por ejemplo, una herramienta de distribución de software puede ejecutar PowerShell de una forma que coincide con una detección genérica. Documentar hash, ruta, cuenta de servicio, firma y calendario de despliegue permite proponer un ajuste específico. No significa excluir para siempre todos los procesos PowerShell de esa máquina.

## 31. Comunicación cuando hay datos personales

Los registros de identidades pueden contener nombres, correos, horarios y ubicaciones aproximadas. El SOC no debería copiar datos innecesarios en chats, capturas públicas o tickets con permisos demasiado amplios. La organización define qué datos pueden circular y quién necesita acceder.

En un portfolio público, los dominios ficticios, identificadores de laboratorio y direcciones reservadas para documentación permiten demostrar el razonamiento sin divulgar información de terceros.

## 32. La diferencia entre MTTD, MTTA y MTTR

El MTTD requiere definir desde cuándo comenzó realmente la actividad, algo que muchas veces solo se descubre después. El MTTA puede medirse desde la creación de alerta hasta su aceptación. MTTR puede representar tiempo de respuesta, resolución o recuperación según la empresa.

**Ejemplo resuelto:** actividad a las 10:00; alerta a las 10:05; aceptación a las 10:08; escalamiento a las 10:14. En este caso, el tiempo de detección observable es 5 minutos y el de aceptación es 3 minutos. No se debe afirmar “MTTR = 14 minutos” porque todavía no se registró resolución ni recuperación. Para hablar de un promedio además hacen falta varios casos y una definición consistente.

## 33. Cierre con información parcial

No todo caso termina con certeza completa. Si no hay evidencia suficiente y el tiempo de retención venció, la organización puede decidir cerrar como “inconcluso” o dejar un seguimiento. Lo que no corresponde es convertir la falta de evidencia en confirmación de inocencia.

**Ejemplo resuelto:** una alerta de acceso anómalo aparece cuando los registros de dispositivo ya no están disponibles. Se verifican identidad y actividad de la aplicación, sin encontrar acciones posteriores inusuales. El cierre describe alcance limitado y solicita mejorar retención si la exposición lo justifica.

## 34. Cuándo una alerta es demasiado compleja para L1

La clasificación de malware a partir de memoria, la reconstrucción de movimiento lateral en varios dominios, la adquisición de imágenes y las decisiones de contención de infraestructura crítica pueden superar el alcance de un primer nivel. Escalar con evidencia es una competencia profesional, no una debilidad.

Un escalamiento correcto ya puede incluir hipótesis, árbol de procesos, campos relevantes y qué fuentes faltan. Eso ahorra tiempo a L2 y evita repetir búsquedas.

## 35. Qué significa un informe reproducible

Otra persona debería poder retomar los IDs de eventos, repetir las consultas dentro de la ventana original y entender por qué se tomó una decisión. Un reporte solo con capturas recortadas y expresiones como “se vio algo raro” no cumple ese objetivo.

Una cronología reproducible conserva timestamps, zonas horarias, fuentes originales, filtros utilizados y limitaciones. Puede ser breve, siempre que sea precisa.

## 36. Qué aprendería de un caso cerrado como benigno

La investigación puede mostrar que faltaba inventario, que una automatización no estaba documentada, que un cambio llegó tarde al SOC o que un conector tenía un campo inconsistente. Son hallazgos útiles para la operación.

**Ejemplo resuelto:** el SOC revisó una tarea programada que era parte de la instalación de un software aprobado. El ticket de cambio no informaba ese detalle. Se cierra benigno y se recomienda actualizar la comunicación de despliegues, sin debilitar la detección de tareas nuevas.

## 37. Un esquema sencillo para pensar antes de actuar

```mermaid
flowchart TD
 A[Alerta recibida] --> B[¿La fuente está sana?]
 B --> C[¿Qué hecho concreto quedó registrado?]
 C --> D[¿Hay explicación legítima documentada?]
 D --> E[¿Qué riesgo existe si el evento fuese malicioso?]
 E --> F[¿Qué evidencia falta?]
 F --> G[¿Qué permite mi rol y quién autoriza?]
 G --> H[Cierre, seguimiento o escalamiento documentado]
```

La parte esencial del trabajo es **ser consistente**, no seguir una lista ciegamente. El orden de consulta puede variar cuando una alerta exige respuesta urgente.

---

# 17. Proyecto integrador

## Proyecto: turno simulado de SOC L1

El objetivo es procesar una cola de alertas ficticias, tomar decisiones consistentes y redactar tickets verificables. La evidencia proviene de datasets inventados, nunca de usuarios reales.

### Escenario

Durante un turno de demostración se reciben seis alertas: tres relacionadas con identidad, dos con endpoints y una con disponibilidad web. Un analista debe identificar duplicados, ordenar prioridad y diferenciar cuatro estados: benigno, sospechoso, escalado o pendiente.

### Ejemplo de clasificación resuelto

| Alerta | Evidencia relevante | Decisión fundamentada |
|---|---|---|
| A-01 | 15 fallos en una cuenta de backup con credencial caducada | Benigno/operativo validado |
| A-02 | 19 cuentas afectadas desde una IP externa | Sospechoso; escalar para revisión de IdP |
| A-03 | Mismos eventos que A-02, emitidos por otra regla | Duplicado vinculado; no segundo ataque |
| A-04 | Proceso ofimático inicia intérprete y conexión | Prioridad alta; escalar a endpoint L2 |
| A-05 | Agente EDR deja de enviar datos | Incidencia de cobertura; coordinar ingeniería |
| A-06 | Errores 503 tras migración de base de datos | Operativo; derivar a SRE sin afirmar DDoS |

### Qué debería publicar un portfolio

Un README del proyecto con alcance, dataset sintético, consultas utilizadas, línea temporal, decisiones, límites y próximos pasos. Si todavía no ejecuté una consulta en una herramienta real, lo escribo como **ejemplo de consulta**. Si sí la ejecuté en un laboratorio, adjunto evidencia anonimizada del entorno y resultados comprobados.

### Criterio de cierre profesional

No hace falta que cada alerta termine en incidente. La calidad aparece cuando la clasificación es reproducible, otra persona entiende el razonamiento y no se confunden eventos con conclusiones.

# 18. Mapas conceptuales finales

## El funcionamiento general del SOC

```mermaid
flowchart TB
 A[Fuentes de telemetría] --> B[SIEM / EDR / NDR / IdP]
 B --> C[Detecciones]
 C --> D[Cola de alertas]
 D --> E[Analista L1: triage]
 E --> F{Resultado}
 F --> G[Benigno documentado]
 F --> H[Pendiente de contexto]
 F --> I[Escalado a L2 / IR / IAM]
 G --> J[Mejora de detecciones]
 H --> J
 I --> J
```

## Decisión y comunicación

```mermaid
flowchart TD
 A[Alerta] --> B[Validar evento y fuente]
 B --> C[Relacionar usuario, activo, tiempo]
 C --> D[Contrastar explicaciones]
 D --> E{¿Riesgo fundado?}
 E -->|No| F[Cierre con evidencia]
 E -->|Incierto| G[Solicitar contexto y seguimiento]
 E -->|Sí| H[Escalar y coordinar respuesta]
 H --> I{¿Acción de contención autorizada?}
 I -->|Sí| J[Ejecuta el responsable designado]
 I -->|No| K[Esperar aprobación, preservar evidencia]
```

## Qué tiene que contener un buen ticket

```mermaid
mindmap
  root((Ticket SOC))
    Identidad del caso
      ID
      Estado
      Responsable
    Contexto
      Activo
      Usuario
      Tiempo UTC
    Evidencia
      Fuentes
      Campos
      Consultas
      Limitaciones
    Evaluación
      Hechos
      Hipótesis
      Riesgo
    Operación
      Decisión
      Escalamiento
      Próximo paso
```

## Cómo se complementan las unidades 11–15

```mermaid
flowchart LR
 A[U11: Logs y telemetría] --> B[U12: SIEM]
 B --> C[U13: Detecciones]
 C --> D[U14: Operaciones SOC L1]
 D --> E[U15: Incident Response y DFIR]
```

La relación es progresiva, pero no lineal: una investigación real vuelve varias veces a las fuentes de logs, al SIEM y al equipo de detecciones.

# 19. Glosario y referencias

## Glosario esencial

| Término | Significado operativo |
|---|---|
| Alert | Señal que merece evaluación conforme a una regla o sistema |
| Triage | Primera evaluación de relevancia, contexto y urgencia |
| Incident | Hecho que afecta o amenaza la seguridad conforme a criterios organizativos |
| Entity | Cuenta, host, IP, proceso u otro elemento relacionado |
| SLA | Compromiso de servicio acordado |
| Handoff | Transferencia documentada de un caso entre turnos o analistas |
| Playbook | Procedimiento y decisiones para un escenario |
| Runbook | Secuencia operativa reproducible para tareas concretas |
| FP | Falso positivo, según definición y validación local |
| TP | Verdadero positivo; suele requerir distinguir actividad maliciosa de simple coincidencia de regla |
| IOC | Indicador observable asociado a una actividad de interés |
| TTP | Tácticas, técnicas y procedimientos de un adversario |
| EDR | Detección y respuesta en endpoints |
| SIEM | Gestión centralizada y análisis de información/eventos de seguridad |
| SOAR | Orquestación y automatización de seguridad y respuesta |
| Evidence | Datos que permiten sostener o refutar una afirmación |
| Chain of custody | Registro de adquisición, posesión, transferencias y manejo de evidencia |

## Referencias técnicas para seguir profundizando

- NIST SP 800-61 Rev. 3 (2025): [Incident Response Recommendations and Considerations for Cybersecurity Risk Management](https://csrc.nist.gov/pubs/sp/800/61/r3/final). Esta revisión integra respuesta a incidentes con gestión de riesgo y CSF 2.0; no debe confundirse con copiar sin cambios el ciclo de vida de la Rev. 2.
- NIST Cybersecurity Framework 2.0: [sitio oficial](https://www.nist.gov/cyberframework).
- CISA: [Federal Government Cybersecurity Incident and Vulnerability Response Playbooks](https://www.cisa.gov/resources-tools/resources/federal-government-cybersecurity-incident-and-vulnerability-response-playbooks). Los playbooks están orientados a agencias federales estadounidenses; sirven como referencia, no como política automática para cualquier empresa.
- MITRE ATT&CK: [Enterprise Matrix](https://attack.mitre.org/matrices/enterprise/) y [actualizaciones](https://attack.mitre.org/resources/updates/). Las versiones cambian; comprobar IDs y tácticas vigentes al documentar un caso.
- Microsoft Learn: [navegación y triage de incidentes de Microsoft Sentinel](https://learn.microsoft.com/en-us/azure/sentinel/incident-navigate-triage).
- Microsoft Learn: [investigación de incidentes en Sentinel](https://learn.microsoft.com/en-us/azure/sentinel/investigate-incidents).
- Microsoft Learn: [eventos de auditoría de seguridad de Windows](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/advanced-security-auditing).
- Sysinternals: [Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon).
- Wazuh: [documentación oficial](https://documentation.wazuh.com/current/).
- Splunk: [documentación de búsqueda SPL](https://docs.splunk.com/Documentation/Splunk/latest/SearchReference/).

## Cierre

El trabajo de un SOC Analyst L1 consiste en reducir la incertidumbre de manera ordenada. Recibir una alerta es el comienzo, no el final. La calidad del análisis se reconoce cuando se puede mostrar de dónde salió cada dato, qué significa, qué no alcanza a demostrar, cómo impacta al negocio y por qué se tomó una decisión concreta.

La siguiente unidad se enfocará en respuesta a incidentes y análisis forense. Esta unidad deja preparada la base operativa: cómo recibir, investigar, comunicar, escalar y documentar sin improvisar.

