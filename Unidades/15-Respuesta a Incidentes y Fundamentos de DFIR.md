# Unidad 15 — Respuesta a Incidentes y Fundamentos de DFIR

> Guía de estudio y referencia técnica para Blue Team, SOC Analyst e Incident Response.
>
> Los escenarios de ejemplo utilizan datos **sintéticos**. Las conclusiones están resueltas para aprender el método, pero no representan investigaciones realizadas en un entorno productivo.
>
> **Alcance:** investigación y respuesta defensiva en sistemas propios o autorizados. Toda acción de contención, adquisición de datos o modificación de sistemas debe respetar procedimientos, permisos, legislación y preservación de evidencias.

## Índice

1. [Qué cambia entre SOC L1 e Incident Response](#1-qué-cambia-entre-soc-l1-e-incident-response)
2. [Historia de la respuesta a incidentes](#2-historia-de-la-respuesta-a-incidentes)
3. [Modelos y marcos actuales](#3-modelos-y-marcos-actuales)
4. [Cómo se prepara una organización](#4-cómo-se-prepara-una-organización)
5. [El primer aviso de un incidente](#5-el-primer-aviso-de-un-incidente)
6. [Confirmación, alcance y severidad](#6-confirmación-alcance-y-severidad)
7. [Triage técnico avanzado](#7-triage-técnico-avanzado)
8. [Hipótesis, líneas de tiempo y análisis causal](#8-hipótesis-líneas-de-tiempo-y-análisis-causal)
9. [Fundamentos de evidencia digital](#9-fundamentos-de-evidencia-digital)
10. [Cadena de custodia e integridad](#10-cadena-de-custodia-e-integridad)
11. [Adquisición forense y orden de volatilidad](#11-adquisición-forense-y-orden-de-volatilidad)
12. [Análisis forense de Windows](#12-análisis-forense-de-windows)
13. [Análisis forense de Linux](#13-análisis-forense-de-linux)
14. [Memoria y procesos](#14-memoria-y-procesos)
15. [Forense de red y DNS](#15-forense-de-red-y-dns)
16. [Correo, navegador y descargas](#16-correo-navegador-y-descargas)
17. [Identidades, Active Directory y nube](#17-identidades-active-directory-y-nube)
18. [Ransomware y recuperación](#18-ransomware-y-recuperación)
19. [Contención y toma de decisiones](#19-contención-y-toma-de-decisiones)
20. [Erradicación sin perder el control del caso](#20-erradicación-sin-perder-el-control-del-caso)
21. [Recuperación y monitoreo reforzado](#21-recuperación-y-monitoreo-reforzado)
22. [Comunicación y coordinación](#22-comunicación-y-coordinación)
23. [Documentación y reportes](#23-documentación-y-reportes)
24. [Métricas y lecciones aprendidas](#24-métricas-y-lecciones-aprendidas)
25. [Cómo aplicar IR y DFIR en el día a día](#25-cómo-aplicar-ir-y-dfir-en-el-día-a-día)
26. [Herramientas y comandos de referencia](#26-herramientas-y-comandos-de-referencia)
27. [Casos de investigación resueltos](#27-casos-de-investigación-resueltos)
28. [Proyecto integrador](#28-proyecto-integrador)
29. [Mapas conceptuales](#29-mapas-conceptuales)
30. [Glosario, errores frecuentes y fuentes](#30-glosario-errores-frecuentes-y-fuentes)

---

## 1. Qué cambia entre SOC L1 e Incident Response

En la Unidad 14 el foco estaba en recibir alertas, validar señales, documentar y escalar. Acá el punto de partida es distinto: hay una situación que necesita **gestión coordinada**, no solamente una clasificación de ticket. Eso puede ocurrir después de una alerta del SIEM, por una denuncia de un usuario, por una amenaza externa o por una anomalía observada desde infraestructura.

**Respuesta a incidentes (IR)** es el conjunto de decisiones, personas, procedimientos y acciones para limitar el impacto, entender qué pasó, eliminar las condiciones del incidente y volver a operar de forma segura. **Digital Forensics (DF)** se concentra en obtener, preservar, examinar e interpretar información digital de manera reproducible y defendible. **DFIR** conecta ambas disciplinas. No hace falta que un analista inicial sea perito forense, pero sí que reconozca cuándo una acción puede destruir evidencia.

Un error frecuente es imaginar IR como una secuencia de comandos para “limpiar” un equipo. En realidad, investigar, coordinar, decidir, comunicar, contener y verificar son actividades que se superponen. A veces hay que aislar un equipo de inmediato por riesgo operativo; otras veces conviene adquirir evidencia primero. La decisión depende de la amenaza, el activo, los permisos y el impacto.

| Situación | SOC L1 | IR / DFIR |
|---|---|---|
| Alerta de credenciales | Valida origen, usuario, frecuencia, contexto y escala | Determina alcance, persistencia de sesiones, credenciales afectadas y recuperación segura |
| Proceso sospechoso | Busca árbol de procesos, línea temporal y otras señales | Preserva evidencias pertinentes, reconstruye ejecución y define contención |
| Ransomware | Prioriza y activa procedimiento crítico | Coordina aislamiento, alcance, recuperación, preservación y comunicaciones |
| Incidente cerrado | Deja ticket claro | Valida erradicación, recuperación, monitoreo y lecciones aprendidas |

**Idea central:** un evento indica que algo ocurrió; una alerta indica que una lógica lo marcó; un incidente supone una situación de seguridad que exige gestión. Ninguna de esas palabras reemplaza el análisis técnico.

## 2. Historia de la respuesta a incidentes

### De los primeros equipos de respuesta a los SOC actuales

A medida que las redes crecieron, se hizo evidente que arreglar cada equipo por separado no alcanzaba. Las organizaciones necesitaban coordinar investigaciones, compartir indicadores y responder de manera consistente. La creación de CERT/CSIRT ayudó a formalizar roles, comunicación y tratamiento de incidentes.

Con el tiempo aparecieron herramientas de logging centralizado, SIEM, EDR, plataformas de case management y servicios MDR. Eso no eliminó la tarea humana: trasladó el problema desde “¿tenemos un registro?” hacia “¿qué podemos concluir a partir de varias fuentes que pueden ser incompletas?”.

### 2006: forense digital como parte de la respuesta

NIST SP 800-86 documentó cómo integrar técnicas forenses en el proceso de respuesta y troubleshooting. Su enfoque es principalmente técnico y operativo; **no reemplaza asesoramiento jurídico ni protocolos periciales locales**. Sigue siendo útil para entender por qué hay que controlar la integridad, registrar acciones y evitar que las herramientas alteren las fuentes sin necesidad.

### 2012 a 2025: evolución del ciclo

Durante años se popularizó el ciclo asociado a NIST SP 800-61 Rev. 2: preparación; detección y análisis; contención, erradicación y recuperación; actividad posterior. Es una forma fácil de recordar el trabajo, pero no hay que tomarla como una cadena rígida.

En abril de 2025 se publicó **NIST SP 800-61 Rev. 3**. La revisión integra la respuesta con las funciones del **NIST CSF 2.0**, y enfatiza que preparación y gestión del riesgo ocurren en toda la organización. La Rev. 3 **reemplazó** la Rev. 2. También existen playbooks de CISA (2021) que siguen sirviendo como modelos prácticos de coordinación.

### Qué cambió en la práctica

Hoy un incidente puede empezar en una identidad de nube, extenderse a un equipo local, comprometer una aplicación SaaS y producir transferencias desde varios entornos. Por eso la investigación no puede quedar limitada al antivirus de una computadora. Hay que reconstruir identidades, sesiones, activos, datos, automatizaciones y decisiones de negocio.

**Fuentes:** [NIST 800-61 Rev. 3](https://csrc.nist.gov/pubs/sp/800/61/r3/final), [NIST 800-86](https://csrc.nist.gov/pubs/sp/800/86/final), [CISA playbooks](https://www.cisa.gov/resources-tools/resources/federal-government-cybersecurity-incident-and-vulnerability-response-playbooks).

## 3. Modelos y marcos actuales

Una misma organización puede usar varios modelos sin contradicción: NIST para el ciclo general, ATT&CK para describir comportamiento adversario, un playbook interno para asignar acciones y un esquema de clasificación para priorizar impacto. El error está en tratarlos como sinónimos.

### NIST CSF 2.0 y la respuesta

- **Govern:** criterios, políticas, riesgo, responsabilidades y supervisión.
- **Identify:** activos, dependencias, exposición y conocimiento del entorno.
- **Protect:** controles que reducen probabilidad e impacto.
- **Detect:** identificar y analizar eventos potencialmente adversos.
- **Respond:** gestionar, investigar, comunicar y mitigar incidentes.
- **Recover:** restablecer operaciones y comunicar avances de recuperación.

La preparación atraviesa varias funciones. Detectar no significa que la respuesta terminó, y recuperar no significa que ya se erradicó toda causa del incidente.

```mermaid
flowchart LR
    A[Preparación y gestión del riesgo] --> B[Detección de señales]
    B --> C[Análisis y decisión]
    C --> D[Respuesta y contención]
    D --> E[Recuperación controlada]
    E --> F[Lecciones aprendidas]
    F --> A
```

### MITRE ATT&CK

ATT&CK ayuda a nombrar técnicas de adversarios, plantear hipótesis y revisar cobertura de detección. No es una lista obligatoria de pasos de un ataque ni demuestra atribución. Una secuencia puede contener varias tácticas simultáneas. Los identificadores de técnicas cambian con las versiones, así que conviene enlazar la ficha oficial en el informe.

### CSIRT, SOC y crisis

Un CSIRT puede coordinar respuesta; el SOC sostiene monitoreo, investigaciones y detecciones; forense profundiza en artefactos; infraestructura y dueños de sistemas ejecutan cambios aprobados; legal y comunicación gestionan obligaciones y mensajes. En organizaciones pequeñas una persona cubre varios roles, pero **los permisos y la trazabilidad siguen siendo necesarios**.

### SANS y otros enfoques

El ciclo de seis fases de SANS (Preparation, Identification, Containment, Eradication, Recovery, Lessons Learned) es didáctico. No sustituye el modelo actual NIST y tampoco impone un orden único: aislar un servidor, preservar memoria y analizar credenciales pueden requerir decisiones paralelas.

## 4. Cómo se prepara una organización

La preparación no empieza cuando hay una pantalla roja. Empieza con algo poco espectacular: saber qué sistemas existen, quién puede decidir, cómo se obtienen logs y cómo se restaura un servicio crítico.

### Inventario y prioridades

Un inventario útil relaciona **activo, dueño, función, datos, criticidad, exposición, dependencia y procedimiento de recuperación**. Un servidor con nombre poco conocido puede sostener una aplicación central; el orden de respuesta no depende solo de que el host tenga una alerta alta.

Ejemplo: `FS-03` puede ser un servidor compartido por dos áreas. Antes de apagarlo por una ejecución rara, el equipo necesita conocer qué procesos críticos dependen de él, cómo preservar evidencia y qué alternativa operativa existe. Eso no obliga a dejarlo en línea: obliga a tomar la decisión con información.

### Preparación técnica

- Centralización de logs con sincronización horaria y retención conocida.
- EDR en endpoints, cobertura y salud del agente controladas.
- Acceso a administradores de emergencia con protección y auditoría.
- Inventario de cuentas de servicio y dependencias de autenticación.
- Backups aislados, verificados y con ejercicios de restauración.
- Procedimientos de adquisición y manejo de evidencias.
- Canales alternativos de comunicación si correo o identidad están comprometidos.
- Playbooks adaptados a organización, no copiados sin contexto.

### Preparación humana

Definir quién **declara incidente**, quién **autoriza contención**, quién **gestiona servicios afectados**, quién **aprueba comunicación** y quién **lleva el registro maestro**. También conviene practicar decisiones desagradables: ¿qué pasa si el responsable no responde?, ¿qué hacemos si hay indicios de exfiltración?, ¿cómo notificamos sin compartir datos sensibles por canales inseguros?

### Mesa de ejercicio

Un tabletop puede simular: viernes 18:40, un administrador reporta archivos cifrados, el EDR perdió conexión con dos endpoints y el correo corporativo está lento. El objetivo no es encontrar un comando milagroso; es descubrir si el equipo conoce contactos, rutas de escalamiento, autoridad y prioridades.

## 5. El primer aviso de un incidente

La primera notificación puede venir del SIEM, EDR, help desk, monitoreo de servicios, un proveedor, un cliente o una agencia. El origen de la señal no define su legitimidad. Una alerta de alto nivel puede ser ruido y una llamada de un usuario puede ser la primera pista de un compromiso grave.

### La primera hora

Primero registro **qué se informó, quién, cuándo, en qué zona horaria y por qué medio**. Después separo observaciones de interpretaciones. “El usuario vio una ventana pidiendo rescate” es una observación reportada; “la red fue comprometida” es una hipótesis que todavía necesita alcance.

La prioridad inicial es determinar si existe riesgo activo para personas, datos o continuidad, y si corresponde activar respuesta. No espero a completar un informe técnico cuando hay indicios fuertes de propagación; tampoco destruyo evidencia por actuar sin evaluar.

### Un ejemplo simple

A las 14:03 el EDR informa que `WIN-07` ejecutó `powershell.exe` desde un documento. A las 14:07 help desk registra que el usuario descargó una factura. A las 14:10 el proxy muestra una solicitud inusual a un dominio recién visto. La correlación justifica abrir investigación, pero todavía falta verificar si realmente hubo ejecución maliciosa, qué se ejecutó y si afectó a otros equipos.

Una buena primera comunicación diría: “Se investiga actividad potencialmente no autorizada en WIN-07; hay señales en endpoint y proxy, alcance en análisis. No se confirmó propagación”. Es más útil que anunciar una brecha general sin evidencia.

## 6. Confirmación, alcance y severidad

### Qué es confirmar

La confirmación necesita un criterio operativo: evidencia suficiente de actividad que infringe la política o compromete confidencialidad, integridad o disponibilidad. Algunas organizaciones pueden declarar “incidente bajo investigación” antes de tener prueba completa; eso es válido si el estado queda claro.

### Alcance

El alcance inicial rara vez es definitivo. Se revisan usuarios, hosts, identidades de servicio, aplicaciones, almacenamiento, sistemas conectados, red, nube y período. Un mismo indicador puede aparecer en equipos no relacionados porque una herramienta administrativa legítima lo utiliza. No conviene ampliar el incidente sin enlaces sólidos.

### Severidad no es lo mismo que prioridad

Un incidente con baja certeza pero posible impacto crítico puede requerir prioridad alta. A la inversa, una señal confirmada en un entorno de pruebas puede tener impacto bajo. Usar una escala propia, por ejemplo **crítico / alto / medio / bajo**, con criterios escritos por impacto, alcance, sensibilidad de datos y amenaza activa.

| Factor | Bajo | Alto |
|---|---|---|
| Activo | Equipo de pruebas aislado | Controlador de dominio o servicio crítico |
| Datos | Sin sensibilidad identificada | Información regulada o secretos |
| Actividad | Detenida y acotada | En progreso o propagándose |
| Visibilidad | Evidencia amplia y consistente | Puntos ciegos significativos |
| Dependencias | Sin impacto operativo | Interrumpe múltiples procesos |

**Escenario resuelto:** un bloqueo de 12 conexiones al mismo dominio desde un navegador no se equipara con una cuenta privilegiada que inició sesión en una región inesperada y creó nuevas credenciales. Aunque ambas alertas tengan un “severity: high” del producto, el segundo evento suele exigir evaluación más urgente por privilegios y persistencia potencial.

## 7. Triage técnico avanzado

El triage de IR empieza con las preguntas del SOC, pero agrega contexto de alcance y urgencia: ¿qué se está ejecutando ahora?, ¿quién puede detenerlo?, ¿qué evidencia podría perderse?, ¿qué servicios depende de este activo?

### Tres dimensiones

**Identidad:** quién actuó, con qué autenticación, desde dónde, qué permisos tiene y si existen sesiones activas. **Endpoint:** árbol de procesos, archivos, persistencia, servicios, conexiones y salud de sensores. **Red y nube:** DNS, proxy, flujos, cambios de configuración, tokens, accesos a datos y transferencias.

Una IP sola casi nunca identifica a una persona. NAT, VPN, proxies y equipos compartidos obligan a usar puertos, ventanas y campos de sesión.

### Qué mirar primero en un endpoint

1. Estado y criticidad del activo, junto con propietario.
2. Alertas EDR y proceso concreto que las disparó.
3. Línea temporal anterior y posterior al evento.
4. Persistencia potencial: servicios, tareas, claves Run, cron o systemd según el sistema.
5. Posibles movimientos laterales o conexiones inesperadas.
6. Disponibilidad de evidencias y acciones ya realizadas por herramientas automáticas.

El orden cambia ante una amenaza activa. Si hay riesgo de propagación, la decisión puede pasar rápidamente a contención autorizada. La investigación no debería convertirse en un pretexto para dejar una situación peligrosa sin atender.

### Interpretar ausencia de datos

Una búsqueda vacía puede indicar que no ocurrió el evento, pero también que el agente estaba caído, el evento no estaba habilitado, se venció la retención o consulté el rango equivocado. **No observado** no es **demostrado inexistente**.

## 8. Hipótesis, líneas de tiempo y análisis causal

Una línea temporal no es una pila de timestamps. Necesita eventos comparables, fuente, incertidumbre y una explicación de cómo se relacionan.

### Hora de evento y hora de ingesta

El sistema pudo registrar una acción a las 10:02 y el SIEM recibirla a las 10:08. Si mezclo `event_time` con `ingestion_time`, puedo deducir mal el orden. Siempre registro UTC y el offset original, y separo el horario mostrado por la consola del que declara la fuente.

### Ejemplo resuelto

| Hora UTC | Fuente | Evento |
|---|---|---|
| 13:00:11 | Correo | Mensaje con enlace entregado |
| 13:02:04 | Proxy | Visita a URL del mensaje |
| 13:02:09 | EDR | Navegador crea archivo descargado |
| 13:02:18 | EDR | Proceso desconocido ejecutado por usuario |
| 13:02:23 | DNS | Resolución a dominio sin historial interno |
| 13:02:25 | Firewall | Conexión saliente desde el host |

**Lectura:** hay una secuencia temporal consistente entre correo, descarga, ejecución y salida de red. **Lo que todavía no prueba:** que el dominio sea C2, que el archivo haya robado información o que la cuenta esté comprometida. Para eso busco contenido, comportamiento, contexto y otros equipos.

### Hipótesis competidoras

- Hipótesis A: el usuario ejecutó malware descargado desde el enlace.
- Hipótesis B: la descarga fue legítima y la conexión pertenece a una aplicación de actualización.
- Hipótesis C: la correlación une eventos independientes por compartir usuario y minuto.

Una investigación sólida no se enamora de la primera hipótesis. Busca evidencia que pueda refutarla. Si el hash corresponde a software aprobado y el proceso está firmado correctamente, la interpretación cambia; si el binario crea persistencia y conecta con infraestructura reportada por múltiples fuentes, la hipótesis A gana fuerza. Firma y reputación tampoco son garantía absoluta.

## 9. Fundamentos de evidencia digital

La evidencia digital puede ser muy informativa y muy frágil al mismo tiempo. Un archivo tiene contenido, metadatos, contexto de sistema y una historia de cómo fue obtenido. Si lo copio sin documentar condiciones, puedo perder parte del valor del hallazgo.

### Tipos de evidencia

- **Volátil:** memoria RAM, procesos activos, conexiones, sesiones, tablas temporales. Puede desaparecer con reinicio o cierre.
- **Persistente:** disco, logs retenidos, registros, imágenes, respaldos, snapshots.
- **Remota:** SIEM, EDR, identidad, DNS, proxy, SaaS, proveedores externos.
- **Contextual:** tickets, aprobaciones, inventario, cronologías de mantenimiento.

### Dato, artefacto e interpretación

Un evento `4624` es un registro de autenticación exitosa; un conjunto de `4624`, cambios de grupo, actividad administrativa y destino de conexión puede formar una secuencia. El informe no debe convertir una coincidencia en certeza. En la adquisición, lo esencial es guardar la representación original y documentar cómo se transformó para analizarla.

### Principios de trabajo

Minimizar alteraciones, justificar herramientas, conservar originales, trabajar sobre copias cuando corresponda, registrar comandos y versiones, asegurar control de acceso y utilizar almacenamiento protegido. En algunos entornos puede necesitarse un procedimiento de imagen forense o un especialista; esta guía no pretende reemplazar una pericia judicial.

### Privacidad

Los registros pueden contener información personal, secretos, contenidos privados y datos regulados. Aplicar mínimo acceso, necesidad, retención definida y revisión legal. No publicar muestras reales en GitHub sin autorización y anonimización adecuada.

## 10. Cadena de custodia e integridad

La cadena de custodia responde **quién tuvo la evidencia, cuándo, para qué y qué sucedió con ella**. No alcanza con calcular un hash y guardarlo en un bloc de notas. El hash de contenido permite verificar integridad entre momentos de comparación; la trazabilidad documenta las transferencias y el manejo.

### Ejemplo de registro

| Campo | Ejemplo sintético |
|---|---|
| Evidencia | `EVD-2026-015-03` |
| Origen | Exportación de eventos Security de `WIN-07` |
| Adquirida | `2026-11-11T18:20:00Z` |
| Responsable | Analista autorizado A |
| Herramienta | Exportación aprobada del visor de eventos |
| Archivo | `security-win07-20261111.evtx` |
| SHA-256 | Guardado en manifiesto de evidencia |
| Transferencia | A → custodio B, horario, motivo y ubicación |

### Hashes: alcance correcto

Dos archivos de distinto SHA-256 necesariamente difieren en contenido. Que coincidan aporta una garantía práctica fuerte de integridad, pero no demuestra autoría, autenticidad de origen ni imposibilidad matemática de colisión. Cambiar permisos o fechas del sistema no modifica obligatoriamente el contenido del archivo, aunque sí puede alterar metadatos.

Ejemplo en Linux sobre una **copia autorizada**:

```bash
sha256sum evidencia.evtx
sha256sum evidencia.evtx > manifiesto.sha256
sha256sum -c manifiesto.sha256
```

En PowerShell:

```powershell
Get-FileHash -Path '.\evidencia.evtx' -Algorithm SHA256 |
  Format-List Algorithm, Hash, Path
```

**Cuidado:** calcular un hash no congela el tiempo ni evita cambios futuros; proteger la evidencia requiere controles de acceso y almacenamiento. El manifiesto y el propio proceso de adquisición también deben resguardarse.

## 11. Adquisición forense y orden de volatilidad

### Qué significa adquirir

Adquirir es obtener datos conservando, en lo posible, el valor de la evidencia y documentando los cambios inevitables. Una exportación desde consola EDR puede ser suficiente para una investigación operativa, pero no equivale automáticamente a una imagen bit a bit válida para cualquier finalidad.

### Orden de volatilidad: una guía, no una regla ciega

La RAM y el estado de procesos pueden desaparecer antes que los datos de disco, pero adquirir memoria consume recursos y puede afectar un servicio. La decisión considera riesgo activo, autorización, recursos, evidencia disponible y consecuencias. Un equipo cifrando archivos no se deja ejecutando sin control simplemente para cumplir un orden teórico.

### Modalidades

**Live response:** observar y capturar datos mientras el sistema está encendido. Permite ver actividad volátil, pero toda interacción modifica algo. **Acquisition offline:** analizar almacenamiento desconectado o copias consistentes; reduce ciertos cambios, pero no conserva procesos y memoria. **Snapshots de VM:** útiles según plataforma, pero requieren entender consistencia y dependencia de almacenamiento. **Exportación remota:** EDR/SIEM/Cloud aportan velocidad, pero hay que documentar formato, filtros y limitaciones.

### Documento mínimo de adquisición

Anotar identificación del equipo, persona autorizante, hora UTC, motivo, herramienta y versión, comandos, fallas, archivos generados, ubicación de almacenamiento, hashes, advertencias y transferencias. La precisión documental importa tanto como la cantidad de artefactos.

### Cómo evitar errores habituales

No ejecutar herramientas destructivas por curiosidad; no reiniciar sin considerar pérdida de memoria; no conectar medios externos no controlados; no montar evidencia con permisos de escritura cuando puede evitarse; no modificar la configuración de logging para “ver mejor” sin registrar quién autorizó ese cambio.

## 12. Análisis forense de Windows

Windows deja artefactos repartidos entre eventos, sistema de archivos, registro, tareas, servicios, cachés y actividad de usuario. Un artefacto por sí solo rara vez reconstruye toda la historia.

### Windows Event Logs

- **4624/4625:** éxito y fallo de autenticación; revisar `LogonType`, usuario, IP y contexto.
- **4688:** creación de procesos, si la auditoría está habilitada; la línea de comando depende de configuración.
- **4672:** privilegios especiales asignados a una sesión, no un “ataque” automático.
- **1102:** limpieza del registro Security; requiere correlación con actividad administrativa.
- **7045 en System:** instalación de servicio; revisar ruta del binario y origen.
- **4698 en Security:** creación de tarea programada, si se audita.
- **Sysmon 1, 3, 11, 22:** procesos, conexiones (según configuración), creación de archivos y consultas DNS.

### Registro de Windows

Claves Run/RunOnce, información de servicios, perfiles y otras configuraciones pueden ayudar a identificar persistencia o contexto. La presencia de una entrada no asegura ejecución efectiva, y su ausencia no demuestra que el mecanismo no se usó.

### Prefetch, Amcache, Shimcache

Estos artefactos pueden aportar indicios de ejecución o presencia de programas, pero su semántica exacta depende de versión de Windows, configuración y tipo de artefacto. No hay que convertir cualquier marca temporal en “hora exacta de ejecución” sin validación.

### MFT, USN Journal y LNK

La **MFT** reúne información de archivos NTFS; el **USN Journal** puede conservar cambios; accesos directos `.lnk` y Jump Lists aportan contexto de interacción. Son fuentes complementarias con retención y limitaciones propias. Una eliminación puede dejar rastros, pero no está garantizado que todavía existan.

### PowerShell y WMI

Registros de PowerShell como 4104 pueden contener información sobre contenido de scripts cuando la política correspondiente está habilitada. WMI puede ser administración normal o persistencia. Lo relevante es unir **qué se ejecutó, quién, desde dónde, con qué finalidad aparente y qué sucedió después**.

### Herramientas de referencia

Event Viewer, Get-WinEvent, Sysmon, Velociraptor, KAPE y suites forenses pueden formar parte de un flujo autorizado. Cada herramienta tiene alcance, prerequisitos y posibles efectos sobre el sistema; registrar versión y método. No hace falta instalar toda la lista para entender los artefactos.

## 13. Análisis forense de Linux

Linux no tiene una sola ruta universal de logs. La distribución, `systemd`, configuración de `rsyslog`/`syslog-ng`, auditd y políticas de rotación cambian lo que está disponible.

### Journal y logs tradicionales

`journalctl` permite consultar por arranque, servicio, prioridad, fecha y salida JSON. `/var/log/auth.log` o `/var/log/secure` pueden contener autenticación según distribución. No asumir que existen ambos.

```bash
# Consultas de lectura en un equipo propio o autorizado
journalctl --list-boots
journalctl -u ssh --since '2026-11-11 10:00:00 UTC' --until '2026-11-11 11:00:00 UTC'
journalctl -p warning --since '1 hour ago'
journalctl -o json --since '1 hour ago' | head -n 5
```

### Autenticación y escalamiento

Investigar `sshd`, PAM, `sudo`, cambios de usuarios y grupos, claves SSH autorizadas y procesos asociados a sesiones. Un fallo de contraseña no prueba un ataque; distintos usuarios desde un mismo origen, éxito posterior y actividad privilegiada pueden elevar prioridad.

### Persistencia y tareas

Revisar unidades systemd, timers, cron, archivos de inicio y claves autorizadas; distinguir configuración esperada de cambios recientes. Una unidad nueva no es automáticamente malware, pero su `ExecStart`, propietario, firma de paquete y hora de creación pueden aportar contexto.

### Auditoría

`auditd` puede registrar llamadas y accesos seleccionados según reglas. `ausearch` y `aureport` permiten consultar lo disponible. Sin reglas adecuadas no se obtiene un historial perfecto; además la auditoría puede tener pérdidas si el sistema está bajo presión.

### Contenedores

Un proceso observado desde el host puede pertenecer a un contenedor. Antes de atribuir actividad hay que entender namespaces, runtime, imagen, volumen, identidad y registros del orquestador. La ausencia de un archivo dentro del contenedor no descarta cambios en un volumen persistente.

## 14. Memoria y procesos

La memoria contiene estado que puede no quedar en disco: procesos activos, conexiones, regiones de memoria, módulos cargados, estructuras de sistema y otros datos útiles. También puede contener secretos y datos privados, por lo que la adquisición requiere autorización y resguardo.

### Por qué sirve

Un proceso que ya terminó puede haber dejado pocos rastros de disco. Una muestra de memoria tomada mientras estaba activo puede permitir examinar relaciones de procesos y módulos, aunque ninguna captura conserva absolutamente todo el pasado.

### Volatility 3 y análisis responsable

Volatility 3 es un framework de análisis de memoria. Los plugins disponibles y requisitos dependen de sistema operativo, versión y símbolos. No hay que presentar una salida de plugin como confirmación de malware sin interpretar contexto, integridad de la imagen y limitaciones.

```text
Proceso padre: explorer.exe
  └─ programa_descargado.exe
       └─ powershell.exe
            └─ conexión externa observada por EDR
```

Este árbol **sugiere** una secuencia de ejecución, pero no prueba que el PowerShell haya iniciado la conexión si la fuente no enlaza ambos eventos por identificador de proceso o evidencia similar. PID puede reutilizarse; usar tiempos y GUID cuando estén disponibles.

### Indicadores que ameritan atención

Procesos con rutas inusuales, relaciones padre-hijo inesperadas, conexiones extrañas, módulos anómalos, comportamiento de inyección detectado por sensores, persistencia asociada. Cada uno necesita corroboración. Nombres como `svchost.exe` o `powershell.exe` son comunes y no equivalen a malicia.

## 15. Forense de red y DNS

Red aporta otra perspectiva: un endpoint puede borrar archivos, pero un firewall, proxy o sensor puede conservar una conexión. La ausencia de paquetes no significa que no hubo comunicación: depende de dónde y cuándo se capturó.

### Fuentes habituales

PCAP, NetFlow/IPFIX, firewall, proxy, DNS resolver, TLS metadata, IDS/IPS, VPN, balanceadores y registros de aplicaciones. Una conexión representa comunicación, no necesariamente transferencia de información sensible.

### Reconstrucción

Relacionar IP privada, puerto origen, NAT, IP destino, dominio, proceso cuando exista, identidad y ventana temporal. En redes con NAT, IP pública sin puerto y tiempo puede corresponder a varias personas.

### DNS

DGA, túneles DNS y consultas inusuales requieren comparar longitud, frecuencia, subdominios, contexto y comportamiento de resolutores. Un dominio nuevo no es automáticamente malicioso y un dominio conocido puede haber sido comprometido.

### Capturas y TLS

TLS protege contenido; la metadata puede revelar destino, duración, volumen y otros elementos, pero no siempre la URL completa ni el contenido. No inventar lo que no se ve. Wireshark y Zeek sirven para analizar tráfico disponible y autorizado, sin necesidad de interceptar comunicaciones ajenas.

### Caso de dos equipos detrás de NAT

Un firewall registra una conexión desde `203.0.113.8:54001` y otra desde `203.0.113.8:54002`. El NAT asigna la primera a `10.20.1.14:49910` y la segunda a `10.20.1.15:49912`. Si una alerta externa solo informa la IP pública, no podemos atribuirla al primer host sin el puerto y la hora precisos. **Conclusión:** ampliar búsqueda por traducción y sesión antes de identificar un equipo.

## 16. Correo, navegador y descargas

El phishing no termina cuando alguien hace clic. Es posible que la URL se haya bloqueado, que se haya descargado un archivo pero nunca ejecutado, o que una página haya robado credenciales sin instalar nada. Cada variante deja señales diferentes.

### Correo

Analizar remitente real, `From`, `Return-Path`, cadena `Received`, URL, adjuntos, autenticaciones SPF/DKIM/DMARC y campañas relacionadas. Un resultado “pass” de SPF o DKIM no garantiza que el mensaje sea benigno; indica un aspecto de autenticación del dominio o mensaje.

### Navegador

Descargas, cachés, historial, cookies, extensiones, redirecciones y artefactos de sistema pueden aportar contexto. No todos los navegadores conservan lo mismo, y algunas configuraciones eliminan datos.

### Investigación resuelta

Un usuario recibe un falso aviso de envío. El gateway registra la entrega a las 11:02; proxy marca visita al enlace a las 11:04; EDR registra archivo descargado a las 11:05, pero **no observa ejecución** y el archivo fue bloqueado al escribirlo. No hay señales de sesión anómala posteriores durante la ventana examinada.

**Conclusión:** intento de phishing con descarga bloqueada; no hay evidencia de ejecución en las fuentes disponibles. No corresponde afirmar “equipo infectado”. Se conserva el correo y se revisa si otros destinatarios recibieron el mismo mensaje.

## 17. Identidades, Active Directory y nube

Las identidades suelen ser la pieza que conecta sistemas. Una credencial válida puede permitir acceso sin malware visible en el endpoint. Por eso el alcance no se limita al equipo donde comenzó la alerta.

### Qué revisar

Inicios de sesión, métodos de MFA, nuevas inscripciones de autenticadores, cambios de contraseña, restablecimientos, altas a grupos, cuentas de servicio, consentimientos OAuth, tokens, sesiones, dispositivos y acciones administrativas.

### Active Directory

Eventos de autenticación y cambios de grupos ayudan a reconstruir uso de privilegios. Kerberos y NTLM tienen registros y flujos distintos. Un 4769 o un 4776 aislado no es sinónimo de robo de credenciales: observar patrones, cuentas, servicio, origen y contexto.

### Nube y SaaS

Microsoft Entra ID y AWS CloudTrail, entre otros, pueden aportar actividades de identidad y cambios de configuración. Las tablas, nombres de campos, licencias y retención dependen del producto y la configuración. Una búsqueda vacía en una tabla no prueba falta de actividad.

### Sesiones activas

Cambiar una contraseña no siempre invalida tokens ya emitidos. Los procedimientos de recuperación de identidad pueden requerir revocar sesiones, investigar registros de autenticación, revisar MFA y restaurar confianza según documentación del proveedor.

### Escenario resuelto

Una cuenta inicia sesión desde una localización improbable según señales de riesgo, crea una credencial de aplicación y accede a datos a través de API. El usuario reconoce un desafío MFA inesperado. La combinación amerita **respuesta urgente sobre identidad**. No basta con bloquear la IP: se priorizan revocación de sesiones y credenciales, revisión de aplicaciones y alcance de acceso, con autorizaciones correspondientes.

## 18. Ransomware y recuperación

Ransomware puede implicar cifrado, robo de información, interrupción operativa y extorsión. No todos los incidentes siguen la misma secuencia ni todas las variantes cifran archivos. El foco defensivo es limitar daño, preservar información y recuperar con confianza.

### Primeras decisiones

Activar coordinación de crisis, confirmar indicios, evaluar propagación, sistemas críticos, accesos privilegiados, respaldos y canales de comunicación. Las medidas de aislamiento deben estar autorizadas y considerar riesgos de infraestructura industrial, salud u otros servicios críticos.

### ¿Apagar o aislar?

No hay respuesta universal. Desconectar puede limitar propagación, pero puede destruir evidencia volátil o afectar continuidad. Un equipo que cifra activamente puede requerir una decisión inmediata. El equipo de respuesta valora cuál acción reduce mejor el impacto global y la documenta.

### Backups

Que exista un backup no garantiza recuperación. Verificar integridad, punto temporal anterior al compromiso, credenciales y repositorios de copia, dependencias y pruebas de restauración. Restaurar desde un respaldo contaminado o a una red todavía comprometida puede reproducir el problema.

### Respuesta a supuesta exfiltración

La nota de extorsión no prueba por sí sola que se extrajeron datos. Investigar transferencias, accesos a repositorios, preparación de archivos, registros de proveedores y límites de visibilidad. La comunicación externa debe coordinarse con responsables legales, dirección y especialistas.

### Evitar una falsa “recuperación exitosa”

Un servicio puede volver a abrir y seguir comprometido. Se necesitan criterios de aceptación: identidades seguras, artefactos de persistencia eliminados o sistema reconstruido, registros funcionando, backups confiables, monitoreo reforzado y aprobación del dueño del negocio.

## 19. Contención y toma de decisiones

Contener significa limitar actividad y alcance, no resolver el incidente completo. Se pueden aplicar medidas sobre cuentas, sesiones, red, aplicaciones, endpoints, llaves o servicios. Cada acción tiene una reversibilidad, un impacto y una evidencia potencialmente afectada.

### Contención corta y larga

**Corto plazo:** reducir daño inmediato. **Largo plazo:** sostener operación segura mientras se prepara erradicación y recuperación. No siempre se necesitan ambas como fases separadas, pero distinguir el objetivo ayuda a planificar.

### Matriz de ejemplo

| Medida | Beneficio esperado | Riesgo o costo | Verificación |
|---|---|---|---|
| Aislar endpoint por EDR | Cortar comunicaciones sospechosas | Interrumpe tareas y puede alterar estado | Confirmar estado y canal de gestión |
| Revocar sesiones | Limitar uso de tokens | Cortar sesiones legítimas | Revisar nuevas autenticaciones |
| Bloquear dominio | Reducir contacto con destino | Afectar servicios legítimos o variar infraestructura | Observar bloqueo y nuevos destinos |
| Deshabilitar cuenta | Impedir nuevos accesos | Romper tareas y servicios | Confirmar impacto y tokens activos |
| Desconectar segmento | Cortar propagación | Interrumpir producción | Validar dependencia y alcance |

Las medidas deben ejecutarse por quienes estén habilitados; el analista documenta propuesta, aprobación, hora, alcance y resultado. “EDR indica aislamiento solicitado” no equivale a “host aislado con éxito” hasta verificar el estado.

### Escenario

Dos endpoints muestran actividad similar y el servidor de archivos registra renombrados masivos. Se propone aislamiento rápido de los endpoints y restricciones de escritura sobre compartidos, con equipos responsables. En paralelo se preservan registros del servidor. El objetivo es reducir daños, no atribuir de inmediato el incidente a un grupo criminal.

## 20. Erradicación sin perder el control del caso

Erradicar es quitar presencia y condiciones que permiten persistencia o acceso no autorizado. En ocasiones es más seguro **reconstruir desde una base confiable** que intentar limpiar manualmente cada componente.

### Antes de declarar erradicación

- Identificar vector inicial con nivel de confianza explícito.
- Revisar mecanismos de persistencia conocidos y rutas de acceso.
- Invalidar credenciales y tokens afectados cuando corresponda.
- Corregir vulnerabilidades, configuraciones o permisos explotados.
- Verificar que los cambios no rompan sistemas dependientes.
- Confirmar que se conservó evidencia relevante antes de modificaciones irreversibles.

### Ejemplo: servicio no autorizado

En un host aparece un servicio nuevo cuyo binario está fuera de las rutas habituales. Su creación coincide con un inicio de sesión administrativo desde origen no esperado. El equipo preserva servicio, configuración, binario y eventos; luego, según plan aprobado, reconstruye el host desde imagen confiable y rota credenciales afectadas. **La eliminación del servicio por sí sola no habría demostrado que el acceso inicial se cerró.**

### Validación

Comparar inventario esperado, configuración base, telemetría nueva y comportamiento de autenticación. La ausencia de nuevas alertas puede ser buena señal, pero es débil si los sensores están deshabilitados o si la ventana es demasiado corta.

## 21. Recuperación y monitoreo reforzado

Recuperar no es “encender todo de nuevo”. Es devolver servicios a un estado aceptable con riesgos conocidos, controles funcionando y responsables que confirmen que la operación realmente sirve.

### Orden de restauración

Depende de dependencias. Un ERP puede necesitar DNS, identidad, base de datos y almacenamiento antes de la aplicación. Restaurar una pieza sin pensar en el conjunto puede generar fallas o exponer sistemas.

### Criterios de retorno

- Imagen o sistema reconstruido desde fuente confiable.
- Parches y configuración de seguridad aplicados.
- Identidades, secretos y sesiones afectadas revisados.
- Registro de eventos y alertas funcionando.
- Pruebas de negocio realizadas por responsables.
- Procedimiento de rollback preparado.
- Monitoreo reforzado con ventanas y responsables claros.

### Caso breve

Tras aislar y reconstruir un endpoint, el usuario puede iniciar sesión y acceder a correo. Eso confirma funcionalidad básica, no recuperación integral. El equipo también necesita validar que no reaparezcan tareas sospechosas, que EDR reporta, que los permisos son correctos y que otras identidades vinculadas no mantienen sesiones comprometidas.

## 22. Comunicación y coordinación

En una investigación compleja, los errores de comunicación pueden ser tan caros como los técnicos. “Todo está resuelto” enviado antes de validar recuperación puede llevar a habilitar servicios demasiado pronto.

### Audiencias diferentes

**Técnicos:** necesitan timestamps, hosts, consultas, rutas, indicadores y limitaciones. **Responsables de negocio:** necesitan impacto, servicios afectados, riesgo y decisiones pendientes. **Legal / privacidad:** necesita hechos documentados, alcance de datos y criterios de notificación. **Usuarios:** necesitan instrucciones claras y confirmadas, sin especulación.

### Actualización útil

> Estado 14:30 UTC. Se confirmó actividad no autorizada en dos endpoints y se investiga un tercer equipo. Se verificó aislamiento de los dos primeros. El servicio de archivos continúa disponible con restricciones temporales. No se confirmó exfiltración con las fuentes revisadas hasta ahora. Próxima decisión: aprobar reconstrucción y validar alcance de credenciales.

La palabra **confirmó** está reservada para lo respaldado. Si algo es probable, se indica como tal. Definir horario y canal de próximos reportes evita que distintas personas publiquen interpretaciones incompatibles.

### Marco legal

Las obligaciones cambian por jurisdicción, contrato, sector y naturaleza de los datos. No asumir plazos universales para denuncias o notificaciones. Involucrar especialistas jurídicos y de privacidad cuando corresponda; esta guía no es asesoramiento legal.

## 23. Documentación y reportes

Un informe bueno permite reconstruir decisiones sin depender de memoria o de una conversación de chat. Tiene que quedar claro qué vio cada analista, qué herramienta usó, qué limitaciones encontró y quién autorizó los cambios.

### Informe ejecutivo

Debe responder: qué ocurrió, qué se sabe, qué sistemas estuvieron afectados, impacto observado, acciones confirmadas, estado actual y riesgos pendientes. Lo técnico detallado puede quedar en un anexo.

### Informe técnico

Incluye fuentes, alcance, cronología UTC, evidencia preservada, hipótesis contrastadas, indicadores contextualizados, cambios aplicados, validaciones y limitaciones. No esconder errores de recolección: explicar qué dato faltó y qué efecto tiene en la conclusión.

### Ejemplo de conclusión bien redactada

“Entre las 12:14 y las 12:19 UTC se observó ejecución de un archivo descargado, creación de una tarea programada y conexión saliente posterior desde `WIN-07`. La secuencia es consistente con persistencia no autorizada. Se verificó aislamiento por EDR a las 12:26 UTC. No se estableció con la telemetría disponible si hubo acceso a datos sensibles; se recomienda continuar análisis de identidad y tráfico retenido”.

### Conclusión incorrecta

“El equipo fue hackeado y robó información porque PowerShell contactó una IP rara”. Esta frase mezcla interpretación excesiva, atribución sin fundamento y exfiltración no probada.

### Evidencia de acciones

No escribir “cuenta bloqueada” si solo se envió una solicitud. Registrar: solicitud, aprobación, ejecución y validación, con tiempos y responsables. El cierre documental no reemplaza el monitoreo posterior.

## 24. Métricas y lecciones aprendidas

Las métricas ayudan a mejorar, pero también pueden generar incentivos malos si se usan sin contexto. Un equipo que cierra tickets rápido sin investigar no necesariamente responde mejor.

### Indicadores

- **MTTD:** tiempo promedio de detección, según definición y puntos de medición de la organización.
- **MTTA:** tiempo promedio hasta primera atención o reconocimiento.
- **MTTC:** tiempo hasta contención, si se define consistentemente.
- **MTTR:** término ambiguo; especificar si significa respuesta, recuperación, reparación o resolución.
- **Tiempo de permanencia:** período estimado de actividad antes de detección.
- **Cobertura de telemetría:** sistemas reportando frente a sistemas esperados.
- **Reapertura:** casos cerrados que volvieron por fallo de corrección.

### Cálculo resuelto

Tres incidentes se detectaron 20, 50 y 110 minutos después del primer evento conocido. `MTTD = (20 + 50 + 110) / 3 = 60 minutos`. El promedio oculta dispersión: conviene acompañarlo con mediana, percentiles y contexto. Si el primer evento conocido no es el inicio real, la medida también tiene incertidumbre.

### Lecciones aprendidas

Una reunión posterior busca corregir sistemas y procesos, no encontrar culpables. ¿Qué evidencia faltó? ¿Qué decisión demoró porque no había un contacto claro? ¿Qué alerta se disparó tarde? ¿La comunicación confundió? ¿Se restauró desde un backup realmente confiable? Convertir respuestas en responsables, fechas y mejoras verificables.

## 25. Cómo aplicar IR y DFIR en el día a día

Esta sección transforma la teoría en hábitos de trabajo. No significa ejecutar adquisiciones forenses todos los días: significa prepararse para no improvisar cuando llegue una situación real.

### Antes del turno

Verificar estado de herramientas, acceso a documentación, contacto de escalamiento, incidentes abiertos, ventanas de mantenimiento, cambios relevantes y salud de la telemetría. Revisar si el entorno tiene alertas críticas no resueltas; una alerta nueva puede ser parte de un incidente existente.

### Durante el turno

Cuando aparece una señal, registrar el dato original y construir un resumen neutral. Definir ventana horaria UTC, fuentes y relaciones. Priorizar activos críticos, amenazas activas y decisiones que podrían vencer. No copiar indicadores sensibles a documentos públicos.

### Si sospecho un incidente real

1. Confirmo el canal de coordinación y quién dirige la respuesta.
2. Separo hechos, hipótesis y tareas pendientes.
3. Identifico evidencia que puede desaparecer y consulto con responsables su adquisición.
4. Evalúo impacto de medidas de contención y registro su aprobación.
5. Mantengo una cronología única y verificable.
6. Verifico resultados de acciones ejecutadas, no solo solicitudes.
7. Preparo resumen de estado para técnicos y responsables.
8. Evito cerrar mientras haya riesgos críticos o validaciones pendientes.

### Al terminar el turno

Dejar estado de cada host y cuenta, cambios confirmados, responsables, ventanas en observación, evidencia almacenada, consultas importantes, decisiones pendientes y horarios de próxima actualización. Un analista que entra sin contexto puede repetir acciones, perder tiempo o modificar evidencia.

### Actividades semanales de mejora

Revisar casos complejos, evaluar calidad de tickets, medir puntos ciegos, ensayar recuperación, actualizar contactos, identificar detecciones ruidosas y validar procedimientos con simulaciones controladas. Esta práctica acerca más a la realidad laboral que memorizar comandos aislados.

### Qué practicar para entrevistas

Explicar un incidente de principio a fin, justificar por qué un evento no era suficiente, contar cómo priorizaste dos alertas, diferenciar aislamiento solicitado y confirmado, explicar qué preservás antes de reiniciar, describir límites de un hash y presentar una conclusión sin inventar evidencia.

## 26. Herramientas y comandos de referencia

Los siguientes ejemplos son **de lectura o análisis local**. Su disponibilidad depende de permisos, distribución, configuración de auditoría y producto. No se ejecutaron en equipos reales para esta guía.

### Windows: eventos por ventana

```powershell
$desde = (Get-Date).AddHours(-2)
Get-WinEvent -FilterHashtable @{
    LogName = 'Security'
    Id = 4624, 4625
    StartTime = $desde
} | Select-Object TimeCreated, Id, MachineName, Message -First 100
```

Se obtiene un muestreo de autenticaciones recientes. El mensaje es práctico para leer; para análisis automatizado conviene extraer propiedades estructuradas del XML de cada evento.

### Windows: procesos y servicios

```powershell
Get-CimInstance Win32_Process |
  Select-Object ProcessId, ParentProcessId, Name, CommandLine

Get-CimInstance Win32_Service |
  Select-Object Name, State, StartMode, PathName
```

Estas consultas muestran **estado actual**, no una historia completa. No sirven para probar que un proceso ya terminado nunca existió.

### Windows: hashes

```powershell
Get-FileHash -Path '.\muestra_educativa.bin' -Algorithm SHA256
```

Usar una copia, no modificar un archivo original bajo custodia.

### Linux: eventos del journal

```bash
journalctl --since '2026-11-11 10:00:00 UTC' \
  --until '2026-11-11 12:00:00 UTC' -o short-iso

journalctl -u ssh --since '24 hours ago'
ss -tupn
ps -eo pid,ppid,user,etime,args
```

`ss` y `ps` muestran una foto del sistema en ese momento; pueden requerir privilegios para algunos detalles.

### Linux: archivos, servicios y hashes

```bash
systemctl list-unit-files --type=service
systemctl list-timers --all
find /etc/systemd/system -maxdepth 2 -type f -printf '%TY-%Tm-%Td %TH:%TM %p\n'
sha256sum copia_autorizada.bin
```

Las marcas temporales dependen de metadatos y modificaciones; no usar como prueba única de autoría.

### KQL: fallos de autenticación, ejemplo de esquema SecurityEvent

```kql
SecurityEvent
| where TimeGenerated >= ago(2h)
| where EventID == 4625
| summarize Intentos = count(), Cuentas = dcount(TargetUserName)
    by IpAddress, bin(TimeGenerated, 15m)
| where Intentos >= 10 and Cuentas >= 5
| order by Intentos desc
```

Esta consulta necesita campos presentes en la tabla. No toda instalación de Sentinel recibe eventos Windows en `SecurityEvent`. El criterio detecta diversidad de cuentas en ventanas fijas, no necesariamente toda variante de password spraying.

### SPL: exploración de fallos (esquema dependiente de ingesta)

```spl
index=windows EventCode=4625 earliest=-2h
| bin _time span=15m
| stats count as intentos dc(user) as cuentas by src_ip, _time
| where intentos>=10 AND cuentas>=5
| sort - intentos
```

`EventCode`, `user` y `src_ip` dependen de cómo se hayan parseado los eventos. Primero conviene inspeccionar datos reales y luego adaptar la búsqueda.

### Herramientas a conocer

**Velociraptor** (recolección y hunting en endpoints), **KAPE** (adquisición de artefactos Windows), **Volatility 3** (análisis de memoria), **Autopsy / Sleuth Kit** (forense de disco), **Wireshark / Zeek** (red), **Timesketch** (líneas de tiempo), **Plaso/log2timeline** (procesamiento de eventos), **Sysmon y Windows Event Logs** (telemetría), **Wazuh, Splunk y Sentinel** (correlación). Ninguna herramienta es obligatoria ni garantiza una investigación correcta; cada una demanda entender sus fuentes y limitaciones.

## 27. Casos de investigación resueltos

Los casos siguientes son **sintéticos** y no representan incidentes reales. Cada uno plantea una situación distinta, muestra una conclusión proporcionada a la evidencia y una decisión defensiva. No hay una ficha genérica para completar después de cada caso: la idea es entrenar criterio técnico.

### Caso 01 — Phishing con ejecución y persistencia

**Evidencia disponible.** Correo 09:00, clic 09:02, archivo 09:03, ejecución 09:04, tarea programada 09:05, conexión 09:06.

**Análisis y resultado.** La secuencia respalda ejecución vinculada al correo y persistencia probable; no confirma robo de datos.

**Decisión operativa.** Preservar correo, artefactos de endpoint y eventos; evaluar aislamiento autorizado, alcance en destinatarios y otras tareas similares.

La conclusión se limita a lo que las fuentes permiten afirmar y no presupone que todos los sistemas registraron el período completo.

### Caso 02 — Password spraying seguido de sesión exitosa

**Evidencia disponible.** IP 198.51.100.21 falla contra 17 cuentas en 12 min; a las 10:14 logra acceso a una; aparece alta de MFA desconocida.

**Análisis y resultado.** El patrón y el cambio de MFA aumentan significativamente la sospecha de compromiso de identidad.

**Decisión operativa.** Escalar a IAM; verificar legitimidad con usuario, sesiones, métodos MFA, aplicaciones y accesos; revocación autorizada.

La conclusión se limita a lo que las fuentes permiten afirmar y no presupone que todos los sistemas registraron el período completo.

### Caso 03 — Ransomware en carpeta compartida

**Evidencia disponible.** Servidor registra renombrados masivos; dos endpoints realizan escrituras y un usuario informa notas de rescate.

**Análisis y resultado.** Hay indicios consistentes de cifrado en curso; el origen exacto todavía está en investigación.

**Decisión operativa.** Activar incidente crítico; revisar aislamiento y acceso de escritura; respaldos, preservación y dependencias.

La conclusión se limita a lo que las fuentes permiten afirmar y no presupone que todos los sistemas registraron el período completo.

### Caso 04 — Servicio nuevo en servidor Windows

**Evidencia disponible.** Evento de creación de servicio, ejecutable en ruta temporal y sesión administrativa previa no habitual.

**Análisis y resultado.** El conjunto es sospechoso; la mera creación de un servicio no demuestra malware sin examinar binario y autorización.

**Decisión operativa.** Preservar configuración, binario y logs; validar cambio con responsables y revisar acceso administrativo.

La conclusión se limita a lo que las fuentes permiten afirmar y no presupone que todos los sistemas registraron el período completo.

### Caso 05 — Acceso desde VPN legítima pero ubicación anómala

**Evidencia disponible.** Alerta marca cambio geográfico; registro VPN confirma salida corporativa en esa región, usuario y dispositivo coinciden.

**Análisis y resultado.** La ubicación anómala queda explicada por VPN conocida; no hay indicios adicionales de secuestro de sesión.

**Decisión operativa.** Cerrar como actividad explicada, con evidencias y controles revisados.

La conclusión se limita a lo que las fuentes permiten afirmar y no presupone que todos los sistemas registraron el período completo.

### Caso 06 — Pérdida de telemetría EDR

**Evidencia disponible.** EDR deja de recibir host durante mantenimiento aprobado; sistema vuelve a reportar después.

**Análisis y resultado.** La interrupción coincide con cambio autorizado; no prueba evasión maliciosa.

**Decisión operativa.** Documentar ventana sin visibilidad y validar que la cobertura quedó restablecida.

La conclusión se limita a lo que las fuentes permiten afirmar y no presupone que todos los sistemas registraron el período completo.

### Caso 07 — DNS con dominios aparentemente aleatorios

**Evidencia disponible.** Cien subdominios distintos hacia dominio de telemetría de una aplicación; propietario confirma instalación y patrón.

**Análisis y resultado.** La forma de los nombres se parece a DGA, pero el contexto muestra generación legítima.

**Decisión operativa.** Ajustar la detección sin excepciones excesivamente amplias y registrar criterio.

La conclusión se limita a lo que las fuentes permiten afirmar y no presupone que todos los sistemas registraron el período completo.

### Caso 08 — Supuesto movimiento lateral vía RDP

**Evidencia disponible.** Dos accesos tipo 10 entre hosts, cambio de turno de soporte y ticket de mantenimiento aprobado.

**Análisis y resultado.** Los accesos coinciden con soporte autorizado; no hay evidencia independiente de desplazamiento adversario.

**Decisión operativa.** Conservar correlación, usuario, ticket y origen; mantener monitoreo normal.

La conclusión se limita a lo que las fuentes permiten afirmar y no presupone que todos los sistemas registraron el período completo.

### Caso 09 — Exfiltración sospechada por volumen

**Evidencia disponible.** Proxy observa 8 GB salientes hacia dominio de backup corporativo luego de tarea planificada.

**Análisis y resultado.** Volumen alto no equivale a robo; la tarea documentada explica transferencia.

**Decisión operativa.** Verificar titularidad del destino, programación, archivo y aprobación antes de cerrar.

La conclusión se limita a lo que las fuentes permiten afirmar y no presupone que todos los sistemas registraron el período completo.

### Caso 10 — Cambio OAuth no autorizado

**Evidencia disponible.** Una identidad crea consentimiento de aplicación con permisos amplios tras autenticaciones extrañas.

**Análisis y resultado.** Hay riesgo de acceso persistente por aplicación aun si se cambia contraseña.

**Decisión operativa.** Escalar a identidad nube y revisar consentimiento, sesiones, tokens, accesos y autorizaciones.

La conclusión se limita a lo que las fuentes permiten afirmar y no presupone que todos los sistemas registraron el período completo.

### Caso 11 — Linux: clave SSH agregada

**Evidencia disponible.** Audit registra modificación en authorized_keys después de sudo inesperado y acceso remoto no habitual.

**Análisis y resultado.** Hay evidencia de cambio de acceso persistente; falta establecer si estaba aprobado.

**Decisión operativa.** Preservar copia y logs, consultar dueño del host y evaluar revocación o reconstrucción autorizada.

La conclusión se limita a lo que las fuentes permiten afirmar y no presupone que todos los sistemas registraron el período completo.

### Caso 12 — Linux: cron que ejecuta binario inusual

**Evidencia disponible.** Se crea tarea cron en ruta no estándar y luego aparece conexión externa desde el proceso hijo.

**Análisis y resultado.** La cadena es compatible con persistencia; todavía falta reputación y propósito del binario.

**Decisión operativa.** Mantener trazabilidad, capturar artefactos y verificar cambios administrativos.

La conclusión se limita a lo que las fuentes permiten afirmar y no presupone que todos los sistemas registraron el período completo.

### Caso 13 — Reutilización de PID que confunde árbol

**Evidencia disponible.** Dos eventos comparten PID 4044 pero difieren una hora y tienen GUID de proceso diferentes.

**Análisis y resultado.** No son el mismo proceso; relacionarlos solo por PID produciría una cronología falsa.

**Decisión operativa.** Usar tiempo de creación, ProcessGuid y contexto, no PID aislado.

La conclusión se limita a lo que las fuentes permiten afirmar y no presupone que todos los sistemas registraron el período completo.

### Caso 14 — Limpieza de registro Security

**Evidencia disponible.** Evento 1102 después de tarea de mantenimiento registrada; el administrador confirma procedimiento.

**Análisis y resultado.** El borrado está confirmado; la intención maliciosa no está demostrada.

**Decisión operativa.** Documentar hueco de visibilidad y validar aprobación, política y registros externos.

La conclusión se limita a lo que las fuentes permiten afirmar y no presupone que todos los sistemas registraron el período completo.

### Caso 15 — Caso NAT con atribución equivocada

**Evidencia disponible.** La misma IP pública aparece en tráfico, pero puertos y mapeos NAT asignan las conexiones a hosts distintos.

**Análisis y resultado.** No hay atribución única por IP pública; los mapeos permiten separar las sesiones.

**Decisión operativa.** Correlacionar IP pública, puerto, protocolo y hora con registros de traducción.

La conclusión se limita a lo que las fuentes permiten afirmar y no presupone que todos los sistemas registraron el período completo.

### Caso 16 — MFA fatigue sin compromiso demostrado

**Evidencia disponible.** Usuario recibe 15 solicitudes MFA y las rechaza; no se observan sesiones exitosas en las fuentes disponibles.

**Análisis y resultado.** Intento compatible con abuso de MFA; no se confirma acceso exitoso.

**Decisión operativa.** Verificar método, riesgos y otras sesiones; reforzar controles y respuesta con identidad.

La conclusión se limita a lo que las fuentes permiten afirmar y no presupone que todos los sistemas registraron el período completo.

### Caso 17 — Imagen de disco con hash distinto

**Evidencia disponible.** Hash de origen antes de exportación difiere del hash de copia; el registro muestra que el archivo fue modificado.

**Análisis y resultado.** No se puede afirmar integridad de esa copia; el análisis debe detenerse hasta aclarar la discrepancia.

**Decisión operativa.** Preservar ambos archivos, registrar incidente de custodia y repetir adquisición autorizada.

La conclusión se limita a lo que las fuentes permiten afirmar y no presupone que todos los sistemas registraron el período completo.

### Caso 18 — Memoria no adquirida tras reinicio

**Evidencia disponible.** Equipo reiniciado para restaurar servicio antes de solicitud de RAM. Los logs persistentes siguen disponibles.

**Análisis y resultado.** Los datos volátiles anteriores no pueden recuperarse de esa captura inexistente; no hay que simularlos.

**Decisión operativa.** Registrar limitación y reconstruir con fuentes retenidas, respaldos y sensores externos.

La conclusión se limita a lo que las fuentes permiten afirmar y no presupone que todos los sistemas registraron el período completo.

### Caso 19 — Compromiso de credenciales y tareas de nube

**Evidencia disponible.** Cuenta de servicio lee secretos y crea automatización inesperada; no hay cambio aprobado en inventario.

**Análisis y resultado.** La actividad no autorizada es plausible; el alcance exige revisar roles, claves y ejecuciones.

**Decisión operativa.** Coordinar con dueños cloud y IAM; revisar registros de control plane, rotación y contención.

La conclusión se limita a lo que las fuentes permiten afirmar y no presupone que todos los sistemas registraron el período completo.

### Caso 20 — Backup que restaura actividad sospechosa

**Evidencia disponible.** Se restaura una VM de copia de tres días atrás; reaparece la misma tarea persistente.

**Análisis y resultado.** El respaldo usado contenía el artefacto; la recuperación no fue confiable.

**Decisión operativa.** Aislar entorno de prueba, investigar fecha de compromiso y seleccionar punto limpio validado.

La conclusión se limita a lo que las fuentes permiten afirmar y no presupone que todos los sistemas registraron el período completo.

### Caso 21 — Correo de extorsión sin datos de exfiltración

**Evidencia disponible.** Llega mensaje con demanda de rescate; no se encuentra evidencia de transferencias en fuentes disponibles y hay retención limitada.

**Análisis y resultado.** La amenaza no prueba exfiltración; tampoco se puede descartarla por completo con registros incompletos.

**Decisión operativa.** Preservar mensaje, revisar accesos y alcance, coordinar legal y comunicación.

La conclusión se limita a lo que las fuentes permiten afirmar y no presupone que todos los sistemas registraron el período completo.

### Caso 22 — Falsa alarma de PowerShell

**Evidencia disponible.** EDR detecta ejecución codificada; tarea firmada de administración tiene aprobación y produce el patrón esperado.

**Análisis y resultado.** El comando es compatible con administración autorizada; codificación aislada no demuestra ataque.

**Decisión operativa.** Confirmar ruta, responsable, alcance y ausencia de comportamiento adicional.

La conclusión se limita a lo que las fuentes permiten afirmar y no presupone que todos los sistemas registraron el período completo.

### Caso 23 — Token persistente después del cambio de contraseña

**Evidencia disponible.** Contraseña rotada pero sesiones API siguen activas según identidad; aplicación no autorizada continúa leyendo.

**Análisis y resultado.** La rotación por sí sola fue insuficiente.

**Decisión operativa.** Coordinar revocación de sesiones/tokens, retirar consentimiento y verificar cese de accesos.

La conclusión se limita a lo que las fuentes permiten afirmar y no presupone que todos los sistemas registraron el período completo.

### Caso 24 — Forense de disco sin cadena documentada

**Evidencia disponible.** Se encuentra archivo sospechoso en imagen, pero no consta quién generó copia ni herramienta.

**Análisis y resultado.** El hallazgo puede orientar respuesta, pero su fuerza probatoria está limitada por trazabilidad deficiente.

**Decisión operativa.** Registrar limitación explícita y, si es posible, nueva adquisición controlada.

La conclusión se limita a lo que las fuentes permiten afirmar y no presupone que todos los sistemas registraron el período completo.

### Caso 25 — Entorno restaurado pero sin logs

**Evidencia disponible.** La aplicación vuelve a funcionar; el colector y EDR no envían información desde el reinicio.

**Análisis y resultado.** La funcionalidad está recuperada, pero no se puede afirmar monitoreo normal ni cierre técnico completo.

**Decisión operativa.** Restablecer fuentes, verificar señales de prueba y sostener observación reforzada.

La conclusión se limita a lo que las fuentes permiten afirmar y no presupone que todos los sistemas registraron el período completo.

## 28. Proyecto integrador

### Investigación completa: de alerta a recuperación

Un proyecto útil para demostrar conocimientos consiste en recibir un dataset sintético que combine correo, Windows, DNS, EDR, autenticación y cambios de configuración. El objetivo es reconstruir cronología, clasificar, recomendar contención, preservar evidencia, proponer erradicación y definir criterios de recuperación. **No afirmar que las acciones fueron realizadas** si el ejercicio solo las simula.

### Dataset pequeño y resuelto

```csv
time_utc,source,host,user,event,details
2026-11-11T12:00:00Z,email,MAIL01,ana,delivered,invoice-link
2026-11-11T12:02:00Z,proxy,WIN07,ana,url_visit,training.example/download
2026-11-11T12:03:10Z,edr,WIN07,ana,file_created,C:/Users/ana/Downloads/update.exe
2026-11-11T12:04:00Z,sysmon,WIN07,ana,process_create,explorer.exe -> update.exe
2026-11-11T12:04:22Z,sysmon,WIN07,ana,process_create,update.exe -> powershell.exe
2026-11-11T12:05:00Z,dns,WIN07,ana,query,control.training.example
2026-11-11T12:05:05Z,firewall,WIN07,ana,outbound,198.51.100.44:443
2026-11-11T12:06:00Z,security,WIN07,ana,scheduled_task_created,UpdaterCheck
2026-11-11T12:10:00Z,edr,WIN07,ana,isolation_confirmed,success
```

**Resolución del caso:**

1. **Primer evento conocido:** entrega de mensaje a las 12:00 UTC. No es prueba de acceso inicial por sí sola.
2. **Cadena observada:** visita, descarga, ejecución, proceso hijo, DNS y conexión saliente. La tarea programada sugiere persistencia.
3. **Alcance conocido:** un endpoint en el dataset. No hay evidencia de otros hosts ni tampoco búsqueda exhaustiva, por lo que el alcance sigue acotado a lo disponible.
4. **Contención:** el registro indica **aislamiento confirmado** a las 12:10 UTC; no asumir que las conexiones anteriores fueron bloqueadas.
5. **Evidencias prioritarias:** registros originales, archivo descargado, detalles de tarea, datos de proceso y conexiones, cuentas y sesiones, con registro de adquisición.
6. **Hipótesis principal:** ejecución no autorizada derivada del correo, con persistencia potencial y comunicación externa. Confianza moderada/alta en la secuencia; sin prueba de exfiltración.
7. **Erradicación:** a definir por IR; considerar reconstrucción confiable, revisión de tarea y credenciales, bloqueo de infraestructura si corresponde y control de vector de ingreso.
8. **Recuperación:** validar host reconstruido, permisos, sesiones, EDR, logging y uso legítimo de la aplicación antes del cierre.

### Resumen ejecutivo de ejemplo

“Se identificó actividad compatible con ejecución no autorizada en el endpoint WIN07, iniciada tras acceso a enlace recibido por correo. Se observó creación de una tarea programada y conexión externa posterior. El aislamiento por EDR figura confirmado a las 12:10 UTC. Con el dataset disponible no se puede determinar exfiltración ni compromiso de otros sistemas. Se recomienda investigar identidad y alcance, preservar evidencias y recuperar desde un estado confiable”.

### Qué incluiría en un portfolio

Una cronología UTC, diagrama de fuentes, tabla de evidencia, interpretación de cada enlace, hipótesis alternativas, decisión de respuesta, límites y propuesta de validación de recuperación. Aclarar qué fue simulado, qué consultas corriste y cuáles fueron los resultados reales de esas consultas sobre datos sintéticos.

## 29. Mapas conceptuales

### Mapa general de la Unidad 15

```mermaid
flowchart TD
    IR[Respuesta a Incidentes y DFIR]
    IR --> P[Preparación]
    IR --> D[Detección y análisis]
    IR --> F[Forense digital]
    IR --> R[Respuesta]
    IR --> M[Mejora continua]
    P --> P1[Roles y activos]
    P --> P2[Backups y playbooks]
    D --> D1[Hipótesis y alcance]
    D --> D2[Prioridad y cronología]
    F --> F1[Adquisición]
    F --> F2[Integridad y custodia]
    F --> F3[Interpretación]
    R --> R1[Contención]
    R --> R2[Erradicación]
    R --> R3[Recuperación]
    M --> M1[Lecciones y métricas]
```

### De una alerta a una decisión responsable

```mermaid
flowchart TD
    A[Se recibe una señal] --> B[Se preserva la información original]
    B --> C[Se valida contexto y alcance]
    C --> D{Amenaza activa o impacto crítico?}
    D -->|Sí| E[Coordinar contención urgente autorizada]
    D -->|No| F[Ampliar hipótesis y fuentes]
    E --> G[Verificar resultado]
    F --> H{Evidencia suficiente?}
    H -->|No| I[Registrar incertidumbre y nuevas fuentes]
    H -->|Sí| J[Clasificar y decidir]
    G --> K[Continuar investigación y recuperación]
    I --> J
    J --> K
```

### Valor de una evidencia

```mermaid
flowchart LR
    A[Fuente identificada] --> B[Adquisición documentada]
    B --> C[Hash y almacenamiento]
    C --> D[Análisis sobre copia]
    D --> E[Conclusión con límites]
    E --> F[Informe verificable]
```

### Identidad, endpoint y red

```mermaid
flowchart TB
    U[Identidad y sesión] --> X[Acción observada]
    H[Host y proceso] --> X
    N[DNS proxy firewall] --> X
    X --> T[Cronología normalizada]
    T --> I[Hipótesis contrastadas]
    I --> R[Respuesta proporcionada]
```

### Esquema mental de recuperación

```mermaid
flowchart TD
    A[Contención verificada] --> B[Eliminar acceso o persistencia]
    B --> C[Reconstruir o restaurar]
    C --> D[Probar servicio]
    D --> E[Verificar seguridad y telemetría]
    E --> F{Criterios cumplidos?}
    F -->|No| G[Corregir y volver a validar]
    G --> D
    F -->|Sí| H[Monitoreo reforzado y cierre]
```

## 30. Glosario, errores frecuentes y fuentes

### Glosario comentado

| Término | Significado práctico |
|---|---|
| IR | Respuesta coordinada para limitar y gestionar un incidente |
| DFIR | Combinación de investigación forense y respuesta a incidentes |
| CSIRT | Equipo o función de coordinación de respuesta |
| Triage | Evaluación inicial para decidir alcance, prioridad y próximos pasos |
| IOC | Indicador técnico que puede vincularse con actividad conocida |
| IOA | Indicador de comportamiento o acción potencialmente adversa |
| Artefacto | Rastro digital que puede informar sobre actividad |
| Evidencia volátil | Información que puede perderse al cambiar el estado del sistema |
| Adquisición | Obtención documentada de datos para análisis |
| Cadena de custodia | Registro de posesión, transferencias y manejo de evidencia |
| Hash | Resumen criptográfico del contenido, útil para verificaciones de integridad |
| MTTD | Promedio de tiempo hasta detectar según definición operacional |
| MTTR | Métrica ambigua si no se define el evento de inicio y final |
| Persistencia | Mecanismo que permite sostener acceso o ejecución |
| Contención | Medida para limitar actividad e impacto |
| Erradicación | Eliminación del acceso no autorizado y de condiciones asociadas |
| Recuperación | Restablecimiento seguro y validado del servicio |
| Dwell time | Período estimado de presencia antes de detectar |
| Root cause | Causa raíz propuesta; puede quedar incierta |
| Scope | Conjunto de activos, identidades y datos potencialmente afectados |

### Errores que conviene evitar

**Error 1: confundir alerta con incidente.** Una regla disparada no prueba actividad adversaria; hay que ver qué la originó.

**Error 2: afirmar que no pasó nada porque faltan logs.** Primero revisar cobertura, hora, retención y filtros.

**Error 3: aplicar una contención sin autorización.** Una acción puede tener impacto legal o productivo.

**Error 4: reiniciar por costumbre.** Puede perderse memoria y estado, además de afectar recuperación.

**Error 5: pensar que un hash prueba autoría.** Solo permite ciertas comprobaciones de integridad del contenido.

**Error 6: confiar en una IP aislada.** NAT, VPN, proxies y reasignaciones complican atribución.

**Error 7: olvidar sesiones y tokens.** Cambiar contraseña puede dejar accesos válidos.

**Error 8: restaurar desde cualquier backup.** Hay que comprobar cuándo empezó el compromiso y validar el origen.

**Error 9: confundir un ticket enviado con un control aplicado.** Verificar ejecución y resultado.

**Error 10: declarar cierre porque el usuario puede trabajar.** Recuperación también exige controles y visibilidad.

**Error 11: elegir una sola hipótesis.** Buscar evidencia que pueda refutar la explicación más cómoda.

**Error 12: convertir todo en un procedimiento idéntico.** Un incidente de identidad, una caída de telemetría y un ransomware necesitan criterios propios.

### Fuentes y documentación técnica

1. **NIST SP 800-61 Rev. 3 (2025):** [Incident Response Recommendations and Considerations for Cybersecurity Risk Management](https://csrc.nist.gov/pubs/sp/800/61/r3/final). Referencia vigente que sustituye Rev. 2.
2. **NIST SP 800-86 (2006):** [Guide to Integrating Forensic Techniques into Incident Response](https://csrc.nist.gov/pubs/sp/800/86/final). Material fundamental de forense digital operativo, no asesoramiento legal.
3. **CISA (2021):** [Federal Government Cybersecurity Incident and Vulnerability Response Playbooks](https://www.cisa.gov/resources-tools/resources/federal-government-cybersecurity-incident-and-vulnerability-response-playbooks). Procedimientos de coordinación y respuesta; adaptar a organización.
4. **NIST CSF 2.0:** [Cybersecurity Framework](https://www.nist.gov/cyberframework).
5. **MITRE ATT&CK:** [Enterprise](https://attack.mitre.org/matrices/enterprise/). Técnicas y estrategias defensivas.
6. **Microsoft Learn:** [Windows security auditing](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/advanced-security-auditing-faq) y [Microsoft Sentinel](https://learn.microsoft.com/en-us/azure/sentinel/).
7. **Sysinternals:** [Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon).
8. **Volatility Foundation:** [Volatility 3](https://volatility3.readthedocs.io/).
9. **Velociraptor:** [Documentación oficial](https://docs.velociraptor.app/).
10. **Wireshark:** [Documentación](https://www.wireshark.org/docs/).
11. **The Sleuth Kit:** [Documentación y herramientas](https://www.sleuthkit.org/).

### Cierre

La meta de esta unidad no es memorizar una lista de herramientas ni aprender a “limpiar” máquinas. Es poder explicar qué se sabe, qué no se sabe todavía, cómo se obtuvo cada dato, quién puede decidir una acción y qué condiciones deben cumplirse para recuperar un sistema con confianza. Eso es lo que conecta las unidades anteriores con una práctica profesional de respuesta a incidentes.

