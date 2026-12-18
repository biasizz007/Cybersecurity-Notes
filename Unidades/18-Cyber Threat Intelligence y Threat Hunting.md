# Unidad 18 — Cyber Threat Intelligence y Threat Hunting

Manual de referencia para Blue Team, SOC L1/L2, inteligencia de amenazas, hunting y
detección. El material utiliza casos sintéticos explícitamente identificados y episodios
históricos documentados. Las consultas son defensivas y pueden requerir adaptar el esquema de
datos al SIEM instalado.

> **Alcance:** documento de aprendizaje y referencia técnica. No contiene registros personales ni atribuciones inventadas. Las investigaciones simuladas no se presentan como experiencia profesional real.

## Cómo usar este manual
La secuencia recomendada es: comprender CTI (bloques 1–11), construir hipótesis (12–13),
buscar evidencia (14–17), convertir hallazgos en defensas (18–19) y terminar con una
investigación integradora (20). El índice permite volver a los conceptos sin recorrer todo el
texto.

Los apartados no siguen un formulario fijo: algunas ideas se desarrollan con historia, otras
con comparaciones, registros, decisiones operativas o diagramas. Cada bloque contiene un mapa
conceptual y dos casos originales resueltos. Los ejemplos están aislados de sistemas reales y
usan dominios `example.test` e IP reservadas para documentación.

## Índice general
- [Bloque 01: Fundamentos de Cyber Threat Intelligence](#bloque-01--fundamentos-de-cyber-threat-intelligence)
- [Bloque 02: Historia de la inteligencia de amenazas](#bloque-02--historia-de-la-inteligencia-de-amenazas)
- [Bloque 03: Inteligencia estratégica, táctica, operacional y técnica](#bloque-03--inteligencia-estratgica-tctica-operacional-y-tcnica)
- [Bloque 04: Ciclo de inteligencia y requisitos PIR](#bloque-04--ciclo-de-inteligencia-y-requisitos-pir)
- [Bloque 05: OSINT y evaluación de fuentes](#bloque-05--osint-y-evaluacin-de-fuentes)
- [Bloque 06: IOC, IOA, TTP y Pyramid of Pain](#bloque-06--ioc-ioa-ttp-y-pyramid-of-pain)
- [Bloque 07: MITRE ATT&CK, campañas y atribución](#bloque-07--mitre-attck-campaas-y-atribucin)
- [Bloque 08: Grupos de amenazas, motivaciones y campañas](#bloque-08--grupos-de-amenazas-motivaciones-y-campaas)
- [Bloque 09: Diamond Model y Cyber Kill Chain](#bloque-09--diamond-model-y-cyber-kill-chain)
- [Bloque 10: MISP, OpenCTI y VirusTotal](#bloque-10--misp-opencti-y-virustotal)
- [Bloque 11: STIX, TAXII y automatización de intercambio](#bloque-11--stix-taxii-y-automatizacin-de-intercambio)
- [Bloque 12: Fundamentos de Threat Hunting](#bloque-12--fundamentos-de-threat-hunting)
- [Bloque 13: Hunting basado en hipótesis](#bloque-13--hunting-basado-en-hiptesis)
- [Bloque 14: Threat Hunting con Splunk, Sentinel y Wazuh](#bloque-14--threat-hunting-con-splunk-sentinel-y-wazuh)
- [Bloque 15: Hunting en endpoints y sistemas Windows/Linux](#bloque-15--hunting-en-endpoints-y-sistemas-windowslinux)
- [Bloque 16: Hunting en redes: DNS, HTTP, proxy y beaconing](#bloque-16--hunting-en-redes-dns-http-proxy-y-beaconing)
- [Bloque 17: Hunting en nube e identidades](#bloque-17--hunting-en-nube-e-identidades)
- [Bloque 18: Conversión de hallazgos en detecciones](#bloque-18--conversin-de-hallazgos-en-detecciones)
- [Bloque 19: Métricas, calidad y reporting](#bloque-19--mtricas-calidad-y-reporting)
- [Bloque 20: Casos históricos y noticias: lectura crítica](#bloque-20--casos-histricos-y-noticias-lectura-crtica)
- [Bloque 21: Proyecto integrador de CTI y Threat Hunting](#bloque-21--proyecto-integrador-de-cti-y-threat-hunting)
- [Anexos técnicos de consulta](#anexos-técnicos-de-consulta)
- [Mapa conceptual integral](#mapa-conceptual-integral)
- [Fuentes y lecturas](#fuentes-y-lecturas)

---

## Bloque 01 — Fundamentos de Cyber Threat Intelligence

Inteligencia no es una lista de IP peligrosas. Es información evaluada para tomar una
decisión concreta: proteger un activo, ajustar una regla, reforzar una identidad o explicar a
dirección por qué cambió el riesgo.

En este bloque se trabajan inventario, decisión, inteligencia. La intención es comprender las
relaciones entre estos conceptos, reconocer sus límites y decidir con evidencia, sin
transformar una coincidencia en una afirmación automática de compromiso.

### Mapa conceptual del bloque

```mermaid
flowchart TD
    A["Fundamentos de Cyber Threat Intelligence"]
    N0["Dato información e inteligencia"]
    A --> N0
    N1["Consumidores y requisitos"]
    A --> N1
    N2["Amenaza vulnerabilidad y exposici"]
    A --> N2
    N3["Incertidumbre y confianza"]
    A --> N3
    N4["Caducidad de indicadores"]
    A --> N4
    N5["Productos de CTI"]
    A --> N5
    N0 --> D["Evaluar evidencia y tomar decisiones"]
    N5 --> D
```

### Desarrollo técnico

#### Dato, información e inteligencia

Una IP observada en un firewall es un dato. Si la unimos a un ASN, una ventana temporal y
evidencia de abuso, tenemos información contextualizada. Cuando respondemos qué acción
justifica en nuestra organización, empezamos a producir inteligencia.

Pensándolo desde el trabajo diario, dato, información e inteligencia se vuelve relevante
cuando un analista tiene que conectar inventario con decisión. El trabajo empieza con la
pregunta exacta que se intenta responder y con la identificación de los registros
disponibles. El resultado no debería depender de que un nombre de producto o un indicador
coincida de casualidad.

#### Consumidores y requisitos

Un gerente necesita impacto y opciones. Un analista SOC necesita observables, consultas y
prioridades. Un arquitecto pide controles que puedan implementarse. El mismo informe no sirve
igual para todos.

El criterio técnico cambia si faltan datos de inteligencia. Por ejemplo, un evento sin
timestamp confiable puede representar una observación aislada o una actividad repetida; una
alerta sin identificador estable de dispositivo puede unir por error equipos diferentes.
Antes de escribir una conclusión conviene comprobar procedencia, alcance y ventana temporal.

> **Nota de criterio profesional.** No alcanza con reconocer la palabra «Consumidores y requisitos». Una investigación
> defensiva exige definir qué observación lo demuestra y qué dato faltaría para
> descartarlo. Cuanto más importante sea el activo, mayor debe ser el cuidado al documentar
> incertidumbre.

#### Amenaza, vulnerabilidad y exposición

Una amenaza describe capacidad e intención; una vulnerabilidad es una debilidad explotable;
exposición habla del contexto real. Una CVE crítica en un producto que no usamos no cambia el
riesgo del mismo modo que una falla moderada en nuestro acceso remoto.

En los informes suelen aparecer decisiones como registrar, investigar, descartar o escalar.
Con amenaza, vulnerabilidad y exposición, cada decisión necesita una razón comprobable: quién
generó el dato, qué actividad representa, qué explicación benigna es plausible y cuáles son
las restricciones del entorno.

#### Incertidumbre y confianza

No se reemplaza la evidencia con adjetivos. Separar confirmado, probable y no demostrado
permite que otros revisen el razonamiento.

Pensándolo desde el trabajo diario, incertidumbre y confianza se vuelve relevante cuando un
analista tiene que conectar inventario con decisión. El trabajo empieza con la pregunta
exacta que se intenta responder y con la identificación de los registros disponibles. El
resultado no debería depender de que un nombre de producto o un indicador coincida de
casualidad.

#### Caducidad de indicadores

Una IP puede rotar en minutos, un dominio en días y una técnica seguir vigente años. La
inteligencia tiene fecha y contexto de validez.

El criterio técnico cambia si faltan datos de inteligencia. Por ejemplo, un evento sin
timestamp confiable puede representar una observación aislada o una actividad repetida; una
alerta sin identificador estable de dispositivo puede unir por error equipos diferentes.
Antes de escribir una conclusión conviene comprobar procedencia, alcance y ventana temporal.

> **Nota de criterio profesional.** No alcanza con reconocer la palabra «Caducidad de indicadores». Una investigación
> defensiva exige definir qué observación lo demuestra y qué dato faltaría para
> descartarlo. Cuanto más importante sea el activo, mayor debe ser el cuidado al documentar
> incertidumbre.

#### Productos de CTI

Boletín técnico, nota de campaña, informe de riesgo, perfil de actor, alerta urgente y
paquete de observables tienen públicos y usos distintos.

En los informes suelen aparecer decisiones como registrar, investigar, descartar o escalar.
Con productos de cti, cada decisión necesita una razón comprobable: quién generó el dato, qué
actividad representa, qué explicación benigna es plausible y cuáles son las restricciones del
entorno.

### Comparación que conviene tener clara

| Listado de observables | Inteligencia evaluada | Diferencia para la investigación |
|---|---|---|
| Foco inmediato en su propio contexto | Foco en relaciones y corroboración | Se pueden recopilar cientos de hashes y aun así no saber qué priorizar. La calidad consiste en reducir incertidumbre relevante. |
| A menudo basta para una búsqueda inicial | Necesita explicar contexto y límites | No usar una coincidencia sin identificar la fuente y la fecha |
| Puede tener buena precisión local | Puede aportar más resistencia a cambios de infraestructura | La decisión depende de visibilidad y de riesgo, no del nombre del modelo |

La diferencia entre **listado de observables** y **inteligencia evaluada** importa porque
conduce a decisiones distintas. Un buen informe conserva ambas perspectivas cuando aportan
valor y explica si una se apoya en evidencia más fuerte que la otra.

### Situaciones resueltas

#### Caso 01.1 — Correo de proveedor (simulado)

Llega un aviso con 30 dominios maliciosos vinculados a una campaña de suplantación de un
portal corporativo.

**Datos disponibles.** El equipo usa un SSO distinto; no hay visitas registradas a esos
dominios y el correo no detalla fecha de observación.

**Resolución.** Se verifica fuente y vigencia, se busca retrospectivamente y se guarda como
contexto de baja prioridad; no se bloquean dominios sin resolver el impacto de falsos
positivos.

| Elemento | Valor del caso | Interpretación |
|---|---|---|
| Señal inicial | Correo de proveedor | Punto de partida; no es una conclusión |
| Contraste disponible | El equipo usa un SSO distinto; no hay visitas registradas a esos dominios y el correo no detalla fecha de | Permite apoyar o debilitar la hipótesis |
| Decisión | Se verifica fuente y vigencia, se busca retrospectivamente y se guarda como contexto de baja prioridad; no se  | Acción proporcionada a la evidencia |

#### Caso 01.2 — Priorizar un activo expuesto (simulado)

Un boletín describe explotación activa de un gateway VPN presente en la empresa.

**Datos disponibles.** Inventario confirma versión vulnerable expuesta, logs muestran
peticiones anómalas durante la ventana y no hay evidencia de parche aplicado.

**Resolución.** Se eleva inmediatamente a gestión de vulnerabilidades e IR para validar
alcance y mitigación; el interés proviene de la coincidencia entre amenaza y exposición
propia.

---

## Bloque 02 — Historia de la inteligencia de amenazas

La CTI moderna combina tradiciones de inteligencia, respuesta a incidentes, intercambio entre
operadores y análisis de campañas. Su historia explica por qué compartir un hash ya no
alcanza.

En este bloque se trabajan firmas, historia, coordinación. La intención es comprender las
relaciones entre estos conceptos, reconocer sus límites y decidir con evidencia, sin
transformar una coincidencia en una afirmación automática de compromiso.

### Mapa conceptual del bloque

```mermaid
flowchart TD
    A["Historia de la inteligencia de amenazas"]
    N0["Equipos CERT y coordinación"]
    A --> N0
    N1["Del antivirus al análisis de camp"]
    A --> N1
    N2["Auge de las APT"]
    A --> N2
    N3["Estandarización del intercambio"]
    A --> N3
    N4["Inteligencia aplicada a detección"]
    A --> N4
    N5["Cambios de los modelos"]
    A --> N5
    N0 --> D["Evaluar evidencia y tomar decisiones"]
    N5 --> D
```

### Desarrollo técnico

#### Equipos CERT y coordinación

La coordinación de incidentes entre organizaciones abrió la necesidad de compartir evidencias
y recomendaciones sin divulgar datos sensibles.

Pensándolo desde el trabajo diario, equipos cert y coordinación se vuelve relevante cuando un
analista tiene que conectar firmas con historia. El trabajo empieza con la pregunta exacta
que se intenta responder y con la identificación de los registros disponibles. El resultado
no debería depender de que un nombre de producto o un indicador coincida de casualidad.

#### Del antivirus al análisis de campañas

Las firmas de archivos sirvieron para familias concretas; el crecimiento de infraestructuras
mutables obligó a estudiar comportamientos e identidades.

El criterio técnico cambia si faltan datos de coordinación. Por ejemplo, un evento sin
timestamp confiable puede representar una observación aislada o una actividad repetida; una
alerta sin identificador estable de dispositivo puede unir por error equipos diferentes.
Antes de escribir una conclusión conviene comprobar procedencia, alcance y ventana temporal.

> **Nota de criterio profesional.** No alcanza con reconocer la palabra «Del antivirus al análisis de campañas». Una
> investigación defensiva exige definir qué observación lo demuestra y qué dato faltaría
> para descartarlo. Cuanto más importante sea el activo, mayor debe ser el cuidado al
> documentar incertidumbre.

#### Auge de las APT

Los reportes sobre operaciones prolongadas hicieron más importante reconstruir objetivos,
persistencia, acceso y operaciones de espionaje.

En los informes suelen aparecer decisiones como registrar, investigar, descartar o escalar.
Con auge de las apt, cada decisión necesita una razón comprobable: quién generó el dato, qué
actividad representa, qué explicación benigna es plausible y cuáles son las restricciones del
entorno.

#### Estandarización del intercambio

Formatos estructurados como STIX y protocolos como TAXII buscan representar relaciones y
distribuir información con menos traducción manual.

Pensándolo desde el trabajo diario, estandarización del intercambio se vuelve relevante
cuando un analista tiene que conectar firmas con historia. El trabajo empieza con la pregunta
exacta que se intenta responder y con la identificación de los registros disponibles. El
resultado no debería depender de que un nombre de producto o un indicador coincida de
casualidad.

#### Inteligencia aplicada a detección

El salto actual consiste en convertir reportes en hipótesis verificables y reglas probadas,
no en un cementerio de indicadores.

El criterio técnico cambia si faltan datos de coordinación. Por ejemplo, un evento sin
timestamp confiable puede representar una observación aislada o una actividad repetida; una
alerta sin identificador estable de dispositivo puede unir por error equipos diferentes.
Antes de escribir una conclusión conviene comprobar procedencia, alcance y ventana temporal.

> **Nota de criterio profesional.** No alcanza con reconocer la palabra «Inteligencia aplicada a detección». Una
> investigación defensiva exige definir qué observación lo demuestra y qué dato faltaría
> para descartarlo. Cuanto más importante sea el activo, mayor debe ser el cuidado al
> documentar incertidumbre.

#### Cambios de los modelos

MITRE ATT&CK evoluciona; en 2025 incorporó una organización más explícita de estrategias y
analíticas defensivas.

En los informes suelen aparecer decisiones como registrar, investigar, descartar o escalar.
Con cambios de los modelos, cada decisión necesita una razón comprobable: quién generó el
dato, qué actividad representa, qué explicación benigna es plausible y cuáles son las
restricciones del entorno.

### Comparación que conviene tener clara

| Época de firmas | Época de comportamiento | Diferencia para la investigación |
|---|---|---|
| Foco inmediato en su propio contexto | Foco en relaciones y corroboración | La firma sigue teniendo valor, pero la técnica sobrevive cuando cambian hash o infraestructura. |
| A menudo basta para una búsqueda inicial | Necesita explicar contexto y límites | No usar una coincidencia sin identificar la fuente y la fecha |
| Puede tener buena precisión local | Puede aportar más resistencia a cambios de infraestructura | La decisión depende de visibilidad y de riesgo, no del nombre del modelo |

La diferencia entre **época de firmas** y **época de comportamiento** importa porque conduce
a decisiones distintas. Un buen informe conserva ambas perspectivas cuando aportan valor y
explica si una se apoya en evidencia más fuerte que la otra.

### Situaciones resueltas

#### Caso 02.1 — Informe antiguo (simulado)

Un equipo recibe un PDF de 2017 que enumera dominios vinculados a una familia de malware.

**Datos disponibles.** Los dominios ya no tienen los mismos dueños y el archivo no indica
fecha de vigencia.

**Resolución.** Se utiliza para comprender el caso histórico; no se importa como lista de
bloqueo actual.

| Elemento | Valor del caso | Interpretación |
|---|---|---|
| Señal inicial | Informe antiguo | Punto de partida; no es una conclusión |
| Contraste disponible | Los dominios ya no tienen los mismos dueños y el archivo no indica fecha de vigencia. | Permite apoyar o debilitar la hipótesis |
| Decisión | Se utiliza para comprender el caso histórico; no se importa como lista de bloqueo actual. | Acción proporcionada a la evidencia |

#### Caso 02.2 — Cambio de técnica (simulado)

Una campaña publicada en 2024 usó herramientas administrativas legítimas para persistir.

**Datos disponibles.** En 2026 los binarios citados cambiaron, pero el encadenamiento de
autenticación anómala y creación de servicios se repite.

**Resolución.** La búsqueda se enfoca en la secuencia de comportamiento y telemetría, no en
nombres de archivo obsoletos.

### Relación con un acontecimiento documentado

**Operation Endgame (mayo de 2024).** La operación internacional comenzó el 28 de mayo de
2024 y apuntó a infraestructura criminal utilizada por familias de loaders y droppers. El
anuncio del FBI relata interrupciones de servidores. El caso enseña por qué los indicadores
de infraestructura tienen vigencia temporal.

Fuente primaria o institucional: [Operation Endgame (mayo de 2024)](https://www.fbi.gov/news/press-releases/operation-endgame-coordinated-worldwide-law-enforcement-action-against-network-of-cybercriminals).

Es importante distinguir los hechos publicados sobre esa operación de nuestros casos
simulados. La similitud de una técnica aporta una hipótesis de investigación, pero no
autoriza a adjudicar un incidente interno a un grupo de amenazas.

---

## Bloque 03 — Inteligencia estratégica, táctica, operacional y técnica

Los niveles de inteligencia no son escalones donde uno sea superior: responden preguntas
distintas. La inteligencia estratégica influye en inversiones; la técnica puede activar una
búsqueda en minutos.

En este bloque se trabajan dirección, plazo, consumidor. La intención es comprender las
relaciones entre estos conceptos, reconocer sus límites y decidir con evidencia, sin
transformar una coincidencia en una afirmación automática de compromiso.

### Mapa conceptual del bloque

```mermaid
flowchart TD
    A["Inteligencia estratégica, táctica, operaciona"]
    N0["Estratégica"]
    A --> N0
    N1["Táctica"]
    A --> N1
    N2["Operacional"]
    A --> N2
    N3["Técnica"]
    A --> N3
    N4["Cruce entre capas"]
    A --> N4
    N5["Calidad del lenguaje"]
    A --> N5
    N0 --> D["Evaluar evidencia y tomar decisiones"]
    N5 --> D
```

### Desarrollo técnico

#### Estratégica

Describe riesgos sectoriales, dependencia de terceros, capacidad de adversarios y escenarios
de impacto; suele tener horizonte de meses.

Pensándolo desde el trabajo diario, estratégica se vuelve relevante cuando un analista tiene
que conectar dirección con plazo. El trabajo empieza con la pregunta exacta que se intenta
responder y con la identificación de los registros disponibles. El resultado no debería
depender de que un nombre de producto o un indicador coincida de casualidad.

#### Táctica

Analiza TTP y controles para comprender cómo operan las amenazas y dónde ajustar defensa.

El criterio técnico cambia si faltan datos de consumidor. Por ejemplo, un evento sin
timestamp confiable puede representar una observación aislada o una actividad repetida; una
alerta sin identificador estable de dispositivo puede unir por error equipos diferentes.
Antes de escribir una conclusión conviene comprobar procedencia, alcance y ventana temporal.

> **Nota de criterio profesional.** No alcanza con reconocer la palabra «Táctica». Una investigación defensiva exige definir
> qué observación lo demuestra y qué dato faltaría para descartarlo. Cuanto más importante
> sea el activo, mayor debe ser el cuidado al documentar incertidumbre.

#### Operacional

Examina campañas, ventanas, objetivos, infraestructura y evolución de una operación; útil
para coordinación inmediata.

En los informes suelen aparecer decisiones como registrar, investigar, descartar o escalar.
Con operacional, cada decisión necesita una razón comprobable: quién generó el dato, qué
actividad representa, qué explicación benigna es plausible y cuáles son las restricciones del
entorno.

#### Técnica

Observables concretos como huellas, URLs, patrones o artefactos; requiere contexto y
caducidad.

Pensándolo desde el trabajo diario, técnica se vuelve relevante cuando un analista tiene que
conectar dirección con plazo. El trabajo empieza con la pregunta exacta que se intenta
responder y con la identificación de los registros disponibles. El resultado no debería
depender de que un nombre de producto o un indicador coincida de casualidad.

#### Cruce entre capas

Una alerta técnica puede modificar un riesgo operativo y éste una decisión estratégica. La
trazabilidad entre niveles es más útil que una taxonomía rígida.

El criterio técnico cambia si faltan datos de consumidor. Por ejemplo, un evento sin
timestamp confiable puede representar una observación aislada o una actividad repetida; una
alerta sin identificador estable de dispositivo puede unir por error equipos diferentes.
Antes de escribir una conclusión conviene comprobar procedencia, alcance y ventana temporal.

> **Nota de criterio profesional.** No alcanza con reconocer la palabra «Cruce entre capas». Una investigación defensiva
> exige definir qué observación lo demuestra y qué dato faltaría para descartarlo. Cuanto
> más importante sea el activo, mayor debe ser el cuidado al documentar incertidumbre.

#### Calidad del lenguaje

No confundir el nivel con la longitud del informe: un boletín de dos párrafos puede ser
excelente inteligencia estratégica.

En los informes suelen aparecer decisiones como registrar, investigar, descartar o escalar.
Con calidad del lenguaje, cada decisión necesita una razón comprobable: quién generó el dato,
qué actividad representa, qué explicación benigna es plausible y cuáles son las restricciones
del entorno.

### Comparación que conviene tener clara

| Indicador de archivo | Riesgo para el negocio | Diferencia para la investigación |
|---|---|---|
| Foco inmediato en su propio contexto | Foco en relaciones y corroboración | Bloquear un hash y aprobar presupuesto para reforzar autenticación responden a horizontes distintos. |
| A menudo basta para una búsqueda inicial | Necesita explicar contexto y límites | No usar una coincidencia sin identificar la fuente y la fecha |
| Puede tener buena precisión local | Puede aportar más resistencia a cambios de infraestructura | La decisión depende de visibilidad y de riesgo, no del nombre del modelo |

La diferencia entre **indicador de archivo** y **riesgo para el negocio** importa porque
conduce a decisiones distintas. Un buen informe conserva ambas perspectivas cuando aportan
valor y explica si una se apoya en evidencia más fuerte que la otra.

### Situaciones resueltas

#### Caso 03.1 — Reporte a dirección (simulado)

Dirección pregunta si debe aumentar inversión en protección de identidades después de
incidentes públicos del sector.

**Datos disponibles.** Hay crecimiento de campañas de ingeniería social documentadas y alta
dependencia propia del soporte remoto.

**Resolución.** Se propone endurecer verificación del help desk y métricas de abuso, citando
incertidumbres; no se presenta el riesgo como compromiso confirmado.

| Elemento | Valor del caso | Interpretación |
|---|---|---|
| Señal inicial | Reporte a dirección | Punto de partida; no es una conclusión |
| Contraste disponible | Hay crecimiento de campañas de ingeniería social documentadas y alta dependencia propia del soporte remot | Permite apoyar o debilitar la hipótesis |
| Decisión | Se propone endurecer verificación del help desk y métricas de abuso, citando incertidumbres; no se presenta el | Acción proporcionada a la evidencia |

#### Caso 03.2 — Uso en turno SOC (simulado)

Un feed informa que una dirección IP participó en phishing hace tres meses.

**Datos disponibles.** El proxy registra una conexión ayer, pero fue a un CDN compartido y no
hay artefactos posteriores.

**Resolución.** Se baja prioridad del IOC aislado y se buscan rutas, usuario, tiempos y
actividad de endpoint antes de escalar.

---

## Bloque 04 — Ciclo de inteligencia y requisitos PIR

Una investigación sin pregunta inicial puede juntar datos indefinidamente. Los Priority
Intelligence Requirements (PIR) sirven para delimitar qué necesitamos saber y quién tomará
una decisión con la respuesta.

En este bloque se trabajan PIR, fuentes, retroalimentación. La intención es comprender las
relaciones entre estos conceptos, reconocer sus límites y decidir con evidencia, sin
transformar una coincidencia en una afirmación automática de compromiso.

### Mapa conceptual del bloque

```mermaid
flowchart TD
    A["Ciclo de inteligencia y requisitos PIR"]
    N0["Dirección"]
    A --> N0
    N1["Recolección"]
    A --> N1
    N2["Procesamiento"]
    A --> N2
    N3["Análisis"]
    A --> N3
    N4["Difusión"]
    A --> N4
    N5["Retroalimentación"]
    A --> N5
    N0 --> D["Evaluar evidencia y tomar decisiones"]
    N5 --> D
```

### Desarrollo técnico

#### Dirección

Formular preguntas comprobables: qué campañas afectan nuestro sector, qué exposición tenemos,
qué señales podemos observar.

Pensándolo desde el trabajo diario, dirección se vuelve relevante cuando un analista tiene
que conectar PIR con fuentes. El trabajo empieza con la pregunta exacta que se intenta
responder y con la identificación de los registros disponibles. El resultado no debería
depender de que un nombre de producto o un indicador coincida de casualidad.

#### Recolección

Seleccionar fuentes según la pregunta; una base de malware no responde por sí sola si un
proveedor fue comprometido.

El criterio técnico cambia si faltan datos de retroalimentación. Por ejemplo, un evento sin
timestamp confiable puede representar una observación aislada o una actividad repetida; una
alerta sin identificador estable de dispositivo puede unir por error equipos diferentes.
Antes de escribir una conclusión conviene comprobar procedencia, alcance y ventana temporal.

> **Nota de criterio profesional.** No alcanza con reconocer la palabra «Recolección». Una investigación defensiva exige
> definir qué observación lo demuestra y qué dato faltaría para descartarlo. Cuanto más
> importante sea el activo, mayor debe ser el cuidado al documentar incertidumbre.

#### Procesamiento

Limpiar duplicados, convertir formatos, preservar procedencia, normalizar tiempos e
identificar vacíos.

En los informes suelen aparecer decisiones como registrar, investigar, descartar o escalar.
Con procesamiento, cada decisión necesita una razón comprobable: quién generó el dato, qué
actividad representa, qué explicación benigna es plausible y cuáles son las restricciones del
entorno.

#### Análisis

Contrastar hipótesis, evaluar contradicciones, distinguir ausencia de evidencia y ausencia de
actividad.

Pensándolo desde el trabajo diario, análisis se vuelve relevante cuando un analista tiene que
conectar PIR con fuentes. El trabajo empieza con la pregunta exacta que se intenta responder
y con la identificación de los registros disponibles. El resultado no debería depender de que
un nombre de producto o un indicador coincida de casualidad.

#### Difusión

El producto debe llegar al dueño de la decisión con el detalle necesario y sin datos
excesivos.

El criterio técnico cambia si faltan datos de retroalimentación. Por ejemplo, un evento sin
timestamp confiable puede representar una observación aislada o una actividad repetida; una
alerta sin identificador estable de dispositivo puede unir por error equipos diferentes.
Antes de escribir una conclusión conviene comprobar procedencia, alcance y ventana temporal.

> **Nota de criterio profesional.** No alcanza con reconocer la palabra «Difusión». Una investigación defensiva exige definir
> qué observación lo demuestra y qué dato faltaría para descartarlo. Cuanto más importante
> sea el activo, mayor debe ser el cuidado al documentar incertidumbre.

#### Retroalimentación

Registrar si se aplicó la recomendación, qué resultó útil y qué preguntas aparecieron
después.

En los informes suelen aparecer decisiones como registrar, investigar, descartar o escalar.
Con retroalimentación, cada decisión necesita una razón comprobable: quién generó el dato,
qué actividad representa, qué explicación benigna es plausible y cuáles son las restricciones
del entorno.

### Comparación que conviene tener clara

| Pregunta vaga | Pregunta operativa | Diferencia para la investigación |
|---|---|---|
| Foco inmediato en su propio contexto | Foco en relaciones y corroboración | “¿Estamos seguros?” no se responde con una búsqueda; “¿hubo accesos a la consola desde identidades recién recuperadas?” sí. |
| A menudo basta para una búsqueda inicial | Necesita explicar contexto y límites | No usar una coincidencia sin identificar la fuente y la fecha |
| Puede tener buena precisión local | Puede aportar más resistencia a cambios de infraestructura | La decisión depende de visibilidad y de riesgo, no del nombre del modelo |

La diferencia entre **pregunta vaga** y **pregunta operativa** importa porque conduce a
decisiones distintas. Un buen informe conserva ambas perspectivas cuando aportan valor y
explica si una se apoya en evidencia más fuerte que la otra.

### Situaciones resueltas

#### Caso 04.1 — PIR de ransomware (simulado)

La dirección pide saber si una campaña de extorsión sectorial puede afectar la operación.

**Datos disponibles.** Se identifica servicio expuesto, dependencia de backups y reportes
verificados del sector, pero no se detectan indicadores propios.

**Resolución.** Se entrega riesgo plausible y controles prioritarios; se evita confundir
riesgo con infección.

| Elemento | Valor del caso | Interpretación |
|---|---|---|
| Señal inicial | PIR de ransomware | Punto de partida; no es una conclusión |
| Contraste disponible | Se identifica servicio expuesto, dependencia de backups y reportes verificados del sector, pero no se det | Permite apoyar o debilitar la hipótesis |
| Decisión | Se entrega riesgo plausible y controles prioritarios; se evita confundir riesgo con infección. | Acción proporcionada a la evidencia |

#### Caso 04.2 — Recolección excesiva (simulado)

Un analista descarga feeds masivos durante una investigación de identidad.

**Datos disponibles.** Se añaden 150.000 IP al SIEM, pero no hay campo confiable para
identificar sesiones relacionadas.

**Resolución.** Se detiene la ingesta indiscriminada; se redefine el PIR y se priorizan
eventos de autenticación, cambios MFA y acceso a datos.

---

## Bloque 05 — OSINT y evaluación de fuentes

Una fuente pública puede ser excelente y aun así no aplicarse al entorno propio. La habilidad
es evaluar procedencia, método, actualidad, independencia y posibilidad de falsificación.

En este bloque se trabajan procedencia, corroboración, sesgo. La intención es comprender las
relaciones entre estos conceptos, reconocer sus límites y decidir con evidencia, sin
transformar una coincidencia en una afirmación automática de compromiso.

### Mapa conceptual del bloque

```mermaid
flowchart TD
    A["OSINT y evaluación de fuentes"]
    N0["OSINT técnica"]
    A --> N0
    N1["Fuentes primarias"]
    A --> N1
    N2["Corroboración"]
    A --> N2
    N3["Sesgo de visibilidad"]
    A --> N3
    N4["Fuentes de alta sensibilidad"]
    A --> N4
    N5["Metadatos de procedencia"]
    A --> N5
    N0 --> D["Evaluar evidencia y tomar decisiones"]
    N5 --> D
```

### Desarrollo técnico

#### OSINT técnica

Advisories, CERT, repositorios, registros DNS, certificados y análisis públicos son insumos;
no todos tienen calidad comparable.

Pensándolo desde el trabajo diario, osint técnica se vuelve relevante cuando un analista
tiene que conectar procedencia con corroboración. El trabajo empieza con la pregunta exacta
que se intenta responder y con la identificación de los registros disponibles. El resultado
no debería depender de que un nombre de producto o un indicador coincida de casualidad.

#### Fuentes primarias

Un proveedor que publica telemetría observada ofrece base distinta de un blog que sólo repite
la noticia.

El criterio técnico cambia si faltan datos de sesgo. Por ejemplo, un evento sin timestamp
confiable puede representar una observación aislada o una actividad repetida; una alerta sin
identificador estable de dispositivo puede unir por error equipos diferentes. Antes de
escribir una conclusión conviene comprobar procedencia, alcance y ventana temporal.

> **Nota de criterio profesional.** No alcanza con reconocer la palabra «Fuentes primarias». Una investigación defensiva
> exige definir qué observación lo demuestra y qué dato faltaría para descartarlo. Cuanto
> más importante sea el activo, mayor debe ser el cuidado al documentar incertidumbre.

#### Corroboración

Dos páginas que copian el mismo texto no son dos evidencias independientes.

En los informes suelen aparecer decisiones como registrar, investigar, descartar o escalar.
Con corroboración, cada decisión necesita una razón comprobable: quién generó el dato, qué
actividad representa, qué explicación benigna es plausible y cuáles son las restricciones del
entorno.

#### Sesgo de visibilidad

Los incidentes más publicados no necesariamente representan la amenaza más frecuente en
nuestra organización.

Pensándolo desde el trabajo diario, sesgo de visibilidad se vuelve relevante cuando un
analista tiene que conectar procedencia con corroboración. El trabajo empieza con la pregunta
exacta que se intenta responder y con la identificación de los registros disponibles. El
resultado no debería depender de que un nombre de producto o un indicador coincida de
casualidad.

#### Fuentes de alta sensibilidad

Repositorios de credenciales expuestas o datos robados requieren protocolos legales,
privacidad y autorización.

El criterio técnico cambia si faltan datos de sesgo. Por ejemplo, un evento sin timestamp
confiable puede representar una observación aislada o una actividad repetida; una alerta sin
identificador estable de dispositivo puede unir por error equipos diferentes. Antes de
escribir una conclusión conviene comprobar procedencia, alcance y ventana temporal.

> **Nota de criterio profesional.** No alcanza con reconocer la palabra «Fuentes de alta sensibilidad». Una investigación
> defensiva exige definir qué observación lo demuestra y qué dato faltaría para
> descartarlo. Cuanto más importante sea el activo, mayor debe ser el cuidado al documentar
> incertidumbre.

#### Metadatos de procedencia

Conservar URL, autor, fecha, alcance, versión y condiciones de uso evita atribuir hallazgos a
la fuente incorrecta.

En los informes suelen aparecer decisiones como registrar, investigar, descartar o escalar.
Con metadatos de procedencia, cada decisión necesita una razón comprobable: quién generó el
dato, qué actividad representa, qué explicación benigna es plausible y cuáles son las
restricciones del entorno.

### Comparación que conviene tener clara

| Primaria | Secundaria | Diferencia para la investigación |
|---|---|---|
| Foco inmediato en su propio contexto | Foco en relaciones y corroboración | La secundaria es útil para descubrir un tema; la primaria suele dar mayor trazabilidad sobre cómo se llegó a la afirmación. |
| A menudo basta para una búsqueda inicial | Necesita explicar contexto y límites | No usar una coincidencia sin identificar la fuente y la fecha |
| Puede tener buena precisión local | Puede aportar más resistencia a cambios de infraestructura | La decisión depende de visibilidad y de riesgo, no del nombre del modelo |

La diferencia entre **primaria** y **secundaria** importa porque conduce a decisiones
distintas. Un buen informe conserva ambas perspectivas cuando aportan valor y explica si una
se apoya en evidencia más fuerte que la otra.

### Situaciones resueltas

#### Caso 05.1 — Noticia viral (simulado)

Una nota afirma que una app masiva está comprometida y recomienda bloquear todo su tráfico.

**Datos disponibles.** No hay comunicado técnico, evidencias verificables ni ámbito claro de
afectación.

**Resolución.** Se monitorean fuentes oficiales y se revisa exposición sin ejecutar un
bloqueo global.

| Elemento | Valor del caso | Interpretación |
|---|---|---|
| Señal inicial | Noticia viral | Punto de partida; no es una conclusión |
| Contraste disponible | No hay comunicado técnico, evidencias verificables ni ámbito claro de afectación. | Permite apoyar o debilitar la hipótesis |
| Decisión | Se monitorean fuentes oficiales y se revisa exposición sin ejecutar un bloqueo global. | Acción proporcionada a la evidencia |

#### Caso 05.2 — Advisory sólido (simulado)

Un CERT publica un informe con fecha, alcance, técnicas y recomendaciones.

**Datos disponibles.** La empresa usa el servicio afectado y dispone de logs compatibles.

**Resolución.** Se genera una búsqueda acotada y se documenta qué observables fueron
verificados internamente.

### Relación con un acontecimiento documentado

**Scattered Spider (reportes 2023–2025).** MITRE documenta a Scattered Spider y sus tácticas
de ingeniería social, especialmente suplantación de soporte, acceso a cuentas y elusión de
MFA. Una lección transversal es que las identidades y los procesos humanos también son
superficie de ataque.

Fuente primaria o institucional: [Scattered Spider (reportes 2023–2025)](https://attack.mitre.org/groups/G1015/).

Es importante distinguir los hechos publicados sobre esa operación de nuestros casos
simulados. La similitud de una técnica aporta una hipótesis de investigación, pero no
autoriza a adjudicar un incidente interno a un grupo de amenazas.

---

## Bloque 06 — IOC, IOA, TTP y Pyramid of Pain

Los IOC son observables de compromiso posible; los IOA se refieren a acciones y patrones. Las
TTP describen cómo opera un actor. Confundir estos niveles termina produciendo reglas
frágiles.

En este bloque se trabajan caducidad, contexto, TTP. La intención es comprender las
relaciones entre estos conceptos, reconocer sus límites y decidir con evidencia, sin
transformar una coincidencia en una afirmación automática de compromiso.

### Mapa conceptual del bloque

```mermaid
flowchart TD
    A["IOC, IOA, TTP y Pyramid of Pain"]
    N0["Hash e IP"]
    A --> N0
    N1["Dominios y URLs"]
    A --> N1
    N2["Artefactos de host"]
    A --> N2
    N3["TTP"]
    A --> N3
    N4["Pyramid of Pain"]
    A --> N4
    N5["Vigencia y confianza"]
    A --> N5
    N0 --> D["Evaluar evidencia y tomar decisiones"]
    N5 --> D
```

### Desarrollo técnico

#### Hash e IP

Son precisos para coincidencias puntuales, pero sufren rotación, compartición y caducidad.

Pensándolo desde el trabajo diario, hash e ip se vuelve relevante cuando un analista tiene
que conectar caducidad con contexto. El trabajo empieza con la pregunta exacta que se intenta
responder y con la identificación de los registros disponibles. El resultado no debería
depender de que un nombre de producto o un indicador coincida de casualidad.

#### Dominios y URLs

El nombre de dominio puede alojar servicios legítimos o cambiar de propietario; una URL
exacta aporta más contexto pero puede ser efímera.

El criterio técnico cambia si faltan datos de TTP. Por ejemplo, un evento sin timestamp
confiable puede representar una observación aislada o una actividad repetida; una alerta sin
identificador estable de dispositivo puede unir por error equipos diferentes. Antes de
escribir una conclusión conviene comprobar procedencia, alcance y ventana temporal.

> **Nota de criterio profesional.** No alcanza con reconocer la palabra «Dominios y URLs». Una investigación defensiva exige
> definir qué observación lo demuestra y qué dato faltaría para descartarlo. Cuanto más
> importante sea el activo, mayor debe ser el cuidado al documentar incertidumbre.

#### Artefactos de host

Rutas, claves de registro, servicios y comandos ofrecen señales relacionadas con el
comportamiento local.

En los informes suelen aparecer decisiones como registrar, investigar, descartar o escalar.
Con artefactos de host, cada decisión necesita una razón comprobable: quién generó el dato,
qué actividad representa, qué explicación benigna es plausible y cuáles son las restricciones
del entorno.

#### TTP

Una secuencia de acciones suele resistir cambios de infraestructura, pero exige telemetría y
análisis más sofisticado.

Pensándolo desde el trabajo diario, ttp se vuelve relevante cuando un analista tiene que
conectar caducidad con contexto. El trabajo empieza con la pregunta exacta que se intenta
responder y con la identificación de los registros disponibles. El resultado no debería
depender de que un nombre de producto o un indicador coincida de casualidad.

#### Pyramid of Pain

El modelo ilustra lo difícil que puede ser para un adversario reemplazar determinados
indicadores o comportamientos; no es una escala de certeza.

El criterio técnico cambia si faltan datos de TTP. Por ejemplo, un evento sin timestamp
confiable puede representar una observación aislada o una actividad repetida; una alerta sin
identificador estable de dispositivo puede unir por error equipos diferentes. Antes de
escribir una conclusión conviene comprobar procedencia, alcance y ventana temporal.

> **Nota de criterio profesional.** No alcanza con reconocer la palabra «Pyramid of Pain». Una investigación defensiva exige
> definir qué observación lo demuestra y qué dato faltaría para descartarlo. Cuanto más
> importante sea el activo, mayor debe ser el cuidado al documentar incertidumbre.

#### Vigencia y confianza

A cada observable le conviene adjuntar first_seen, last_seen, origen, confianza, finalidad y
acción sugerida.

En los informes suelen aparecer decisiones como registrar, investigar, descartar o escalar.
Con vigencia y confianza, cada decisión necesita una razón comprobable: quién generó el dato,
qué actividad representa, qué explicación benigna es plausible y cuáles son las restricciones
del entorno.

### Comparación que conviene tener clara

| Indicador atómico | Cadena de comportamiento | Diferencia para la investigación |
|---|---|---|
| Foco inmediato en su propio contexto | Foco en relaciones y corroboración | Un dominio malo da una coincidencia; crear una cuenta y usarla para acceso remoto después puede explicar un mecanismo. |
| A menudo basta para una búsqueda inicial | Necesita explicar contexto y límites | No usar una coincidencia sin identificar la fuente y la fecha |
| Puede tener buena precisión local | Puede aportar más resistencia a cambios de infraestructura | La decisión depende de visibilidad y de riesgo, no del nombre del modelo |

La diferencia entre **indicador atómico** y **cadena de comportamiento** importa porque
conduce a decisiones distintas. Un buen informe conserva ambas perspectivas cuando aportan
valor y explica si una se apoya en evidencia más fuerte que la otra.

### Situaciones resueltas

#### Caso 06.1 — IP compartida (simulado)

Un evento de proxy coincide con una IP que aparece en un feed.

**Datos disponibles.** La IP pertenece a infraestructura compartida y el dominio legítimo no
coincide con la campaña.

**Resolución.** Se descarta la atribución de compromiso por IP; se conserva evidencia para
auditoría.

| Elemento | Valor del caso | Interpretación |
|---|---|---|
| Señal inicial | IP compartida | Punto de partida; no es una conclusión |
| Contraste disponible | La IP pertenece a infraestructura compartida y el dominio legítimo no coincide con la campaña. | Permite apoyar o debilitar la hipótesis |
| Decisión | Se descarta la atribución de compromiso por IP; se conserva evidencia para auditoría. | Acción proporcionada a la evidencia |

#### Caso 06.2 — Cadena de persistencia (simulado)

EDR registra proceso ofimático que genera intérprete y crea tarea programada en minutos.

**Datos disponibles.** El archivo original no coincide con hashes publicados, pero la
secuencia sí es atípica para ese usuario.

**Resolución.** Se prioriza investigación por comportamiento y se busca ejecución posterior
de la tarea.

### Una decisión operativa que vale la pena practicar

Una descarga SaaS se interpreta junto a permisos, dispositivo, sesión y baseline. Sin ese
contexto, el volumen es una señal para revisar, no una prueba de robo.

Un identificador atómico puede ser preciso hoy y dañino mañana si la infraestructura se
reutiliza. La confianza sin fecha de observación no es una propiedad estable.

---

## Bloque 07 — MITRE ATT&CK, campañas y atribución

ATT&CK es una base de conocimiento sobre comportamientos observados, no una lista que
confirme la identidad de quien atacó. El mismo procedimiento puede aparecer en varios grupos.

En este bloque se trabajan técnica, analítica, atribución. La intención es comprender las
relaciones entre estos conceptos, reconocer sus límites y decidir con evidencia, sin
transformar una coincidencia en una afirmación automática de compromiso.

### Mapa conceptual del bloque

```mermaid
flowchart TD
    A["MITRE ATT&CK, campañas y atribución"]
    N0["Tácticas y técnicas"]
    A --> N0
    N1["Subtécnicas"]
    A --> N1
    N2["Software y grupos"]
    A --> N2
    N3["Campañas"]
    A --> N3
    N4["Detection Strategies"]
    A --> N4
    N5["Atribución responsable"]
    A --> N5
    N0 --> D["Evaluar evidencia y tomar decisiones"]
    N5 --> D
```

### Desarrollo técnico

#### Tácticas y técnicas

La táctica expresa el objetivo operativo; la técnica describe el modo de actuar. Los
identificadores facilitan conversación y cobertura.

Pensándolo desde el trabajo diario, tácticas y técnicas se vuelve relevante cuando un
analista tiene que conectar técnica con analítica. El trabajo empieza con la pregunta exacta
que se intenta responder y con la identificación de los registros disponibles. El resultado
no debería depender de que un nombre de producto o un indicador coincida de casualidad.

#### Subtécnicas

Aportan precisión, pero sólo si la evidencia soporta ese nivel de detalle.

El criterio técnico cambia si faltan datos de atribución. Por ejemplo, un evento sin
timestamp confiable puede representar una observación aislada o una actividad repetida; una
alerta sin identificador estable de dispositivo puede unir por error equipos diferentes.
Antes de escribir una conclusión conviene comprobar procedencia, alcance y ventana temporal.

> **Nota de criterio profesional.** No alcanza con reconocer la palabra «Subtécnicas». Una investigación defensiva exige
> definir qué observación lo demuestra y qué dato faltaría para descartarlo. Cuanto más
> importante sea el activo, mayor debe ser el cuidado al documentar incertidumbre.

#### Software y grupos

Una familia usada por dos actores no prueba que ambos sean la misma operación.

En los informes suelen aparecer decisiones como registrar, investigar, descartar o escalar.
Con software y grupos, cada decisión necesita una razón comprobable: quién generó el dato,
qué actividad representa, qué explicación benigna es plausible y cuáles son las restricciones
del entorno.

#### Campañas

Conectan episodios, períodos y objetivos; el grado de solapamiento depende de la fuente.

Pensándolo desde el trabajo diario, campañas se vuelve relevante cuando un analista tiene que
conectar técnica con analítica. El trabajo empieza con la pregunta exacta que se intenta
responder y con la identificación de los registros disponibles. El resultado no debería
depender de que un nombre de producto o un indicador coincida de casualidad.

#### Detection Strategies

Las estrategias articulan analíticas y telemetría para detectar comportamientos de forma más
robusta.

El criterio técnico cambia si faltan datos de atribución. Por ejemplo, un evento sin
timestamp confiable puede representar una observación aislada o una actividad repetida; una
alerta sin identificador estable de dispositivo puede unir por error equipos diferentes.
Antes de escribir una conclusión conviene comprobar procedencia, alcance y ventana temporal.

> **Nota de criterio profesional.** No alcanza con reconocer la palabra «Detection Strategies». Una investigación defensiva
> exige definir qué observación lo demuestra y qué dato faltaría para descartarlo. Cuanto
> más importante sea el activo, mayor debe ser el cuidado al documentar incertidumbre.

#### Atribución responsable

Separar coincidencia de TTP, infraestructura compartida, vínculos conocidos y atribución
pública con su grado de confianza.

En los informes suelen aparecer decisiones como registrar, investigar, descartar o escalar.
Con atribución responsable, cada decisión necesita una razón comprobable: quién generó el
dato, qué actividad representa, qué explicación benigna es plausible y cuáles son las
restricciones del entorno.

### Comparación que conviene tener clara

| Técnica ATT&CK | Grupo nombrado | Diferencia para la investigación |
|---|---|---|
| Foco inmediato en su propio contexto | Foco en relaciones y corroboración | La presencia de T1059 por sí sola no identifica ningún actor: es una técnica ampliamente usada. |
| A menudo basta para una búsqueda inicial | Necesita explicar contexto y límites | No usar una coincidencia sin identificar la fuente y la fecha |
| Puede tener buena precisión local | Puede aportar más resistencia a cambios de infraestructura | La decisión depende de visibilidad y de riesgo, no del nombre del modelo |

La diferencia entre **técnica att&ck** y **grupo nombrado** importa porque conduce a
decisiones distintas. Un buen informe conserva ambas perspectivas cuando aportan valor y
explica si una se apoya en evidencia más fuerte que la otra.

### Situaciones resueltas

#### Caso 07.1 — Coincidencia de TTP (simulado)

Tres registros muestran creación de servicio remoto y autenticación anómala.

**Datos disponibles.** Un artículo menciona la misma técnica como parte de operaciones de un
grupo conocido.

**Resolución.** Se mapea técnica y se descarta atribución nominal por falta de vínculos
suficientes.

| Elemento | Valor del caso | Interpretación |
|---|---|---|
| Señal inicial | Coincidencia de TTP | Punto de partida; no es una conclusión |
| Contraste disponible | Un artículo menciona la misma técnica como parte de operaciones de un grupo conocido. | Permite apoyar o debilitar la hipótesis |
| Decisión | Se mapea técnica y se descarta atribución nominal por falta de vínculos suficientes. | Acción proporcionada a la evidencia |

#### Caso 07.2 — Cambio ATT&CK (simulado)

Un documento interno antiguo usa un identificador que cambió de estado en ATT&CK.

**Datos disponibles.** Al revisar la versión oficial se observa modificación de nomenclatura
o cobertura.

**Resolución.** Se actualiza mapeo, fecha y motivo, preservando el contexto histórico.

### Relación con un acontecimiento documentado

**UNC3944 y aplicaciones SaaS (2024).** Google/Mandiant publicó observaciones sobre ataques a
help desk, abusos de permisos SaaS y traslado de datos a almacenamiento externo. No toda
actividad similar puede atribuirse a ese cluster: la telemetría local debe sostener el
análisis.

Fuente primaria o institucional: [UNC3944 y aplicaciones SaaS (2024)](https://cloud.google.com/blog/topics/threat-intelligence/unc3944-targets-saas-applications).

Es importante distinguir los hechos publicados sobre esa operación de nuestros casos
simulados. La similitud de una técnica aporta una hipótesis de investigación, pero no
autoriza a adjudicar un incidente interno a un grupo de amenazas.

### Una decisión operativa que vale la pena practicar

El hallazgo sólo se vuelve detección cuando existe lógica reproducible y pruebas negativas.
No se habilitan bloqueos amplios sin comprobar impacto operativo.

Poner una etiqueta de MITRE ATT&CK sobre un log no lo convierte en detección. El valor surge
al especificar el comportamiento, la cobertura y la forma de distinguir el uso permitido.

---

## Bloque 08 — Grupos de amenazas, motivaciones y campañas

Los grupos se estudian por objetivos, métodos y evidencia, no por apodos atractivos. Nombres
de proveedores distintos pueden referir a conjuntos parcialmente solapados.

En este bloque se trabajan cluster, alias, campaña. La intención es comprender las relaciones
entre estos conceptos, reconocer sus límites y decidir con evidencia, sin transformar una
coincidencia en una afirmación automática de compromiso.

### Mapa conceptual del bloque

```mermaid
flowchart TD
    A["Grupos de amenazas, motivaciones y campañas"]
    N0["APT y persistencia"]
    A --> N0
    N1["Ciberdelincuencia"]
    A --> N1
    N2["Hacktivismo"]
    A --> N2
    N3["Perfiles de actores"]
    A --> N3
    N4["Clusters y alias"]
    A --> N4
    N5["Atribución proporcional"]
    A --> N5
    N0 --> D["Evaluar evidencia y tomar decisiones"]
    N5 --> D
```

### Desarrollo técnico

#### APT y persistencia

APT describe ciertas características de capacidad, planificación y continuidad; no implica
automáticamente respaldo estatal.

Pensándolo desde el trabajo diario, apt y persistencia se vuelve relevante cuando un analista
tiene que conectar cluster con alias. El trabajo empieza con la pregunta exacta que se
intenta responder y con la identificación de los registros disponibles. El resultado no
debería depender de que un nombre de producto o un indicador coincida de casualidad.

#### Ciberdelincuencia

Ecosistemas de brokers, loaders, ransomware y lavado de dinero pueden funcionar con afiliados
cambiantes.

El criterio técnico cambia si faltan datos de campaña. Por ejemplo, un evento sin timestamp
confiable puede representar una observación aislada o una actividad repetida; una alerta sin
identificador estable de dispositivo puede unir por error equipos diferentes. Antes de
escribir una conclusión conviene comprobar procedencia, alcance y ventana temporal.

> **Nota de criterio profesional.** No alcanza con reconocer la palabra «Ciberdelincuencia». Una investigación defensiva
> exige definir qué observación lo demuestra y qué dato faltaría para descartarlo. Cuanto
> más importante sea el activo, mayor debe ser el cuidado al documentar incertidumbre.

#### Hacktivismo

Las motivaciones declaradas pueden no coincidir con el origen real de una operación.

En los informes suelen aparecer decisiones como registrar, investigar, descartar o escalar.
Con hacktivismo, cada decisión necesita una razón comprobable: quién generó el dato, qué
actividad representa, qué explicación benigna es plausible y cuáles son las restricciones del
entorno.

#### Perfiles de actores

Conviene registrar objetivos, sectores, infraestructura, técnicas, operaciones públicas y
diferencias entre fuentes.

Pensándolo desde el trabajo diario, perfiles de actores se vuelve relevante cuando un
analista tiene que conectar cluster con alias. El trabajo empieza con la pregunta exacta que
se intenta responder y con la identificación de los registros disponibles. El resultado no
debería depender de que un nombre de producto o un indicador coincida de casualidad.

#### Clusters y alias

UNC, TA, Storm y otros nombres son esquemas de seguimiento de proveedores, no identidades
legales probadas.

El criterio técnico cambia si faltan datos de campaña. Por ejemplo, un evento sin timestamp
confiable puede representar una observación aislada o una actividad repetida; una alerta sin
identificador estable de dispositivo puede unir por error equipos diferentes. Antes de
escribir una conclusión conviene comprobar procedencia, alcance y ventana temporal.

> **Nota de criterio profesional.** No alcanza con reconocer la palabra «Clusters y alias». Una investigación defensiva exige
> definir qué observación lo demuestra y qué dato faltaría para descartarlo. Cuanto más
> importante sea el activo, mayor debe ser el cuidado al documentar incertidumbre.

#### Atribución proporcional

En un informe SOC suele bastar indicar técnica y riesgo; asignar actor requiere un estándar
de prueba superior.

En los informes suelen aparecer decisiones como registrar, investigar, descartar o escalar.
Con atribución proporcional, cada decisión necesita una razón comprobable: quién generó el
dato, qué actividad representa, qué explicación benigna es plausible y cuáles son las
restricciones del entorno.

### Comparación que conviene tener clara

| Alias comercial | Identidad del operador | Diferencia para la investigación |
|---|---|---|
| Foco inmediato en su propio contexto | Foco en relaciones y corroboración | Dos etiquetas pueden coincidir parcialmente y una identidad real puede permanecer desconocida. |
| A menudo basta para una búsqueda inicial | Necesita explicar contexto y límites | No usar una coincidencia sin identificar la fuente y la fecha |
| Puede tener buena precisión local | Puede aportar más resistencia a cambios de infraestructura | La decisión depende de visibilidad y de riesgo, no del nombre del modelo |

La diferencia entre **alias comercial** y **identidad del operador** importa porque conduce a
decisiones distintas. Un buen informe conserva ambas perspectivas cuando aportan valor y
explica si una se apoya en evidencia más fuerte que la otra.

### Situaciones resueltas

#### Caso 08.1 — Help desk suplantado (simulado)

Se observa recuperación de contraseña seguida de inscripción de MFA nuevo y acceso SaaS
anómalo.

**Datos disponibles.** La secuencia recuerda reportes públicos sobre Scattered Spider, pero
no hay infraestructura ni forense vinculante.

**Resolución.** Se escala por compromiso de identidad probable; el reporte menciona similitud
de técnica, no atribución.

| Elemento | Valor del caso | Interpretación |
|---|---|---|
| Señal inicial | Help desk suplantado | Punto de partida; no es una conclusión |
| Contraste disponible | La secuencia recuerda reportes públicos sobre Scattered Spider, pero no hay infraestructura ni forense vi | Permite apoyar o debilitar la hipótesis |
| Decisión | Se escala por compromiso de identidad probable; el reporte menciona similitud de técnica, no atribución. | Acción proporcionada a la evidencia |

#### Caso 08.2 — Ransomware anunciado (simulado)

Un grupo publica en su sitio que comprometió una empresa del mismo sector.

**Datos disponibles.** No hay evidencia interna de exposición o actividad, y la afirmación
pública puede ser falsa.

**Resolución.** Se informa riesgo contextual y se revisan dependencias, sin presentar el
anuncio como hecho verificado.

### Relación con un acontecimiento documentado

**Salt Typhoon (comunicados 2024–2025).** El FBI recopila declaraciones y avisos sobre la
campaña contra telecomunicaciones, incluidos comunicados del 25 de octubre y 13 de noviembre
de 2024. El punto para CTI es distinguir evento, confirmación, divulgación y recomendaciones
posteriores.

Fuente primaria o institucional: [Salt Typhoon (comunicados 2024–2025)](https://www.fbi.gov/investigate/cyber/alerts/2025/fbi-seeking-tips-about-prc-targeting-of-us-telecommunications).

Es importante distinguir los hechos publicados sobre esa operación de nuestros casos
simulados. La similitud de una técnica aporta una hipótesis de investigación, pero no
autoriza a adjudicar un incidente interno a un grupo de amenazas.

---

## Bloque 09 — Diamond Model y Cyber Kill Chain

Los modelos analíticos ayudan a ordenar evidencias, pero no reemplazan los hechos. Usarlos
mecánicamente puede ocultar acciones que no encajan en una cadena lineal.

En este bloque se trabajan infraestructura, víctima, capacidad. La intención es comprender
las relaciones entre estos conceptos, reconocer sus límites y decidir con evidencia, sin
transformar una coincidencia en una afirmación automática de compromiso.

### Mapa conceptual del bloque

```mermaid
flowchart TD
    A["Diamond Model y Cyber Kill Chain"]
    N0["Diamond Model"]
    A --> N0
    N1["Cyber Kill Chain"]
    A --> N1
    N2["Comparación con ATTCK"]
    A --> N2
    N3["Eventos pivote"]
    A --> N3
    N4["Salto de hipótesis"]
    A --> N4
    N5["Uso en informes"]
    A --> N5
    N0 --> D["Evaluar evidencia y tomar decisiones"]
    N5 --> D
```

### Desarrollo técnico

#### Diamond Model

Conecta adversario, capacidad, infraestructura y víctima; ayuda a descubrir relaciones y
vacíos.

Pensándolo desde el trabajo diario, diamond model se vuelve relevante cuando un analista
tiene que conectar infraestructura con víctima. El trabajo empieza con la pregunta exacta que
se intenta responder y con la identificación de los registros disponibles. El resultado no
debería depender de que un nombre de producto o un indicador coincida de casualidad.

#### Cyber Kill Chain

Organiza fases de una intrusión; útil para discutir oportunidades de detección y defensa.

El criterio técnico cambia si faltan datos de capacidad. Por ejemplo, un evento sin timestamp
confiable puede representar una observación aislada o una actividad repetida; una alerta sin
identificador estable de dispositivo puede unir por error equipos diferentes. Antes de
escribir una conclusión conviene comprobar procedencia, alcance y ventana temporal.

> **Nota de criterio profesional.** No alcanza con reconocer la palabra «Cyber Kill Chain». Una investigación defensiva exige
> definir qué observación lo demuestra y qué dato faltaría para descartarlo. Cuanto más
> importante sea el activo, mayor debe ser el cuidado al documentar incertidumbre.

#### Comparación con ATT&CK

Kill Chain describe progresión; ATT&CK detalla comportamientos; Diamond destaca relaciones.

En los informes suelen aparecer decisiones como registrar, investigar, descartar o escalar.
Con comparación con att&ck, cada decisión necesita una razón comprobable: quién generó el
dato, qué actividad representa, qué explicación benigna es plausible y cuáles son las
restricciones del entorno.

#### Eventos pivote

Un dominio puede unir infraestructura y capacidad; un usuario comprometido une víctima y
actividad.

Pensándolo desde el trabajo diario, eventos pivote se vuelve relevante cuando un analista
tiene que conectar infraestructura con víctima. El trabajo empieza con la pregunta exacta que
se intenta responder y con la identificación de los registros disponibles. El resultado no
debería depender de que un nombre de producto o un indicador coincida de casualidad.

#### Salto de hipótesis

La relación entre infraestructura observada y actor declarado suele necesitar varias fuentes
independientes.

El criterio técnico cambia si faltan datos de capacidad. Por ejemplo, un evento sin timestamp
confiable puede representar una observación aislada o una actividad repetida; una alerta sin
identificador estable de dispositivo puede unir por error equipos diferentes. Antes de
escribir una conclusión conviene comprobar procedencia, alcance y ventana temporal.

> **Nota de criterio profesional.** No alcanza con reconocer la palabra «Salto de hipótesis». Una investigación defensiva
> exige definir qué observación lo demuestra y qué dato faltaría para descartarlo. Cuanto
> más importante sea el activo, mayor debe ser el cuidado al documentar incertidumbre.

#### Uso en informes

Dibujar sólo lo que está respaldado; dejar componentes desconocidos como tales.

En los informes suelen aparecer decisiones como registrar, investigar, descartar o escalar.
Con uso en informes, cada decisión necesita una razón comprobable: quién generó el dato, qué
actividad representa, qué explicación benigna es plausible y cuáles son las restricciones del
entorno.

### Comparación que conviene tener clara

| Fase de cadena | Relación de evidencia | Diferencia para la investigación |
|---|---|---|
| Foco inmediato en su propio contexto | Foco en relaciones y corroboración | Una secuencia temporal y una red de vínculos son vistas complementarias de la misma investigación. |
| A menudo basta para una búsqueda inicial | Necesita explicar contexto y límites | No usar una coincidencia sin identificar la fuente y la fecha |
| Puede tener buena precisión local | Puede aportar más resistencia a cambios de infraestructura | La decisión depende de visibilidad y de riesgo, no del nombre del modelo |

La diferencia entre **fase de cadena** y **relación de evidencia** importa porque conduce a
decisiones distintas. Un buen informe conserva ambas perspectivas cuando aportan valor y
explica si una se apoya en evidencia más fuerte que la otra.

### Situaciones resueltas

#### Caso 09.1 — Infraestructura compartida (simulado)

Dos campañas parecen usar el mismo proveedor de hosting.

**Datos disponibles.** No comparten dominios, certificados ni victimología clara.

**Resolución.** Se trata como coincidencia débil, no como prueba de operación conjunta.

| Elemento | Valor del caso | Interpretación |
|---|---|---|
| Señal inicial | Infraestructura compartida | Punto de partida; no es una conclusión |
| Contraste disponible | No comparten dominios, certificados ni victimología clara. | Permite apoyar o debilitar la hipótesis |
| Decisión | Se trata como coincidencia débil, no como prueba de operación conjunta. | Acción proporcionada a la evidencia |

#### Caso 09.2 — Reconstrucción parcial (simulado)

Correo malicioso confirmado, descarga observada y conexiones posteriores desconocidas.

**Datos disponibles.** Hay datos de correo y proxy, pero el EDR estuvo fuera de línea durante
una hora.

**Resolución.** La cadena queda incompleta y se documenta la brecha; no se inventa una fase
de ejecución.

---

## Bloque 10 — MISP, OpenCTI y VirusTotal

Las plataformas CTI resuelven problemas diferentes. Algunas se centran en compartir eventos e
indicadores; otras, en modelar entidades y relaciones. Los servicios de reputación son una
fuente más, no un árbitro infalible.

En este bloque se trabajan MISP, confidencialidad, correlación. La intención es comprender
las relaciones entre estos conceptos, reconocer sus límites y decidir con evidencia, sin
transformar una coincidencia en una afirmación automática de compromiso.

### Mapa conceptual del bloque

```mermaid
flowchart TD
    A["MISP, OpenCTI y VirusTotal"]
    N0["MISP"]
    A --> N0
    N1["OpenCTI"]
    A --> N1
    N2["VirusTotal"]
    A --> N2
    N3["AlienVault OTX"]
    A --> N3
    N4["TLP"]
    A --> N4
    N5["Operación y privacidad"]
    A --> N5
    N0 --> D["Evaluar evidencia y tomar decisiones"]
    N5 --> D
```

### Desarrollo técnico

#### MISP

Eventos, atributos, correlaciones, taxonomías y distribución permiten intercambio
estructurado con controles.

Pensándolo desde el trabajo diario, misp se vuelve relevante cuando un analista tiene que
conectar MISP con confidencialidad. El trabajo empieza con la pregunta exacta que se intenta
responder y con la identificación de los registros disponibles. El resultado no debería
depender de que un nombre de producto o un indicador coincida de casualidad.

#### OpenCTI

Facilita representar organizaciones, malware, campañas, relaciones y conocimiento de
múltiples fuentes.

El criterio técnico cambia si faltan datos de correlación. Por ejemplo, un evento sin
timestamp confiable puede representar una observación aislada o una actividad repetida; una
alerta sin identificador estable de dispositivo puede unir por error equipos diferentes.
Antes de escribir una conclusión conviene comprobar procedencia, alcance y ventana temporal.

> **Nota de criterio profesional.** No alcanza con reconocer la palabra «OpenCTI». Una investigación defensiva exige definir
> qué observación lo demuestra y qué dato faltaría para descartarlo. Cuanto más importante
> sea el activo, mayor debe ser el cuidado al documentar incertidumbre.

#### VirusTotal

Aporta observaciones de motores, archivos, URLs y relaciones; las detecciones requieren
interpretación.

En los informes suelen aparecer decisiones como registrar, investigar, descartar o escalar.
Con virustotal, cada decisión necesita una razón comprobable: quién generó el dato, qué
actividad representa, qué explicación benigna es plausible y cuáles son las restricciones del
entorno.

#### AlienVault OTX

Pulses y comunidad: útil para descubrir indicadores, con revisión de origen y vigencia.

Pensándolo desde el trabajo diario, alienvault otx se vuelve relevante cuando un analista
tiene que conectar MISP con confidencialidad. El trabajo empieza con la pregunta exacta que
se intenta responder y con la identificación de los registros disponibles. El resultado no
debería depender de que un nombre de producto o un indicador coincida de casualidad.

#### TLP

Etiquetas de compartición que condicionan a quién se puede divulgar información.

El criterio técnico cambia si faltan datos de correlación. Por ejemplo, un evento sin
timestamp confiable puede representar una observación aislada o una actividad repetida; una
alerta sin identificador estable de dispositivo puede unir por error equipos diferentes.
Antes de escribir una conclusión conviene comprobar procedencia, alcance y ventana temporal.

> **Nota de criterio profesional.** No alcanza con reconocer la palabra «TLP». Una investigación defensiva exige definir qué
> observación lo demuestra y qué dato faltaría para descartarlo. Cuanto más importante sea
> el activo, mayor debe ser el cuidado al documentar incertidumbre.

#### Operación y privacidad

No subir muestras, documentos internos o hashes sensibles a servicios públicos sin evaluación
y autorización.

En los informes suelen aparecer decisiones como registrar, investigar, descartar o escalar.
Con operación y privacidad, cada decisión necesita una razón comprobable: quién generó el
dato, qué actividad representa, qué explicación benigna es plausible y cuáles son las
restricciones del entorno.

### Comparación que conviene tener clara

| Portal de reputación | Plataforma CTI | Diferencia para la investigación |
|---|---|---|
| Foco inmediato en su propio contexto | Foco en relaciones y corroboración | Reputación responde sobre observables; una plataforma CTI gestiona conocimiento, procedencia y relaciones. |
| A menudo basta para una búsqueda inicial | Necesita explicar contexto y límites | No usar una coincidencia sin identificar la fuente y la fecha |
| Puede tener buena precisión local | Puede aportar más resistencia a cambios de infraestructura | La decisión depende de visibilidad y de riesgo, no del nombre del modelo |

La diferencia entre **portal de reputación** y **plataforma cti** importa porque conduce a
decisiones distintas. Un buen informe conserva ambas perspectivas cuando aportan valor y
explica si una se apoya en evidencia más fuerte que la otra.

### Situaciones resueltas

#### Caso 10.1 — Archivo interno (simulado)

Un hash de documento corporativo se quiere consultar en un servicio externo.

**Datos disponibles.** Es una muestra con información sensible y la política prohíbe
compartirla.

**Resolución.** Se usa análisis interno u otra opción aprobada, preservando confidencialidad.

| Elemento | Valor del caso | Interpretación |
|---|---|---|
| Señal inicial | Archivo interno | Punto de partida; no es una conclusión |
| Contraste disponible | Es una muestra con información sensible y la política prohíbe compartirla. | Permite apoyar o debilitar la hipótesis |
| Decisión | Se usa análisis interno u otra opción aprobada, preservando confidencialidad. | Acción proporcionada a la evidencia |

#### Caso 10.2 — Detecciones discordantes (simulado)

Una muestra marca 2/70 motores positivos en un agregador.

**Datos disponibles.** Los nombres de detección son genéricos y el comportamiento de sandbox
corporativa es legítimo.

**Resolución.** No se declara malware sólo por la cifra; se consideran firma, procedencia y
ejecución real.

### Relación con un acontecimiento documentado

**ATT&CK v18 (octubre de 2025).** MITRE publicó ATT&CK v18 el 28 de octubre de 2025,
incorporando enfoques de detección organizados mediante Detection Strategies y Analytics.
Cuando se comparan informes de distintas épocas conviene registrar la versión del marco.

Fuente primaria o institucional: [ATT&CK v18 (octubre de 2025)](https://attack.mitre.org/resources/updates/updates-october-2025/).

Es importante distinguir los hechos publicados sobre esa operación de nuestros casos
simulados. La similitud de una técnica aporta una hipótesis de investigación, pero no
autoriza a adjudicar un incidente interno a un grupo de amenazas.

---

## Bloque 11 — STIX, TAXII y automatización de intercambio

STIX representa conocimiento estructurado; TAXII permite transportarlo mediante una API.
Saber esa distinción evita diseñar integraciones incompatibles.

En este bloque se trabajan STIX, TAXII, versionado. La intención es comprender las relaciones
entre estos conceptos, reconocer sus límites y decidir con evidencia, sin transformar una
coincidencia en una afirmación automática de compromiso.

### Mapa conceptual del bloque

```mermaid
flowchart TD
    A["STIX, TAXII y automatización de intercambio"]
    N0["Objetos STIX"]
    A --> N0
    N1["Relaciones"]
    A --> N1
    N2["Patrones"]
    A --> N2
    N3["TAXII 21"]
    A --> N3
    N4["Versionado"]
    A --> N4
    N5["Sanitización"]
    A --> N5
    N0 --> D["Evaluar evidencia y tomar decisiones"]
    N5 --> D
```

### Desarrollo técnico

#### Objetos STIX

Indicator, Malware, Threat Actor, Attack Pattern, Relationship y Sighting modelan entidades
diferentes.

Pensándolo desde el trabajo diario, objetos stix se vuelve relevante cuando un analista tiene
que conectar STIX con TAXII. El trabajo empieza con la pregunta exacta que se intenta
responder y con la identificación de los registros disponibles. El resultado no debería
depender de que un nombre de producto o un indicador coincida de casualidad.

#### Relaciones

Un objeto relacionado con otro no garantiza causalidad; las relaciones necesitan origen y
confianza.

El criterio técnico cambia si faltan datos de versionado. Por ejemplo, un evento sin
timestamp confiable puede representar una observación aislada o una actividad repetida; una
alerta sin identificador estable de dispositivo puede unir por error equipos diferentes.
Antes de escribir una conclusión conviene comprobar procedencia, alcance y ventana temporal.

> **Nota de criterio profesional.** No alcanza con reconocer la palabra «Relaciones». Una investigación defensiva exige
> definir qué observación lo demuestra y qué dato faltaría para descartarlo. Cuanto más
> importante sea el activo, mayor debe ser el cuidado al documentar incertidumbre.

#### Patrones

La sintaxis de patrones STIX describe condiciones sobre observables; no equivale
automáticamente a una consulta SIEM.

En los informes suelen aparecer decisiones como registrar, investigar, descartar o escalar.
Con patrones, cada decisión necesita una razón comprobable: quién generó el dato, qué
actividad representa, qué explicación benigna es plausible y cuáles son las restricciones del
entorno.

#### TAXII 2.1

Colecciones, descubrimiento y autenticación organizan intercambio entre productores y
consumidores.

Pensándolo desde el trabajo diario, taxii 2.1 se vuelve relevante cuando un analista tiene
que conectar STIX con TAXII. El trabajo empieza con la pregunta exacta que se intenta
responder y con la identificación de los registros disponibles. El resultado no debería
depender de que un nombre de producto o un indicador coincida de casualidad.

#### Versionado

Los objetos se actualizan; conviene evitar duplicar versiones y perder trazabilidad.

El criterio técnico cambia si faltan datos de versionado. Por ejemplo, un evento sin
timestamp confiable puede representar una observación aislada o una actividad repetida; una
alerta sin identificador estable de dispositivo puede unir por error equipos diferentes.
Antes de escribir una conclusión conviene comprobar procedencia, alcance y ventana temporal.

> **Nota de criterio profesional.** No alcanza con reconocer la palabra «Versionado». Una investigación defensiva exige
> definir qué observación lo demuestra y qué dato faltaría para descartarlo. Cuanto más
> importante sea el activo, mayor debe ser el cuidado al documentar incertidumbre.

#### Sanitización

Antes de exportar se revisan credenciales, IP internas, nombres de personas y restricciones
TLP.

En los informes suelen aparecer decisiones como registrar, investigar, descartar o escalar.
Con sanitización, cada decisión necesita una razón comprobable: quién generó el dato, qué
actividad representa, qué explicación benigna es plausible y cuáles son las restricciones del
entorno.

### Comparación que conviene tener clara

| Modelo de datos | Canal de intercambio | Diferencia para la investigación |
|---|---|---|
| Foco inmediato en su propio contexto | Foco en relaciones y corroboración | Un documento STIX puede circular por distintos medios; TAXII define una forma interoperable de consultarlo. |
| A menudo basta para una búsqueda inicial | Necesita explicar contexto y límites | No usar una coincidencia sin identificar la fuente y la fecha |
| Puede tener buena precisión local | Puede aportar más resistencia a cambios de infraestructura | La decisión depende de visibilidad y de riesgo, no del nombre del modelo |

La diferencia entre **modelo de datos** y **canal de intercambio** importa porque conduce a
decisiones distintas. Un buen informe conserva ambas perspectivas cuando aportan valor y
explica si una se apoya en evidencia más fuerte que la otra.

### Situaciones resueltas

#### Caso 11.1 — Indicador obsoleto (simulado)

Una colección TAXII devuelve una URL reportada como maliciosa hace dos años.

**Datos disponibles.** No hay campo confiable de expiración y el dominio ahora sirve
contenido legítimo.

**Resolución.** Se mantiene como referencia histórica y no se dispara un bloqueo automático.

| Elemento | Valor del caso | Interpretación |
|---|---|---|
| Señal inicial | Indicador obsoleto | Punto de partida; no es una conclusión |
| Contraste disponible | No hay campo confiable de expiración y el dominio ahora sirve contenido legítimo. | Permite apoyar o debilitar la hipótesis |
| Decisión | Se mantiene como referencia histórica y no se dispara un bloqueo automático. | Acción proporcionada a la evidencia |

#### Caso 11.2 — Relación ambigua (simulado)

Un STIX bundle relaciona un malware con un actor sin citar observaciones.

**Datos disponibles.** La relación tiene confianza baja y proviene de un proveedor indirecto.

**Resolución.** Se conserva con nota de procedencia; el informe no atribuye las muestras a
ese actor.

### Una decisión operativa que vale la pena practicar

Una técnica aparece en un reporte y se busca en el SIEM. Si la consulta está vacía, primero
se debe comprobar que el canal se esté recibiendo, que el período esté bien elegido y que los
campos estén poblados.

El formato estructurado no garantiza que dos sistemas entiendan igual la confianza, la
vigencia o el sentido de una relación. Hace falta un contrato de datos explícito.

---

## Bloque 12 — Fundamentos de Threat Hunting

Hunting no es revisar cada alerta más a fondo. Es salir a buscar comportamientos cuya
presencia todavía no disparó una detección, guiados por una hipótesis y una pregunta
delimitada.

En este bloque se trabajan hipótesis, alcance, cobertura. La intención es comprender las
relaciones entre estos conceptos, reconocer sus límites y decidir con evidencia, sin
transformar una coincidencia en una afirmación automática de compromiso.

### Mapa conceptual del bloque

```mermaid
flowchart TD
    A["Fundamentos de Threat Hunting"]
    N0["Proactivo vs reactivo"]
    A --> N0
    N1["Hipótesis"]
    A --> N1
    N2["Riesgo de confirmación"]
    A --> N2
    N3["Alcance"]
    A --> N3
    N4["Evidencia negativa"]
    A --> N4
    N5["Resultados útiles"]
    A --> N5
    N0 --> D["Evaluar evidencia y tomar decisiones"]
    N5 --> D
```

### Desarrollo técnico

#### Proactivo vs. reactivo

El SOC responde a señales conocidas; hunting busca actividad potencialmente oculta, aunque
ambas disciplinas comparten datos.

Pensándolo desde el trabajo diario, proactivo vs. reactivo se vuelve relevante cuando un
analista tiene que conectar hipótesis con alcance. El trabajo empieza con la pregunta exacta
que se intenta responder y con la identificación de los registros disponibles. El resultado
no debería depender de que un nombre de producto o un indicador coincida de casualidad.

#### Hipótesis

Debe indicar comportamiento, entorno, fuente y criterio para aceptar o rechazar resultados.

El criterio técnico cambia si faltan datos de cobertura. Por ejemplo, un evento sin timestamp
confiable puede representar una observación aislada o una actividad repetida; una alerta sin
identificador estable de dispositivo puede unir por error equipos diferentes. Antes de
escribir una conclusión conviene comprobar procedencia, alcance y ventana temporal.

> **Nota de criterio profesional.** No alcanza con reconocer la palabra «Hipótesis». Una investigación defensiva exige
> definir qué observación lo demuestra y qué dato faltaría para descartarlo. Cuanto más
> importante sea el activo, mayor debe ser el cuidado al documentar incertidumbre.

#### Riesgo de confirmación

La búsqueda puede encontrar anomalías sin que sean adversarias; el analista debe considerar
explicaciones legítimas.

En los informes suelen aparecer decisiones como registrar, investigar, descartar o escalar.
Con riesgo de confirmación, cada decisión necesita una razón comprobable: quién generó el
dato, qué actividad representa, qué explicación benigna es plausible y cuáles son las
restricciones del entorno.

#### Alcance

Definir período, sistemas, cuentas y fuentes evita búsquedas interminables.

Pensándolo desde el trabajo diario, alcance se vuelve relevante cuando un analista tiene que
conectar hipótesis con alcance. El trabajo empieza con la pregunta exacta que se intenta
responder y con la identificación de los registros disponibles. El resultado no debería
depender de que un nombre de producto o un indicador coincida de casualidad.

#### Evidencia negativa

No observar no equivale a demostrar ausencia si la telemetría no cubre la técnica.

El criterio técnico cambia si faltan datos de cobertura. Por ejemplo, un evento sin timestamp
confiable puede representar una observación aislada o una actividad repetida; una alerta sin
identificador estable de dispositivo puede unir por error equipos diferentes. Antes de
escribir una conclusión conviene comprobar procedencia, alcance y ventana temporal.

> **Nota de criterio profesional.** No alcanza con reconocer la palabra «Evidencia negativa». Una investigación defensiva
> exige definir qué observación lo demuestra y qué dato faltaría para descartarlo. Cuanto
> más importante sea el activo, mayor debe ser el cuidado al documentar incertidumbre.

#### Resultados útiles

Un hunting puede hallar una amenaza, mejorar una detección o descubrir una brecha de logging.

En los informes suelen aparecer decisiones como registrar, investigar, descartar o escalar.
Con resultados útiles, cada decisión necesita una razón comprobable: quién generó el dato,
qué actividad representa, qué explicación benigna es plausible y cuáles son las restricciones
del entorno.

### Comparación que conviene tener clara

| Alerta que llega | Hipótesis que busca | Diferencia para la investigación |
|---|---|---|
| Foco inmediato en su propio contexto | Foco en relaciones y corroboración | En el primero hay una señal de partida; en el segundo se diseña la búsqueda antes de observar el resultado. |
| A menudo basta para una búsqueda inicial | Necesita explicar contexto y límites | No usar una coincidencia sin identificar la fuente y la fecha |
| Puede tener buena precisión local | Puede aportar más resistencia a cambios de infraestructura | La decisión depende de visibilidad y de riesgo, no del nombre del modelo |

La diferencia entre **alerta que llega** y **hipótesis que busca** importa porque conduce a
decisiones distintas. Un buen informe conserva ambas perspectivas cuando aportan valor y
explica si una se apoya en evidencia más fuerte que la otra.

### Situaciones resueltas

#### Caso 12.1 — Persistencia sin alertas (simulado)

El hunter plantea que tareas programadas creadas fuera de ventanas de cambio podrían ocultar
persistencia.

**Datos disponibles.** Una tarea nueva aparece en un host de desarrollo, firmada por una
herramienta empresarial y asociada a un ticket de despliegue.

**Resolución.** Se documenta actividad legítima; se mejora la lista de mantenimientos para la
detección.

| Elemento | Valor del caso | Interpretación |
|---|---|---|
| Señal inicial | Persistencia sin alertas | Punto de partida; no es una conclusión |
| Contraste disponible | Una tarea nueva aparece en un host de desarrollo, firmada por una herramienta empresarial y asociada a un | Permite apoyar o debilitar la hipótesis |
| Decisión | Se documenta actividad legítima; se mejora la lista de mantenimientos para la detección. | Acción proporcionada a la evidencia |

#### Caso 12.2 — Búsqueda inconclusa (simulado)

Se investiga acceso remoto desde ubicaciones anómalas.

**Datos disponibles.** Los datos históricos sólo se conservaron siete días y la hipótesis
cubre un mes.

**Resolución.** No se concluye que no hubo acceso; se registra la limitación y se recomienda
ampliar retención.

### Relación con un acontecimiento documentado

**Operation Endgame (noviembre de 2025).** Europol informó una nueva fase entre el 10 y 13 de
noviembre de 2025, con desarticulación de infraestructura vinculada a malware, infostealers y
botnets. Es un buen ejemplo del ciclo de vida cambiante de los IOC.

Fuente primaria o institucional: [Operation Endgame (noviembre de 2025)](https://www.europol.europa.eu/media-press/newsroom/news/end-of-game-for-cybercrime-infrastructure-1025-servers-taken-down).

Es importante distinguir los hechos publicados sobre esa operación de nuestros casos
simulados. La similitud de una técnica aporta una hipótesis de investigación, pero no
autoriza a adjudicar un incidente interno a un grupo de amenazas.

---

## Bloque 13 — Hunting basado en hipótesis

Una hipótesis útil tiene un mecanismo y una forma de refutarla. “Busquemos cosas raras”
genera volumen; “una cuenta recién recuperada accedió a datos sensibles desde una sesión
nueva” orienta la investigación.

En este bloque se trabajan falsación, baseline, contexto. La intención es comprender las
relaciones entre estos conceptos, reconocer sus límites y decidir con evidencia, sin
transformar una coincidencia en una afirmación automática de compromiso.

### Mapa conceptual del bloque

```mermaid
flowchart TD
    A["Hunting basado en hipótesis"]
    N0["Hipótesis falsable"]
    A --> N0
    N1["Variables"]
    A --> N1
    N2["Grupos de control"]
    A --> N2
    N3["Baselines"]
    A --> N3
    N4["Ventanas y frecuencia"]
    A --> N4
    N5["Iteración"]
    A --> N5
    N0 --> D["Evaluar evidencia y tomar decisiones"]
    N5 --> D
```

### Desarrollo técnico

#### Hipótesis falsable

Escribir las observaciones que fortalecerían y debilitarían la idea.

Pensándolo desde el trabajo diario, hipótesis falsable se vuelve relevante cuando un analista
tiene que conectar falsación con baseline. El trabajo empieza con la pregunta exacta que se
intenta responder y con la identificación de los registros disponibles. El resultado no
debería depender de que un nombre de producto o un indicador coincida de casualidad.

#### Variables

Separar identidad, tiempo, dispositivo, recurso y acción permite correlación razonable.

El criterio técnico cambia si faltan datos de contexto. Por ejemplo, un evento sin timestamp
confiable puede representar una observación aislada o una actividad repetida; una alerta sin
identificador estable de dispositivo puede unir por error equipos diferentes. Antes de
escribir una conclusión conviene comprobar procedencia, alcance y ventana temporal.

> **Nota de criterio profesional.** No alcanza con reconocer la palabra «Variables». Una investigación defensiva exige
> definir qué observación lo demuestra y qué dato faltaría para descartarlo. Cuanto más
> importante sea el activo, mayor debe ser el cuidado al documentar incertidumbre.

#### Grupos de control

Comparar con equipos equivalentes reduce falsos positivos por mantenimiento o automatización.

En los informes suelen aparecer decisiones como registrar, investigar, descartar o escalar.
Con grupos de control, cada decisión necesita una razón comprobable: quién generó el dato,
qué actividad representa, qué explicación benigna es plausible y cuáles son las restricciones
del entorno.

#### Baselines

Una desviación estadística no es malicia, pero puede guiar dónde mirar.

Pensándolo desde el trabajo diario, baselines se vuelve relevante cuando un analista tiene
que conectar falsación con baseline. El trabajo empieza con la pregunta exacta que se intenta
responder y con la identificación de los registros disponibles. El resultado no debería
depender de que un nombre de producto o un indicador coincida de casualidad.

#### Ventanas y frecuencia

Una secuencia de pocos minutos merece interpretación diferente de un patrón recurrente por
semanas.

El criterio técnico cambia si faltan datos de contexto. Por ejemplo, un evento sin timestamp
confiable puede representar una observación aislada o una actividad repetida; una alerta sin
identificador estable de dispositivo puede unir por error equipos diferentes. Antes de
escribir una conclusión conviene comprobar procedencia, alcance y ventana temporal.

> **Nota de criterio profesional.** No alcanza con reconocer la palabra «Ventanas y frecuencia». Una investigación defensiva
> exige definir qué observación lo demuestra y qué dato faltaría para descartarlo. Cuanto
> más importante sea el activo, mayor debe ser el cuidado al documentar incertidumbre.

#### Iteración

La hipótesis se ajusta con evidencia; no se cambia retroactivamente para aparentar éxito.

En los informes suelen aparecer decisiones como registrar, investigar, descartar o escalar.
Con iteración, cada decisión necesita una razón comprobable: quién generó el dato, qué
actividad representa, qué explicación benigna es plausible y cuáles son las restricciones del
entorno.

### Comparación que conviene tener clara

| Hipótesis amplia | Hipótesis comprobable | Diferencia para la investigación |
|---|---|---|
| Foco inmediato en su propio contexto | Foco en relaciones y corroboración | La segunda delimita qué registros, período y relación entre eventos se requieren. |
| A menudo basta para una búsqueda inicial | Necesita explicar contexto y límites | No usar una coincidencia sin identificar la fuente y la fecha |
| Puede tener buena precisión local | Puede aportar más resistencia a cambios de infraestructura | La decisión depende de visibilidad y de riesgo, no del nombre del modelo |

La diferencia entre **hipótesis amplia** y **hipótesis comprobable** importa porque conduce a
decisiones distintas. Un buen informe conserva ambas perspectivas cuando aportan valor y
explica si una se apoya en evidencia más fuerte que la otra.

### Situaciones resueltas

#### Caso 13.1 — Nueva credencial MFA (simulado)

Tras recuperarse una cuenta, se inscribe un nuevo dispositivo MFA y ocurre acceso masivo a
archivos.

**Datos disponibles.** Los registros de soporte confirman recuperación no solicitada; la
sesión proviene de equipo no administrado.

**Resolución.** La hipótesis de cuenta comprometida gana fuerza y se escala para respuesta de
identidad.

| Elemento | Valor del caso | Interpretación |
|---|---|---|
| Señal inicial | Nueva credencial MFA | Punto de partida; no es una conclusión |
| Contraste disponible | Los registros de soporte confirman recuperación no solicitada; la sesión proviene de equipo no administra | Permite apoyar o debilitar la hipótesis |
| Decisión | La hipótesis de cuenta comprometida gana fuerza y se escala para respuesta de identidad. | Acción proporcionada a la evidencia |

#### Caso 13.2 — Patrón de automatización (simulado)

Un servicio hace accesos a las 03:00 desde una IP diferente.

**Datos disponibles.** La rotación coincide con failover documentado y tokens de una
identidad administrada.

**Resolución.** Se considera operativo; se registra excepción contextual acotada, no una
exclusión general.

### Una decisión operativa que vale la pena practicar

Antes de ejecutar un hunting, se valida que las fuentes registran el comportamiento
propuesto. Si falta la telemetría, se documenta la brecha y se evita declarar la hipótesis
como refutada.

La investigación gana fuerza cuando expresa lo que espera encontrar y lo que la refutaría.
Eso es más confiable que seleccionar únicamente eventos que confirmen una idea.

---

## Bloque 14 — Threat Hunting con Splunk, Sentinel y Wazuh

La búsqueda depende menos del logo del SIEM que de tener los campos necesarios. SPL y KQL
expresan ideas similares con operadores distintos; Wazuh mezcla reglas, eventos e indexación.

En este bloque se trabajan KQL, SPL, datos. La intención es comprender las relaciones entre
estos conceptos, reconocer sus límites y decidir con evidencia, sin transformar una
coincidencia en una afirmación automática de compromiso.

### Mapa conceptual del bloque

```mermaid
flowchart TD
    A["Threat Hunting con Splunk, Sentinel y Wazuh"]
    N0["SPL"]
    A --> N0
    N1["KQL"]
    A --> N1
    N2["Wazuh"]
    A --> N2
    N3["Problemas de esquema"]
    A --> N3
    N4["Resultados vacíos"]
    A --> N4
    N5["Validación"]
    A --> N5
    N0 --> D["Evaluar evidencia y tomar decisiones"]
    N5 --> D
```

### Desarrollo técnico

#### SPL

Buscar datasets, agrupar por campos, contar entidades, usar estadísticas y ventanas
temporales.

Pensándolo desde el trabajo diario, spl se vuelve relevante cuando un analista tiene que
conectar KQL con SPL. El trabajo empieza con la pregunta exacta que se intenta responder y
con la identificación de los registros disponibles. El resultado no debería depender de que
un nombre de producto o un indicador coincida de casualidad.

#### KQL

Filtrar con where, sumarizar con summarize y unir datos cuando las claves y los tiempos lo
permiten.

El criterio técnico cambia si faltan datos de datos. Por ejemplo, un evento sin timestamp
confiable puede representar una observación aislada o una actividad repetida; una alerta sin
identificador estable de dispositivo puede unir por error equipos diferentes. Antes de
escribir una conclusión conviene comprobar procedencia, alcance y ventana temporal.

> **Nota de criterio profesional.** No alcanza con reconocer la palabra «KQL». Una investigación defensiva exige definir qué
> observación lo demuestra y qué dato faltaría para descartarlo. Cuanto más importante sea
> el activo, mayor debe ser el cuidado al documentar incertidumbre.

#### Wazuh

Investigar alertas de agentes, FIM, decoders, inventario y correlaciones con datos indexados.

En los informes suelen aparecer decisiones como registrar, investigar, descartar o escalar.
Con wazuh, cada decisión necesita una razón comprobable: quién generó el dato, qué actividad
representa, qué explicación benigna es plausible y cuáles son las restricciones del entorno.

#### Problemas de esquema

El mismo evento puede estar en SecurityEvent, WindowsEvent, tabla propia o índice distinto.

Pensándolo desde el trabajo diario, problemas de esquema se vuelve relevante cuando un
analista tiene que conectar KQL con SPL. El trabajo empieza con la pregunta exacta que se
intenta responder y con la identificación de los registros disponibles. El resultado no
debería depender de que un nombre de producto o un indicador coincida de casualidad.

#### Resultados vacíos

Primero revisar cobertura, rango, tabla, parseo y permisos antes de concluir que no hubo
actividad.

El criterio técnico cambia si faltan datos de datos. Por ejemplo, un evento sin timestamp
confiable puede representar una observación aislada o una actividad repetida; una alerta sin
identificador estable de dispositivo puede unir por error equipos diferentes. Antes de
escribir una conclusión conviene comprobar procedencia, alcance y ventana temporal.

> **Nota de criterio profesional.** No alcanza con reconocer la palabra «Resultados vacíos». Una investigación defensiva
> exige definir qué observación lo demuestra y qué dato faltaría para descartarlo. Cuanto
> más importante sea el activo, mayor debe ser el cuidado al documentar incertidumbre.

#### Validación

La consulta debe probarse con eventos conocidos y negativos benignos.

En los informes suelen aparecer decisiones como registrar, investigar, descartar o escalar.
Con validación, cada decisión necesita una razón comprobable: quién generó el dato, qué
actividad representa, qué explicación benigna es plausible y cuáles son las restricciones del
entorno.

### Comparación que conviene tener clara

| Consulta correcta | Fuente insuficiente | Diferencia para la investigación |
|---|---|---|
| Foco inmediato en su propio contexto | Foco en relaciones y corroboración | Una sintaxis impecable no resuelve la ausencia de comandos, DNS o eventos de identidad. |
| A menudo basta para una búsqueda inicial | Necesita explicar contexto y límites | No usar una coincidencia sin identificar la fuente y la fecha |
| Puede tener buena precisión local | Puede aportar más resistencia a cambios de infraestructura | La decisión depende de visibilidad y de riesgo, no del nombre del modelo |

La diferencia entre **consulta correcta** y **fuente insuficiente** importa porque conduce a
decisiones distintas. Un buen informe conserva ambas perspectivas cuando aportan valor y
explica si una se apoya en evidencia más fuerte que la otra.

### Situaciones resueltas

#### Caso 14.1 — Brute force aparente (simulado)

KQL agrupa 42 fallos sobre ocho usuarios desde una IP.

**Datos disponibles.** La IP es un proxy corporativo y los eventos carecen de IP original de
cliente.

**Resolución.** Se reabre la hipótesis con logs de proxy y session ID; no se atribuye
spraying por IP compartida.

| Elemento | Valor del caso | Interpretación |
|---|---|---|
| Señal inicial | Brute force aparente | Punto de partida; no es una conclusión |
| Contraste disponible | La IP es un proxy corporativo y los eventos carecen de IP original de cliente. | Permite apoyar o debilitar la hipótesis |
| Decisión | Se reabre la hipótesis con logs de proxy y session ID; no se atribuye spraying por IP compartida. | Acción proporcionada a la evidencia |

#### Caso 14.2 — Pivote por usuario (simulado)

SPL relaciona inicios de sesión con conexiones de salida de un endpoint.

**Datos disponibles.** El hostname se reutilizó por imagen clonada y no hay GUID de host
estable.

**Resolución.** La correlación queda como indicio parcial y se solicita endpoint ID antes de
concluir.

### Una decisión operativa que vale la pena practicar

La consulta que agrupa por IP detecta concentración de eventos, no necesariamente un origen
físico. Si hay NAT, proxy o gateway, se necesitan campos adicionales.

Una consulta bien escrita puede no devolver nada por una tabla equivocada, campos nulos,
permisos o pérdida de ingesta; todo resultado necesita controles de calidad.

---

## Bloque 15 — Hunting en endpoints y sistemas Windows/Linux

Los endpoints muestran acciones que la red no siempre revela: procesos, argumentos, archivos,
servicios, persistencia, tokens y relaciones entre actividades. Pero cada sensor observa sólo
lo que registró.

En este bloque se trabajan proceso, persistencia, EDR. La intención es comprender las
relaciones entre estos conceptos, reconocer sus límites y decidir con evidencia, sin
transformar una coincidencia en una afirmación automática de compromiso.

### Mapa conceptual del bloque

```mermaid
flowchart TD
    A["Hunting en endpoints y sistemas Windows/Linux"]
    N0["Árboles de procesos"]
    A --> N0
    N1["Persistencia Windows"]
    A --> N1
    N2["Persistencia Linux"]
    A --> N2
    N3["LOLBins"]
    A --> N3
    N4["Memoria y EDR"]
    A --> N4
    N5["Cobertura"]
    A --> N5
    N0 --> D["Evaluar evidencia y tomar decisiones"]
    N5 --> D
```

### Desarrollo técnico

#### Árboles de procesos

Parent-child, GUID, usuario, integridad, hash y tiempos deben correlacionarse.

Pensándolo desde el trabajo diario, árboles de procesos se vuelve relevante cuando un
analista tiene que conectar proceso con persistencia. El trabajo empieza con la pregunta
exacta que se intenta responder y con la identificación de los registros disponibles. El
resultado no debería depender de que un nombre de producto o un indicador coincida de
casualidad.

#### Persistencia Windows

Run keys, tareas, servicios, WMI y carpetas de inicio: distinguir configuración de ejecución.

El criterio técnico cambia si faltan datos de EDR. Por ejemplo, un evento sin timestamp
confiable puede representar una observación aislada o una actividad repetida; una alerta sin
identificador estable de dispositivo puede unir por error equipos diferentes. Antes de
escribir una conclusión conviene comprobar procedencia, alcance y ventana temporal.

> **Nota de criterio profesional.** No alcanza con reconocer la palabra «Persistencia Windows». Una investigación defensiva
> exige definir qué observación lo demuestra y qué dato faltaría para descartarlo. Cuanto
> más importante sea el activo, mayor debe ser el cuidado al documentar incertidumbre.

#### Persistencia Linux

systemd, cron, llaves SSH y archivos de perfil; revisar propietarios y cambios legítimos.

En los informes suelen aparecer decisiones como registrar, investigar, descartar o escalar.
Con persistencia linux, cada decisión necesita una razón comprobable: quién generó el dato,
qué actividad representa, qué explicación benigna es plausible y cuáles son las restricciones
del entorno.

#### LOLBins

Herramientas firmadas del sistema pueden usarse para administración o abuso.

Pensándolo desde el trabajo diario, lolbins se vuelve relevante cuando un analista tiene que
conectar proceso con persistencia. El trabajo empieza con la pregunta exacta que se intenta
responder y con la identificación de los registros disponibles. El resultado no debería
depender de que un nombre de producto o un indicador coincida de casualidad.

#### Memoria y EDR

Memoria permite hipótesis sobre procesos en ejecución; la colección altera estado y requiere
autorización.

El criterio técnico cambia si faltan datos de EDR. Por ejemplo, un evento sin timestamp
confiable puede representar una observación aislada o una actividad repetida; una alerta sin
identificador estable de dispositivo puede unir por error equipos diferentes. Antes de
escribir una conclusión conviene comprobar procedencia, alcance y ventana temporal.

> **Nota de criterio profesional.** No alcanza con reconocer la palabra «Memoria y EDR». Una investigación defensiva exige
> definir qué observación lo demuestra y qué dato faltaría para descartarlo. Cuanto más
> importante sea el activo, mayor debe ser el cuidado al documentar incertidumbre.

#### Cobertura

Sysmon sin ciertas reglas no genera todos los eventos; un EDR apagado produce un vacío.

En los informes suelen aparecer decisiones como registrar, investigar, descartar o escalar.
Con cobertura, cada decisión necesita una razón comprobable: quién generó el dato, qué
actividad representa, qué explicación benigna es plausible y cuáles son las restricciones del
entorno.

### Comparación que conviene tener clara

| Proceso inusual | Proceso malicioso | Diferencia para la investigación |
|---|---|---|
| Foco inmediato en su propio contexto | Foco en relaciones y corroboración | Un nombre poco frecuente merece contexto, no sentencia automática. |
| A menudo basta para una búsqueda inicial | Necesita explicar contexto y límites | No usar una coincidencia sin identificar la fuente y la fecha |
| Puede tener buena precisión local | Puede aportar más resistencia a cambios de infraestructura | La decisión depende de visibilidad y de riesgo, no del nombre del modelo |

La diferencia entre **proceso inusual** y **proceso malicioso** importa porque conduce a
decisiones distintas. Un buen informe conserva ambas perspectivas cuando aportan valor y
explica si una se apoya en evidencia más fuerte que la otra.

### Situaciones resueltas

#### Caso 15.1 — Tarea de backup (simulado)

Se creó una tarea nueva ejecutando PowerShell al iniciar sesión.

**Datos disponibles.** La línea de comandos apunta a agente corporativo firmado y coincide
con cambio aprobado.

**Resolución.** Se clasifica como legítima y se mejora el baseline de tareas.

| Elemento | Valor del caso | Interpretación |
|---|---|---|
| Señal inicial | Tarea de backup | Punto de partida; no es una conclusión |
| Contraste disponible | La línea de comandos apunta a agente corporativo firmado y coincide con cambio aprobado. | Permite apoyar o debilitar la hipótesis |
| Decisión | Se clasifica como legítima y se mejora el baseline de tareas. | Acción proporcionada a la evidencia |

#### Caso 15.2 — Servicio no autorizado (simulado)

Un servidor registra nuevo servicio ejecutándose desde carpeta temporal.

**Datos disponibles.** No hay cambio aprobado y el binario es desconocido; después aparecen
conexiones no habituales.

**Resolución.** Se conserva telemetría y se escala de inmediato para investigar persistencia
probable.

### Una decisión operativa que vale la pena practicar

Un proceso hijo atípico es relevante cuando se vincula a usuario, evento de inicio y acciones
posteriores. Una línea de comandos por sí sola no demuestra el objetivo de ejecución.

La relación entre proceso padre, usuario, argumento, reputación y cambios del sistema da más
valor que la presencia aislada de un ejecutable.

---

## Bloque 16 — Hunting en redes: DNS, HTTP, proxy y beaconing

El tráfico aporta secuencias, volúmenes y destinos; sin contexto del proceso o del usuario,
muchas inferencias quedan abiertas. Los metadatos de red no equivalen a contenido claro.

En este bloque se trabajan DNS, flujo, NAT. La intención es comprender las relaciones entre
estos conceptos, reconocer sus límites y decidir con evidencia, sin transformar una
coincidencia en una afirmación automática de compromiso.

### Mapa conceptual del bloque

```mermaid
flowchart TD
    A["Hunting en redes: DNS, HTTP, proxy y beaconin"]
    N0["DNS"]
    A --> N0
    N1["Beaconing"]
    A --> N1
    N2["Proxy"]
    A --> N2
    N3["NAT"]
    A --> N3
    N4["TLS"]
    A --> N4
    N5["Flujos"]
    A --> N5
    N0 --> D["Evaluar evidencia y tomar decisiones"]
    N5 --> D
```

### Desarrollo técnico

#### DNS

Consulta, respuesta, tipo de registro, NXDOMAIN, resolvers y caché ayudan a distinguir
patrones.

Pensándolo desde el trabajo diario, dns se vuelve relevante cuando un analista tiene que
conectar DNS con flujo. El trabajo empieza con la pregunta exacta que se intenta responder y
con la identificación de los registros disponibles. El resultado no debería depender de que
un nombre de producto o un indicador coincida de casualidad.

#### Beaconing

Regularidad temporal puede indicar automatización legítima o C2; el jitter y retransmisión
complican intervalos.

El criterio técnico cambia si faltan datos de NAT. Por ejemplo, un evento sin timestamp
confiable puede representar una observación aislada o una actividad repetida; una alerta sin
identificador estable de dispositivo puede unir por error equipos diferentes. Antes de
escribir una conclusión conviene comprobar procedencia, alcance y ventana temporal.

> **Nota de criterio profesional.** No alcanza con reconocer la palabra «Beaconing». Una investigación defensiva exige
> definir qué observación lo demuestra y qué dato faltaría para descartarlo. Cuanto más
> importante sea el activo, mayor debe ser el cuidado al documentar incertidumbre.

#### Proxy

Usuario, URL, método, código HTTP, bytes y User-Agent aportan contexto si el sistema los
conserva.

En los informes suelen aparecer decisiones como registrar, investigar, descartar o escalar.
Con proxy, cada decisión necesita una razón comprobable: quién generó el dato, qué actividad
representa, qué explicación benigna es plausible y cuáles son las restricciones del entorno.

#### NAT

Una IP pública puede representar muchos equipos; correlacionar puerto y tiempo cuando haya
registros.

Pensándolo desde el trabajo diario, nat se vuelve relevante cuando un analista tiene que
conectar DNS con flujo. El trabajo empieza con la pregunta exacta que se intenta responder y
con la identificación de los registros disponibles. El resultado no debería depender de que
un nombre de producto o un indicador coincida de casualidad.

#### TLS

SNI y certificados pueden orientar pero no siempre estar disponibles; el cifrado limita
visibilidad.

El criterio técnico cambia si faltan datos de NAT. Por ejemplo, un evento sin timestamp
confiable puede representar una observación aislada o una actividad repetida; una alerta sin
identificador estable de dispositivo puede unir por error equipos diferentes. Antes de
escribir una conclusión conviene comprobar procedencia, alcance y ventana temporal.

> **Nota de criterio profesional.** No alcanza con reconocer la palabra «TLS». Una investigación defensiva exige definir qué
> observación lo demuestra y qué dato faltaría para descartarlo. Cuanto más importante sea
> el activo, mayor debe ser el cuidado al documentar incertidumbre.

#### Flujos

Volumen saliente, periodicidad y destino orientan hipótesis de exfiltración sin probar el
contenido.

En los informes suelen aparecer decisiones como registrar, investigar, descartar o escalar.
Con flujos, cada decisión necesita una razón comprobable: quién generó el dato, qué actividad
representa, qué explicación benigna es plausible y cuáles son las restricciones del entorno.

### Comparación que conviene tener clara

| Periodicidad | C2 confirmado | Diferencia para la investigación |
|---|---|---|
| Foco inmediato en su propio contexto | Foco en relaciones y corroboración | La regularidad es una propiedad de tráfico, no una etiqueta de culpabilidad. |
| A menudo basta para una búsqueda inicial | Necesita explicar contexto y límites | No usar una coincidencia sin identificar la fuente y la fecha |
| Puede tener buena precisión local | Puede aportar más resistencia a cambios de infraestructura | La decisión depende de visibilidad y de riesgo, no del nombre del modelo |

La diferencia entre **periodicidad** y **c2 confirmado** importa porque conduce a decisiones
distintas. Un buen informe conserva ambas perspectivas cuando aportan valor y explica si una
se apoya en evidencia más fuerte que la otra.

### Situaciones resueltas

#### Caso 16.1 — Beacon benigno (simulado)

Un host consulta una API cada 60 segundos y lo hace a la misma hora durante semanas.

**Datos disponibles.** El proceso corresponde a un monitor autorizado con configuración
documentada.

**Resolución.** Se considera tráfico esperado; se conserva el patrón como contraejemplo para
futuras reglas.

| Elemento | Valor del caso | Interpretación |
|---|---|---|
| Señal inicial | Beacon benigno | Punto de partida; no es una conclusión |
| Contraste disponible | El proceso corresponde a un monitor autorizado con configuración documentada. | Permite apoyar o debilitar la hipótesis |
| Decisión | Se considera tráfico esperado; se conserva el patrón como contraejemplo para futuras reglas. | Acción proporcionada a la evidencia |

#### Caso 16.2 — Destino sospechoso (simulado)

Un servidor sensible envía grandes volúmenes a almacenamiento externo no aprobado tras
consulta DNS nueva.

**Datos disponibles.** Los logs del proceso muestran compresión previa, pero no hay contenido
de transferencia recuperable.

**Resolución.** Se escala por posible exfiltración, expresando con precisión que el contenido
no está demostrado.

### Relación con un acontecimiento documentado

**Operation Endgame (mayo de 2024).** La operación internacional comenzó el 28 de mayo de
2024 y apuntó a infraestructura criminal utilizada por familias de loaders y droppers. El
anuncio del FBI relata interrupciones de servidores. El caso enseña por qué los indicadores
de infraestructura tienen vigencia temporal.

Fuente primaria o institucional: [Operation Endgame (mayo de 2024)](https://www.fbi.gov/news/press-releases/operation-endgame-coordinated-worldwide-law-enforcement-action-against-network-of-cybercriminals).

Es importante distinguir los hechos publicados sobre esa operación de nuestros casos
simulados. La similitud de una técnica aporta una hipótesis de investigación, pero no
autoriza a adjudicar un incidente interno a un grupo de amenazas.

### Una decisión operativa que vale la pena practicar

Una descarga SaaS se interpreta junto a permisos, dispositivo, sesión y baseline. Sin ese
contexto, el volumen es una señal para revisar, no una prueba de robo.

Ver tráfico TLS o conexiones periódicas no da acceso directo al contenido ni demuestra
intención. La unión con identidad y proceso es lo que permite avanzar.

---

## Bloque 17 — Hunting en nube e identidades

En cloud las identidades y las APIs son el plano de control. Un ataque puede no dejar un
ejecutable en un endpoint: puede consistir en sesiones, consentimientos, llaves y cambios de
políticas.

En este bloque se trabajan identidad, token, auditoría. La intención es comprender las
relaciones entre estos conceptos, reconocer sus límites y decidir con evidencia, sin
transformar una coincidencia en una afirmación automática de compromiso.

### Mapa conceptual del bloque

```mermaid
flowchart TD
    A["Hunting en nube e identidades"]
    N0["IAM y privilegios"]
    A --> N0
    N1["Sesiones y tokens"]
    A --> N1
    N2["Audit logs"]
    A --> N2
    N3["Acceso a datos"]
    A --> N3
    N4["Controles preventivos"]
    A --> N4
    N5["Responsabilidad compartida"]
    A --> N5
    N0 --> D["Evaluar evidencia y tomar decisiones"]
    N5 --> D
```

### Desarrollo técnico

#### IAM y privilegios

Revisar elevaciones, grupos, roles asumidos, cuentas de servicio y cambios de política.

Pensándolo desde el trabajo diario, iam y privilegios se vuelve relevante cuando un analista
tiene que conectar identidad con token. El trabajo empieza con la pregunta exacta que se
intenta responder y con la identificación de los registros disponibles. El resultado no
debería depender de que un nombre de producto o un indicador coincida de casualidad.

#### Sesiones y tokens

El éxito de MFA no confirma legitimidad; tokens robados y consentimientos abusivos alteran el
análisis.

El criterio técnico cambia si faltan datos de auditoría. Por ejemplo, un evento sin timestamp
confiable puede representar una observación aislada o una actividad repetida; una alerta sin
identificador estable de dispositivo puede unir por error equipos diferentes. Antes de
escribir una conclusión conviene comprobar procedencia, alcance y ventana temporal.

> **Nota de criterio profesional.** No alcanza con reconocer la palabra «Sesiones y tokens». Una investigación defensiva
> exige definir qué observación lo demuestra y qué dato faltaría para descartarlo. Cuanto
> más importante sea el activo, mayor debe ser el cuidado al documentar incertidumbre.

#### Audit logs

CloudTrail, Azure Activity y registros de identidad tienen distintos alcances y retenciones.

En los informes suelen aparecer decisiones como registrar, investigar, descartar o escalar.
Con audit logs, cada decisión necesita una razón comprobable: quién generó el dato, qué
actividad representa, qué explicación benigna es plausible y cuáles son las restricciones del
entorno.

#### Acceso a datos

Descargas masivas o listados de buckets requieren baseline, tipo de cuenta y motivo de
negocio.

Pensándolo desde el trabajo diario, acceso a datos se vuelve relevante cuando un analista
tiene que conectar identidad con token. El trabajo empieza con la pregunta exacta que se
intenta responder y con la identificación de los registros disponibles. El resultado no
debería depender de que un nombre de producto o un indicador coincida de casualidad.

#### Controles preventivos

Least privilege, MFA resistente a phishing y políticas condicionales reducen oportunidades.

El criterio técnico cambia si faltan datos de auditoría. Por ejemplo, un evento sin timestamp
confiable puede representar una observación aislada o una actividad repetida; una alerta sin
identificador estable de dispositivo puede unir por error equipos diferentes. Antes de
escribir una conclusión conviene comprobar procedencia, alcance y ventana temporal.

> **Nota de criterio profesional.** No alcanza con reconocer la palabra «Controles preventivos». Una investigación defensiva
> exige definir qué observación lo demuestra y qué dato faltaría para descartarlo. Cuanto
> más importante sea el activo, mayor debe ser el cuidado al documentar incertidumbre.

#### Responsabilidad compartida

La disponibilidad de un log no implica que esté habilitado, retenido ni asociado a la cuenta
correcta.

En los informes suelen aparecer decisiones como registrar, investigar, descartar o escalar.
Con responsabilidad compartida, cada decisión necesita una razón comprobable: quién generó el
dato, qué actividad representa, qué explicación benigna es plausible y cuáles son las
restricciones del entorno.

### Comparación que conviene tener clara

| Control plane | Data plane | Diferencia para la investigación |
|---|---|---|
| Foco inmediato en su propio contexto | Foco en relaciones y corroboración | Cambiar permisos y descargar archivos son acciones diferentes, registradas por fuentes distintas. |
| A menudo basta para una búsqueda inicial | Necesita explicar contexto y límites | No usar una coincidencia sin identificar la fuente y la fecha |
| Puede tener buena precisión local | Puede aportar más resistencia a cambios de infraestructura | La decisión depende de visibilidad y de riesgo, no del nombre del modelo |

La diferencia entre **control plane** y **data plane** importa porque conduce a decisiones
distintas. Un buen informe conserva ambas perspectivas cuando aportan valor y explica si una
se apoya en evidencia más fuerte que la otra.

### Situaciones resueltas

#### Caso 17.1 — Consentimiento OAuth (simulado)

Un usuario concede permisos amplios a una aplicación desconocida tras recibir un correo.

**Datos disponibles.** Logs muestran consentimiento nuevo y acceso a correo posterior desde
app no administrada.

**Resolución.** Se escala por abuso potencial de permisos y se revisan tokens y alcance de
acceso.

| Elemento | Valor del caso | Interpretación |
|---|---|---|
| Señal inicial | Consentimiento OAuth | Punto de partida; no es una conclusión |
| Contraste disponible | Logs muestran consentimiento nuevo y acceso a correo posterior desde app no administrada. | Permite apoyar o debilitar la hipótesis |
| Decisión | Se escala por abuso potencial de permisos y se revisan tokens y alcance de acceso. | Acción proporcionada a la evidencia |

#### Caso 17.2 — Login inesperado (simulado)

Aparece acceso desde otra región en un usuario ejecutivo.

**Datos disponibles.** El proveedor de VPN corporativa cambió punto de salida y hay
correlación con dispositivo confiable.

**Resolución.** Se descarta indicador geográfico aislado y se documenta evidencia de sesión
legítima.

### Una decisión operativa que vale la pena practicar

El hallazgo sólo se vuelve detección cuando existe lógica reproducible y pruebas negativas.
No se habilitan bloqueos amplios sin comprobar impacto operativo.

Las acciones de control plane pueden alterar la seguridad sin instalar malware. La auditoría
de sesiones y cambios de permisos debe tener el mismo rigor que el análisis de procesos.

---

## Bloque 18 — Conversión de hallazgos en detecciones

La mejor búsqueda que encuentra una amenaza una sola vez puede no servir si nadie la
convierte en control mantenible. Detection Engineering toma el hallazgo, define cobertura, lo
prueba y mide ruido.

En este bloque se trabajan regla, validación, tuning. La intención es comprender las
relaciones entre estos conceptos, reconocer sus límites y decidir con evidencia, sin
transformar una coincidencia en una afirmación automática de compromiso.

### Mapa conceptual del bloque

```mermaid
flowchart TD
    A["Conversión de hallazgos en detecciones"]
    N0["Definir comportamiento"]
    A --> N0
    N1["Elegir fuentes"]
    A --> N1
    N2["Agrupar"]
    A --> N2
    N3["Probar"]
    A --> N3
    N4["Excepciones"]
    A --> N4
    N5["Revisión continua"]
    A --> N5
    N0 --> D["Evaluar evidencia y tomar decisiones"]
    N5 --> D
```

### Desarrollo técnico

#### Definir comportamiento

Explicar qué secuencia de acciones representa riesgo y cuál es la evidencia mínima.

Pensándolo desde el trabajo diario, definir comportamiento se vuelve relevante cuando un
analista tiene que conectar regla con validación. El trabajo empieza con la pregunta exacta
que se intenta responder y con la identificación de los registros disponibles. El resultado
no debería depender de que un nombre de producto o un indicador coincida de casualidad.

#### Elegir fuentes

No pedir a una regla campos que la ingesta no produce.

El criterio técnico cambia si faltan datos de tuning. Por ejemplo, un evento sin timestamp
confiable puede representar una observación aislada o una actividad repetida; una alerta sin
identificador estable de dispositivo puede unir por error equipos diferentes. Antes de
escribir una conclusión conviene comprobar procedencia, alcance y ventana temporal.

> **Nota de criterio profesional.** No alcanza con reconocer la palabra «Elegir fuentes». Una investigación defensiva exige
> definir qué observación lo demuestra y qué dato faltaría para descartarlo. Cuanto más
> importante sea el activo, mayor debe ser el cuidado al documentar incertidumbre.

#### Agrupar

Usuario, host, GUID, sesión y ventanas deben reflejar el fenómeno real.

En los informes suelen aparecer decisiones como registrar, investigar, descartar o escalar.
Con agrupar, cada decisión necesita una razón comprobable: quién generó el dato, qué
actividad representa, qué explicación benigna es plausible y cuáles son las restricciones del
entorno.

#### Probar

Positivos sintéticos y negativos benignos son obligatorios antes de activar en producción.

Pensándolo desde el trabajo diario, probar se vuelve relevante cuando un analista tiene que
conectar regla con validación. El trabajo empieza con la pregunta exacta que se intenta
responder y con la identificación de los registros disponibles. El resultado no debería
depender de que un nombre de producto o un indicador coincida de casualidad.

#### Excepciones

Deben ser estrechas, temporales y documentadas para evitar agujeros de cobertura.

El criterio técnico cambia si faltan datos de tuning. Por ejemplo, un evento sin timestamp
confiable puede representar una observación aislada o una actividad repetida; una alerta sin
identificador estable de dispositivo puede unir por error equipos diferentes. Antes de
escribir una conclusión conviene comprobar procedencia, alcance y ventana temporal.

> **Nota de criterio profesional.** No alcanza con reconocer la palabra «Excepciones». Una investigación defensiva exige
> definir qué observación lo demuestra y qué dato faltaría para descartarlo. Cuanto más
> importante sea el activo, mayor debe ser el cuidado al documentar incertidumbre.

#### Revisión continua

Cambios en esquema, infraestructura o adversarios pueden volver una regla inútil.

En los informes suelen aparecer decisiones como registrar, investigar, descartar o escalar.
Con revisión continua, cada decisión necesita una razón comprobable: quién generó el dato,
qué actividad representa, qué explicación benigna es plausible y cuáles son las restricciones
del entorno.

### Comparación que conviene tener clara

| Regla rápida | Detección mantenible | Diferencia para la investigación |
|---|---|---|
| Foco inmediato en su propio contexto | Foco en relaciones y corroboración | El segundo caso requiere dueño, versión, pruebas, métricas, dependencias y retiro responsable. |
| A menudo basta para una búsqueda inicial | Necesita explicar contexto y límites | No usar una coincidencia sin identificar la fuente y la fecha |
| Puede tener buena precisión local | Puede aportar más resistencia a cambios de infraestructura | La decisión depende de visibilidad y de riesgo, no del nombre del modelo |

La diferencia entre **regla rápida** y **detección mantenible** importa porque conduce a
decisiones distintas. Un buen informe conserva ambas perspectivas cuando aportan valor y
explica si una se apoya en evidencia más fuerte que la otra.

### Situaciones resueltas

#### Caso 18.1 — Regla de spraying (simulado)

Se diseñó alerta por diez fallos desde la misma IP hacia cinco cuentas.

**Datos disponibles.** Un proxy de acceso remoto agrupa usuarios y eleva falsos positivos.

**Resolución.** Se añade contexto de cliente real, diversidad de cuentas y exclusión bien
delimitada; se valida con datos sintéticos.

| Elemento | Valor del caso | Interpretación |
|---|---|---|
| Señal inicial | Regla de spraying | Punto de partida; no es una conclusión |
| Contraste disponible | Un proxy de acceso remoto agrupa usuarios y eleva falsos positivos. | Permite apoyar o debilitar la hipótesis |
| Decisión | Se añade contexto de cliente real, diversidad de cuentas y exclusión bien delimitada; se valida con datos sint | Acción proporcionada a la evidencia |

#### Caso 18.2 — Cambio de versión (simulado)

Una regla Sigma deja de compilar después de una actualización del pipeline.

**Datos disponibles.** El campo CommandLine fue renombrado en el esquema normalizado.

**Resolución.** Se corrige mapeo, se reprocesan pruebas y se registra versión de regla antes
de habilitarla.

### Relación con un acontecimiento documentado

**Scattered Spider (reportes 2023–2025).** MITRE documenta a Scattered Spider y sus tácticas
de ingeniería social, especialmente suplantación de soporte, acceso a cuentas y elusión de
MFA. Una lección transversal es que las identidades y los procesos humanos también son
superficie de ataque.

Fuente primaria o institucional: [Scattered Spider (reportes 2023–2025)](https://attack.mitre.org/groups/G1015/).

Es importante distinguir los hechos publicados sobre esa operación de nuestros casos
simulados. La similitud de una técnica aporta una hipótesis de investigación, pero no
autoriza a adjudicar un incidente interno a un grupo de amenazas.

### Una decisión operativa que vale la pena practicar

El reporte debe separar eventos confirmados, explicación probable y acciones recomendadas. La
seguridad de la redacción depende de no mezclar niveles de certeza.

No alcanza con detectar una vez: la regla necesita dueño, pruebas, cobertura, revisión de
falsos positivos y política de cambios.

---

## Bloque 19 — Métricas, calidad y reporting

CTI y Hunting necesitan demostrar utilidad: no sólo contar reportes publicados, sino medir
decisiones, cobertura de hipótesis, hallazgos revisados y mejoras que siguen funcionando.

En este bloque se trabajan métrica, relevancia, cobertura. La intención es comprender las
relaciones entre estos conceptos, reconocer sus límites y decidir con evidencia, sin
transformar una coincidencia en una afirmación automática de compromiso.

### Mapa conceptual del bloque

```mermaid
flowchart TD
    A["Métricas, calidad y reporting"]
    N0["Precisión y relevancia"]
    A --> N0
    N1["Tiempo de entrega"]
    A --> N1
    N2["Cobertura"]
    A --> N2
    N3["Carga operativa"]
    A --> N3
    N4["Reutilización"]
    A --> N4
    N5["Comunicación"]
    A --> N5
    N0 --> D["Evaluar evidencia y tomar decisiones"]
    N5 --> D
```

### Desarrollo técnico

#### Precisión y relevancia

Cuántos hallazgos justificaron investigación; no mezclar actividad anómala con incidente
confirmado.

Pensándolo desde el trabajo diario, precisión y relevancia se vuelve relevante cuando un
analista tiene que conectar métrica con relevancia. El trabajo empieza con la pregunta exacta
que se intenta responder y con la identificación de los registros disponibles. El resultado
no debería depender de que un nombre de producto o un indicador coincida de casualidad.

#### Tiempo de entrega

Medir desde aparición de un requisito hasta la difusión útil; no confundir con MTTD.

El criterio técnico cambia si faltan datos de cobertura. Por ejemplo, un evento sin timestamp
confiable puede representar una observación aislada o una actividad repetida; una alerta sin
identificador estable de dispositivo puede unir por error equipos diferentes. Antes de
escribir una conclusión conviene comprobar procedencia, alcance y ventana temporal.

> **Nota de criterio profesional.** No alcanza con reconocer la palabra «Tiempo de entrega». Una investigación defensiva
> exige definir qué observación lo demuestra y qué dato faltaría para descartarlo. Cuanto
> más importante sea el activo, mayor debe ser el cuidado al documentar incertidumbre.

#### Cobertura

Cuántas hipótesis pueden probarse según fuentes y retención.

En los informes suelen aparecer decisiones como registrar, investigar, descartar o escalar.
Con cobertura, cada decisión necesita una razón comprobable: quién generó el dato, qué
actividad representa, qué explicación benigna es plausible y cuáles son las restricciones del
entorno.

#### Carga operativa

Una inteligencia que dispara miles de alertas irrelevantes puede empeorar la respuesta.

Pensándolo desde el trabajo diario, carga operativa se vuelve relevante cuando un analista
tiene que conectar métrica con relevancia. El trabajo empieza con la pregunta exacta que se
intenta responder y con la identificación de los registros disponibles. El resultado no
debería depender de que un nombre de producto o un indicador coincida de casualidad.

#### Reutilización

Reportes que producen reglas, mejoras de inventario o decisiones de arquitectura aportan
valor.

El criterio técnico cambia si faltan datos de cobertura. Por ejemplo, un evento sin timestamp
confiable puede representar una observación aislada o una actividad repetida; una alerta sin
identificador estable de dispositivo puede unir por error equipos diferentes. Antes de
escribir una conclusión conviene comprobar procedencia, alcance y ventana temporal.

> **Nota de criterio profesional.** No alcanza con reconocer la palabra «Reutilización». Una investigación defensiva exige
> definir qué observación lo demuestra y qué dato faltaría para descartarlo. Cuanto más
> importante sea el activo, mayor debe ser el cuidado al documentar incertidumbre.

#### Comunicación

Dirección necesita riesgo y acciones; SOC necesita consultas, fuentes y límites.

En los informes suelen aparecer decisiones como registrar, investigar, descartar o escalar.
Con comunicación, cada decisión necesita una razón comprobable: quién generó el dato, qué
actividad representa, qué explicación benigna es plausible y cuáles son las restricciones del
entorno.

### Comparación que conviene tener clara

| Volumen de IOC | Impacto de decisiones | Diferencia para la investigación |
|---|---|---|
| Foco inmediato en su propio contexto | Foco en relaciones y corroboración | Mil observables sin uso pueden aportar menos que una sola hipótesis que expone un control ausente. |
| A menudo basta para una búsqueda inicial | Necesita explicar contexto y límites | No usar una coincidencia sin identificar la fuente y la fecha |
| Puede tener buena precisión local | Puede aportar más resistencia a cambios de infraestructura | La decisión depende de visibilidad y de riesgo, no del nombre del modelo |

La diferencia entre **volumen de ioc** y **impacto de decisiones** importa porque conduce a
decisiones distintas. Un buen informe conserva ambas perspectivas cuando aportan valor y
explica si una se apoya en evidencia más fuerte que la otra.

### Situaciones resueltas

#### Caso 19.1 — Reporte mensual (simulado)

Un equipo publicó 25 informes, pero ninguno modificó detecciones o decisiones.

**Datos disponibles.** La evaluación muestra falta de consumidores definidos y métricas
centradas en producción documental.

**Resolución.** Se adopta seguimiento de acciones y cobertura, sin eliminar reportes que
sirvan a otros equipos.

| Elemento | Valor del caso | Interpretación |
|---|---|---|
| Señal inicial | Reporte mensual | Punto de partida; no es una conclusión |
| Contraste disponible | La evaluación muestra falta de consumidores definidos y métricas centradas en producción documental. | Permite apoyar o debilitar la hipótesis |
| Decisión | Se adopta seguimiento de acciones y cobertura, sin eliminar reportes que sirvan a otros equipos. | Acción proporcionada a la evidencia |

#### Caso 19.2 — Hunting sin incidentes (simulado)

Durante seis semanas no se confirma ninguna intrusión.

**Datos disponibles.** Se descubren dos agentes sin logs, una exclusión SIEM amplia y
credenciales viejas.

**Resolución.** El valor se informa como mejora de visibilidad y reducción de exposición, sin
inflar incidentes.

### Relación con un acontecimiento documentado

**Scattered Spider (reportes 2023–2025).** MITRE documenta a Scattered Spider y sus tácticas
de ingeniería social, especialmente suplantación de soporte, acceso a cuentas y elusión de
MFA. Una lección transversal es que las identidades y los procesos humanos también son
superficie de ataque.

Fuente primaria o institucional: [Scattered Spider (reportes 2023–2025)](https://attack.mitre.org/groups/G1015/).

Es importante distinguir los hechos publicados sobre esa operación de nuestros casos
simulados. La similitud de una técnica aporta una hipótesis de investigación, pero no
autoriza a adjudicar un incidente interno a un grupo de amenazas.

---

## Bloque 20 — Casos históricos y noticias: lectura crítica

Los incidentes reales son excelentes para aprender, siempre que se distinga la fecha del
ataque de la del informe. Un artículo publicado después puede describir un hecho ocurrido
meses antes.

En este bloque se trabajan fecha, campaña, advisory. La intención es comprender las
relaciones entre estos conceptos, reconocer sus límites y decidir con evidencia, sin
transformar una coincidencia en una afirmación automática de compromiso.

### Mapa conceptual del bloque

```mermaid
flowchart TD
    A["Casos históricos y noticias: lectura crítica"]
    N0["Volt Typhoon"]
    A --> N0
    N1["Scattered Spider"]
    A --> N1
    N2["Operation Endgame"]
    A --> N2
    N3["Salt Typhoon"]
    A --> N3
    N4["Historia vs campaña vigente"]
    A --> N4
    N5["Valor pedagógico"]
    A --> N5
    N0 --> D["Evaluar evidencia y tomar decisiones"]
    N5 --> D
```

### Desarrollo técnico

#### Volt Typhoon

Informes conjuntos de 2023–2024 resaltaron técnicas living off the land en infraestructura
crítica; la lección es observar cadenas de comportamiento.

Pensándolo desde el trabajo diario, volt typhoon se vuelve relevante cuando un analista tiene
que conectar fecha con campaña. El trabajo empieza con la pregunta exacta que se intenta
responder y con la identificación de los registros disponibles. El resultado no debería
depender de que un nombre de producto o un indicador coincida de casualidad.

#### Scattered Spider

Reportes públicos documentaron ingeniería social contra help desks y abuso de identidades; la
lección es unir soporte, MFA y actividad SaaS.

El criterio técnico cambia si faltan datos de advisory. Por ejemplo, un evento sin timestamp
confiable puede representar una observación aislada o una actividad repetida; una alerta sin
identificador estable de dispositivo puede unir por error equipos diferentes. Antes de
escribir una conclusión conviene comprobar procedencia, alcance y ventana temporal.

> **Nota de criterio profesional.** No alcanza con reconocer la palabra «Scattered Spider». Una investigación defensiva exige
> definir qué observación lo demuestra y qué dato faltaría para descartarlo. Cuanto más
> importante sea el activo, mayor debe ser el cuidado al documentar incertidumbre.

#### Operation Endgame

Operativos de 2024 y 2025 interrumpieron infraestructura de loaders y botnets; los
indicadores pueden cambiar después de una desarticulación.

En los informes suelen aparecer decisiones como registrar, investigar, descartar o escalar.
Con operation endgame, cada decisión necesita una razón comprobable: quién generó el dato,
qué actividad representa, qué explicación benigna es plausible y cuáles son las restricciones
del entorno.

#### Salt Typhoon

Comunicados de 2024 y posteriores destacaron riesgo en infraestructura de telecomunicaciones;
la visibilidad de red y los límites de atribución importan.

Pensándolo desde el trabajo diario, salt typhoon se vuelve relevante cuando un analista tiene
que conectar fecha con campaña. El trabajo empieza con la pregunta exacta que se intenta
responder y con la identificación de los registros disponibles. El resultado no debería
depender de que un nombre de producto o un indicador coincida de casualidad.

#### Historia vs. campaña vigente

Un informe de campaña histórica no prueba que sus indicadores sigan activos hoy.

El criterio técnico cambia si faltan datos de advisory. Por ejemplo, un evento sin timestamp
confiable puede representar una observación aislada o una actividad repetida; una alerta sin
identificador estable de dispositivo puede unir por error equipos diferentes. Antes de
escribir una conclusión conviene comprobar procedencia, alcance y ventana temporal.

> **Nota de criterio profesional.** No alcanza con reconocer la palabra «Historia vs. campaña vigente». Una investigación
> defensiva exige definir qué observación lo demuestra y qué dato faltaría para
> descartarlo. Cuanto más importante sea el activo, mayor debe ser el cuidado al documentar
> incertidumbre.

#### Valor pedagógico

A cada caso real le corresponde una pregunta defensiva: qué registros habría que conservar,
qué controles fallaron y qué se puede comprobar.

En los informes suelen aparecer decisiones como registrar, investigar, descartar o escalar.
Con valor pedagógico, cada decisión necesita una razón comprobable: quién generó el dato, qué
actividad representa, qué explicación benigna es plausible y cuáles son las restricciones del
entorno.

### Comparación que conviene tener clara

| Fecha del hecho | Fecha de publicación | Diferencia para la investigación |
|---|---|---|
| Foco inmediato en su propio contexto | Foco en relaciones y corroboración | La publicación puede tardar meses y describir operaciones pasadas; una búsqueda debe usar el período del hecho. |
| A menudo basta para una búsqueda inicial | Necesita explicar contexto y límites | No usar una coincidencia sin identificar la fuente y la fecha |
| Puede tener buena precisión local | Puede aportar más resistencia a cambios de infraestructura | La decisión depende de visibilidad y de riesgo, no del nombre del modelo |

La diferencia entre **fecha del hecho** y **fecha de publicación** importa porque conduce a
decisiones distintas. Un buen informe conserva ambas perspectivas cuando aportan valor y
explica si una se apoya en evidencia más fuerte que la otra.

### Situaciones resueltas

#### Caso 20.1 — Volt Typhoon y el uso de herramientas legítimas (simulado)

Un equipo de infraestructura plantea que no necesita revisar binarios firmados.

**Datos disponibles.** El advisory describe que las herramientas normales pueden ser parte de
actividades maliciosas.

**Resolución.** Se prioriza monitoreo por secuencias y contexto en lugar de excluir todo
proceso confiable.

| Elemento | Valor del caso | Interpretación |
|---|---|---|
| Señal inicial | Volt Typhoon y el uso de herramientas legítimas | Punto de partida; no es una conclusión |
| Contraste disponible | El advisory describe que las herramientas normales pueden ser parte de actividades maliciosas. | Permite apoyar o debilitar la hipótesis |
| Decisión | Se prioriza monitoreo por secuencias y contexto en lugar de excluir todo proceso confiable. | Acción proporcionada a la evidencia |

#### Caso 20.2 — Operation Endgame y los IOC históricos (simulado)

Una lista de servidores de loader de 2024 se quiere bloquear automáticamente en 2026.

**Datos disponibles.** Se verifica que la infraestructura fue interrumpida y pudo
reasignarse.

**Resolución.** La lista se usa para hunting retrospectivo y se solicita reevaluación de
vigencia antes de bloquear.

### Relación con un acontecimiento documentado

**UNC3944 y aplicaciones SaaS (2024).** Google/Mandiant publicó observaciones sobre ataques a
help desk, abusos de permisos SaaS y traslado de datos a almacenamiento externo. No toda
actividad similar puede atribuirse a ese cluster: la telemetría local debe sostener el
análisis.

Fuente primaria o institucional: [UNC3944 y aplicaciones SaaS (2024)](https://cloud.google.com/blog/topics/threat-intelligence/unc3944-targets-saas-applications).

Es importante distinguir los hechos publicados sobre esa operación de nuestros casos
simulados. La similitud de una técnica aporta una hipótesis de investigación, pero no
autoriza a adjudicar un incidente interno a un grupo de amenazas.

### Una decisión operativa que vale la pena practicar

El analista recibe una coincidencia de indicador. La primera decisión es revisar fecha de
última observación, identidad asociada y relevancia del activo. Si el feed no explica la
procedencia, se usa como pista y no como veredicto.

Un caso real sirve para formular preguntas observables. No sirve para afirmar que una
organización sufrió lo mismo sólo por compartir una técnica.

---

## Bloque 21 — Proyecto integrador de CTI y Threat Hunting

El proyecto une requisitos, fuentes, investigación y decisión. No busca inventar una
intrusión; el objetivo es explicar qué se puede demostrar, qué queda abierto y qué mejora se
recomienda.

En este bloque se trabajan PIR, informe, decisión. La intención es comprender las relaciones
entre estos conceptos, reconocer sus límites y decidir con evidencia, sin transformar una
coincidencia en una afirmación automática de compromiso.

### Mapa conceptual del bloque

```mermaid
flowchart TD
    A["Proyecto integrador de CTI y Threat Hunting"]
    N0["Contexto ficticio"]
    A --> N0
    N1["PIR"]
    A --> N1
    N2["Fuentes"]
    A --> N2
    N3["Metodología"]
    A --> N3
    N4["Resultado"]
    A --> N4
    N5["Producto final"]
    A --> N5
    N0 --> D["Evaluar evidencia y tomar decisiones"]
    N5 --> D
```

### Desarrollo técnico

#### Contexto ficticio

Organización con 800 identidades, 200 endpoints, acceso VPN y Microsoft 365, datos sintéticos
y ventana de 14 días.

Pensándolo desde el trabajo diario, contexto ficticio se vuelve relevante cuando un analista
tiene que conectar PIR con informe. El trabajo empieza con la pregunta exacta que se intenta
responder y con la identificación de los registros disponibles. El resultado no debería
depender de que un nombre de producto o un indicador coincida de casualidad.

#### PIR

¿Hay señales de abuso de recuperación de cuentas y cambios MFA que terminaron en acceso
anómalo a datos?

El criterio técnico cambia si faltan datos de decisión. Por ejemplo, un evento sin timestamp
confiable puede representar una observación aislada o una actividad repetida; una alerta sin
identificador estable de dispositivo puede unir por error equipos diferentes. Antes de
escribir una conclusión conviene comprobar procedencia, alcance y ventana temporal.

> **Nota de criterio profesional.** No alcanza con reconocer la palabra «PIR». Una investigación defensiva exige definir qué
> observación lo demuestra y qué dato faltaría para descartarlo. Cuanto más importante sea
> el activo, mayor debe ser el cuidado al documentar incertidumbre.

#### Fuentes

Tickets de help desk, logs de identidad, consentimientos OAuth, auditoría SaaS y EDR.

En los informes suelen aparecer decisiones como registrar, investigar, descartar o escalar.
Con fuentes, cada decisión necesita una razón comprobable: quién generó el dato, qué
actividad representa, qué explicación benigna es plausible y cuáles son las restricciones del
entorno.

#### Metodología

Definir campos, zona horaria, uniones de identidad, criterios de confianza y
contraexplicaciones.

Pensándolo desde el trabajo diario, metodología se vuelve relevante cuando un analista tiene
que conectar PIR con informe. El trabajo empieza con la pregunta exacta que se intenta
responder y con la identificación de los registros disponibles. El resultado no debería
depender de que un nombre de producto o un indicador coincida de casualidad.

#### Resultado

Se identifican dos cadenas: una legítima respaldada por ticket y otra que necesita
escalamiento por acceso posterior.

El criterio técnico cambia si faltan datos de decisión. Por ejemplo, un evento sin timestamp
confiable puede representar una observación aislada o una actividad repetida; una alerta sin
identificador estable de dispositivo puede unir por error equipos diferentes. Antes de
escribir una conclusión conviene comprobar procedencia, alcance y ventana temporal.

> **Nota de criterio profesional.** No alcanza con reconocer la palabra «Resultado». Una investigación defensiva exige
> definir qué observación lo demuestra y qué dato faltaría para descartarlo. Cuanto más
> importante sea el activo, mayor debe ser el cuidado al documentar incertidumbre.

#### Producto final

Informe ejecutivo, cronología técnica, consulta reproducible, reglas propuestas y
limitaciones.

En los informes suelen aparecer decisiones como registrar, investigar, descartar o escalar.
Con producto final, cada decisión necesita una razón comprobable: quién generó el dato, qué
actividad representa, qué explicación benigna es plausible y cuáles son las restricciones del
entorno.

### Comparación que conviene tener clara

| Ejemplo aislado | Investigación completa | Diferencia para la investigación |
|---|---|---|
| Foco inmediato en su propio contexto | Foco en relaciones y corroboración | Un caso completo debe mostrar el camino entre la pregunta, los datos, la conclusión y la acción. |
| A menudo basta para una búsqueda inicial | Necesita explicar contexto y límites | No usar una coincidencia sin identificar la fuente y la fecha |
| Puede tener buena precisión local | Puede aportar más resistencia a cambios de infraestructura | La decisión depende de visibilidad y de riesgo, no del nombre del modelo |

La diferencia entre **ejemplo aislado** y **investigación completa** importa porque conduce a
decisiones distintas. Un buen informe conserva ambas perspectivas cuando aportan valor y
explica si una se apoya en evidencia más fuerte que la otra.

### Situaciones resueltas

#### Caso 21.1 — Cadena legítima (simulado)

La cuenta ana@example.test recupera MFA mediante ticket HD-184 y accede desde portátil
administrado.

**Datos disponibles.** El ticket tiene verificación por canal independiente y los eventos de
sesión coinciden con horario y dispositivo esperado.

**Resolución.** Se cierra como legítimo, sin crear exclusión permanente para toda
recuperación de MFA.

| Elemento | Valor del caso | Interpretación |
|---|---|---|
| Señal inicial | Cadena legítima | Punto de partida; no es una conclusión |
| Contraste disponible | El ticket tiene verificación por canal independiente y los eventos de sesión coinciden con horario y disp | Permite apoyar o debilitar la hipótesis |
| Decisión | Se cierra como legítimo, sin crear exclusión permanente para toda recuperación de MFA. | Acción proporcionada a la evidencia |

#### Caso 21.2 — Cadena sospechosa (simulado)

La cuenta diego@example.test cambia MFA tras un pedido telefónico no validado y luego
descarga 600 archivos.

**Datos disponibles.** Se registra sesión desde equipo no administrado, sin ticket firmado y
con acceso masivo inusual.

**Resolución.** Se eleva a IR e IAM con recomendación de revocar sesiones y evaluar
contención conforme procedimiento; no se afirma exfiltración de contenido no observado.

---

# Anexos técnicos de consulta

Estos anexos amplían los veintiún bloques con material que resulta útil como referencia
cotidiana. Se agrupan por problema práctico y no duplican los casos de los capítulos. Los
fragmentos de código y registros están construidos con valores sintéticos de documentación y
no requieren conectarse a servicios externos.

## Anexo A — Diccionario de campos y errores de interpretación

| Campo orientativo | Qué representa | Precaución habitual |
|---|---|---|
| `event_time` | Momento declarado por la fuente | No equivale necesariamente a la recepción en SIEM; verificar zona horaria. |
| `ingest_time` | Momento de entrada al pipeline | Una diferencia grande con event_time puede ocultar lag de datos. |
| `source.ip` | Origen declarado en el evento | Puede ser un proxy, NAT, VPN o gateway compartido. |
| `destination.ip` | Destino de la comunicación | Puede pertenecer a infraestructura compartida o CDN. |
| `source.port` | Puerto de origen | Ayuda a reconstruir NAT si también existe timestamp y traducción. |
| `destination.port` | Puerto de destino | No asegura el protocolo de aplicación ni la finalidad. |
| `url.full` | URL completa observada | Puede contener parámetros sensibles; no publicarla indiscriminadamente. |
| `dns.question.name` | Nombre consultado | Una consulta no demuestra conexión HTTP posterior. |
| `dns.response_code` | Resultado de resolución | NXDOMAIN puede ser error de configuración o patrón automatizado. |
| `process.command_line` | Argumentos de ejecución | Puede estar truncado, ausente o alterado por parser. |
| `process.parent.entity_id` | Identificador de proceso padre | Mejor que PID solo si es estable en el sensor. |
| `process.hash.sha256` | Huella del binario | No demuestra ejecución ni legitimidad. |
| `user.id` | Identificador de identidad | Puede representar servicio o persona según sistema. |
| `user.name` | Nombre mostrado | Puede cambiar o repetirse en dominios distintos. |
| `host.id` | Identificador de activo | Preferirlo sobre hostname cuando hay equipos clonados. |
| `event.action` | Acción normalizada | El significado depende del esquema y origen. |
| `event.outcome` | Resultado declarado | Éxito no significa autorización. |
| `rule.name` | Etiqueta de detección | No debe confundirse con un hecho verificado. |
| `threat.indicator.first_seen` | Primera observación | No equivale a fecha de creación del dominio. |
| `threat.indicator.last_seen` | Última observación | Una actualización del feed no implica actividad reciente. |
| `confidence` | Confianza de una evaluación | Confirmar escala, autor y evidencia. |
| `severity` | Severidad técnica | No reemplaza criticidad del activo ni impacto. |
| `tlp` | Restricción de difusión | Determina condiciones de compartición; revisar política vigente. |
| `session.id` | Identificador de sesión | Unión sólida sólo si lo define de forma consistente el proveedor. |
| `actor.alias` | Etiqueta de seguimiento | No prueba identidad civil ni solapamiento total de clusters. |
| `asset.criticality` | Importancia del activo | Derivada de negocio, no del motor de detección. |
| `http.status_code` | Código de respuesta | 200 no demuestra descarga maliciosa; 403 no siempre significa ataque. |
| `network.bytes_out` | Volumen saliente | Necesita baseline, contenido y destino para inferir exfiltración. |
| `file.path` | Ruta de artefacto | Puede repetirse en miles de sistemas legítimos. |
| `file.signature.status` | Estado de firma | Firma válida no vuelve legítima toda acción del binario. |

### A.01 — Interpretación de `event_time`

**Significado.** Momento declarado por la fuente. En una búsqueda de CTI o hunting, este
campo puede servir para construir un pivote, siempre que se conozca su procedencia y su
comportamiento en la fuente concreta.

**Riesgo de interpretación.** No equivale necesariamente a la recepción en SIEM; verificar
zona horaria. La interpretación cambia cuando una fuente normaliza, enmascara o deja nulos
los valores. Antes de correlacionar, comparar un evento crudo con otro procesado permite
detectar diferencias reales.

**Decisión práctica.** Si `event_time` no está disponible o no es estable, conviene
reformular la consulta con una clave alternativa, limitar la confianza del resultado y dejar
ese límite en el informe. Ningún campo aislado vuelve verdadero un relato completo de
incidente.

### A.02 — Interpretación de `ingest_time`

**Significado.** Momento de entrada al pipeline. En una búsqueda de CTI o hunting, este campo
puede servir para construir un pivote, siempre que se conozca su procedencia y su
comportamiento en la fuente concreta.

**Riesgo de interpretación.** Una diferencia grande con event_time puede ocultar lag de
datos. La interpretación cambia cuando una fuente normaliza, enmascara o deja nulos los
valores. Antes de correlacionar, comparar un evento crudo con otro procesado permite detectar
diferencias reales.

**Decisión práctica.** Si `ingest_time` no está disponible o no es estable, conviene
reformular la consulta con una clave alternativa, limitar la confianza del resultado y dejar
ese límite en el informe. Ningún campo aislado vuelve verdadero un relato completo de
incidente.

### A.03 — Interpretación de `source.ip`

**Significado.** Origen declarado en el evento. En una búsqueda de CTI o hunting, este campo
puede servir para construir un pivote, siempre que se conozca su procedencia y su
comportamiento en la fuente concreta.

**Riesgo de interpretación.** Puede ser un proxy, NAT, VPN o gateway compartido. La
interpretación cambia cuando una fuente normaliza, enmascara o deja nulos los valores. Antes
de correlacionar, comparar un evento crudo con otro procesado permite detectar diferencias
reales.

**Decisión práctica.** Si `source.ip` no está disponible o no es estable, conviene reformular
la consulta con una clave alternativa, limitar la confianza del resultado y dejar ese límite
en el informe. Ningún campo aislado vuelve verdadero un relato completo de incidente.

### A.04 — Interpretación de `destination.ip`

**Significado.** Destino de la comunicación. En una búsqueda de CTI o hunting, este campo
puede servir para construir un pivote, siempre que se conozca su procedencia y su
comportamiento en la fuente concreta.

**Riesgo de interpretación.** Puede pertenecer a infraestructura compartida o CDN. La
interpretación cambia cuando una fuente normaliza, enmascara o deja nulos los valores. Antes
de correlacionar, comparar un evento crudo con otro procesado permite detectar diferencias
reales.

**Decisión práctica.** Si `destination.ip` no está disponible o no es estable, conviene
reformular la consulta con una clave alternativa, limitar la confianza del resultado y dejar
ese límite en el informe. Ningún campo aislado vuelve verdadero un relato completo de
incidente.

### A.05 — Interpretación de `source.port`

**Significado.** Puerto de origen. En una búsqueda de CTI o hunting, este campo puede servir
para construir un pivote, siempre que se conozca su procedencia y su comportamiento en la
fuente concreta.

**Riesgo de interpretación.** Ayuda a reconstruir NAT si también existe timestamp y
traducción. La interpretación cambia cuando una fuente normaliza, enmascara o deja nulos los
valores. Antes de correlacionar, comparar un evento crudo con otro procesado permite detectar
diferencias reales.

**Decisión práctica.** Si `source.port` no está disponible o no es estable, conviene
reformular la consulta con una clave alternativa, limitar la confianza del resultado y dejar
ese límite en el informe. Ningún campo aislado vuelve verdadero un relato completo de
incidente.

### A.06 — Interpretación de `destination.port`

**Significado.** Puerto de destino. En una búsqueda de CTI o hunting, este campo puede servir
para construir un pivote, siempre que se conozca su procedencia y su comportamiento en la
fuente concreta.

**Riesgo de interpretación.** No asegura el protocolo de aplicación ni la finalidad. La
interpretación cambia cuando una fuente normaliza, enmascara o deja nulos los valores. Antes
de correlacionar, comparar un evento crudo con otro procesado permite detectar diferencias
reales.

**Decisión práctica.** Si `destination.port` no está disponible o no es estable, conviene
reformular la consulta con una clave alternativa, limitar la confianza del resultado y dejar
ese límite en el informe. Ningún campo aislado vuelve verdadero un relato completo de
incidente.

### A.07 — Interpretación de `url.full`

**Significado.** URL completa observada. En una búsqueda de CTI o hunting, este campo puede
servir para construir un pivote, siempre que se conozca su procedencia y su comportamiento en
la fuente concreta.

**Riesgo de interpretación.** Puede contener parámetros sensibles; no publicarla
indiscriminadamente. La interpretación cambia cuando una fuente normaliza, enmascara o deja
nulos los valores. Antes de correlacionar, comparar un evento crudo con otro procesado
permite detectar diferencias reales.

**Decisión práctica.** Si `url.full` no está disponible o no es estable, conviene reformular
la consulta con una clave alternativa, limitar la confianza del resultado y dejar ese límite
en el informe. Ningún campo aislado vuelve verdadero un relato completo de incidente.

### A.08 — Interpretación de `dns.question.name`

**Significado.** Nombre consultado. En una búsqueda de CTI o hunting, este campo puede servir
para construir un pivote, siempre que se conozca su procedencia y su comportamiento en la
fuente concreta.

**Riesgo de interpretación.** Una consulta no demuestra conexión HTTP posterior. La
interpretación cambia cuando una fuente normaliza, enmascara o deja nulos los valores. Antes
de correlacionar, comparar un evento crudo con otro procesado permite detectar diferencias
reales.

**Decisión práctica.** Si `dns.question.name` no está disponible o no es estable, conviene
reformular la consulta con una clave alternativa, limitar la confianza del resultado y dejar
ese límite en el informe. Ningún campo aislado vuelve verdadero un relato completo de
incidente.

### A.09 — Interpretación de `dns.response_code`

**Significado.** Resultado de resolución. En una búsqueda de CTI o hunting, este campo puede
servir para construir un pivote, siempre que se conozca su procedencia y su comportamiento en
la fuente concreta.

**Riesgo de interpretación.** NXDOMAIN puede ser error de configuración o patrón
automatizado. La interpretación cambia cuando una fuente normaliza, enmascara o deja nulos
los valores. Antes de correlacionar, comparar un evento crudo con otro procesado permite
detectar diferencias reales.

**Decisión práctica.** Si `dns.response_code` no está disponible o no es estable, conviene
reformular la consulta con una clave alternativa, limitar la confianza del resultado y dejar
ese límite en el informe. Ningún campo aislado vuelve verdadero un relato completo de
incidente.

### A.10 — Interpretación de `process.command_line`

**Significado.** Argumentos de ejecución. En una búsqueda de CTI o hunting, este campo puede
servir para construir un pivote, siempre que se conozca su procedencia y su comportamiento en
la fuente concreta.

**Riesgo de interpretación.** Puede estar truncado, ausente o alterado por parser. La
interpretación cambia cuando una fuente normaliza, enmascara o deja nulos los valores. Antes
de correlacionar, comparar un evento crudo con otro procesado permite detectar diferencias
reales.

**Decisión práctica.** Si `process.command_line` no está disponible o no es estable, conviene
reformular la consulta con una clave alternativa, limitar la confianza del resultado y dejar
ese límite en el informe. Ningún campo aislado vuelve verdadero un relato completo de
incidente.

### A.11 — Interpretación de `process.parent.entity_id`

**Significado.** Identificador de proceso padre. En una búsqueda de CTI o hunting, este campo
puede servir para construir un pivote, siempre que se conozca su procedencia y su
comportamiento en la fuente concreta.

**Riesgo de interpretación.** Mejor que PID solo si es estable en el sensor. La
interpretación cambia cuando una fuente normaliza, enmascara o deja nulos los valores. Antes
de correlacionar, comparar un evento crudo con otro procesado permite detectar diferencias
reales.

**Decisión práctica.** Si `process.parent.entity_id` no está disponible o no es estable,
conviene reformular la consulta con una clave alternativa, limitar la confianza del resultado
y dejar ese límite en el informe. Ningún campo aislado vuelve verdadero un relato completo de
incidente.

### A.12 — Interpretación de `process.hash.sha256`

**Significado.** Huella del binario. En una búsqueda de CTI o hunting, este campo puede
servir para construir un pivote, siempre que se conozca su procedencia y su comportamiento en
la fuente concreta.

**Riesgo de interpretación.** No demuestra ejecución ni legitimidad. La interpretación cambia
cuando una fuente normaliza, enmascara o deja nulos los valores. Antes de correlacionar,
comparar un evento crudo con otro procesado permite detectar diferencias reales.

**Decisión práctica.** Si `process.hash.sha256` no está disponible o no es estable, conviene
reformular la consulta con una clave alternativa, limitar la confianza del resultado y dejar
ese límite en el informe. Ningún campo aislado vuelve verdadero un relato completo de
incidente.

### A.13 — Interpretación de `user.id`

**Significado.** Identificador de identidad. En una búsqueda de CTI o hunting, este campo
puede servir para construir un pivote, siempre que se conozca su procedencia y su
comportamiento en la fuente concreta.

**Riesgo de interpretación.** Puede representar servicio o persona según sistema. La
interpretación cambia cuando una fuente normaliza, enmascara o deja nulos los valores. Antes
de correlacionar, comparar un evento crudo con otro procesado permite detectar diferencias
reales.

**Decisión práctica.** Si `user.id` no está disponible o no es estable, conviene reformular
la consulta con una clave alternativa, limitar la confianza del resultado y dejar ese límite
en el informe. Ningún campo aislado vuelve verdadero un relato completo de incidente.

### A.14 — Interpretación de `user.name`

**Significado.** Nombre mostrado. En una búsqueda de CTI o hunting, este campo puede servir
para construir un pivote, siempre que se conozca su procedencia y su comportamiento en la
fuente concreta.

**Riesgo de interpretación.** Puede cambiar o repetirse en dominios distintos. La
interpretación cambia cuando una fuente normaliza, enmascara o deja nulos los valores. Antes
de correlacionar, comparar un evento crudo con otro procesado permite detectar diferencias
reales.

**Decisión práctica.** Si `user.name` no está disponible o no es estable, conviene reformular
la consulta con una clave alternativa, limitar la confianza del resultado y dejar ese límite
en el informe. Ningún campo aislado vuelve verdadero un relato completo de incidente.

### A.15 — Interpretación de `host.id`

**Significado.** Identificador de activo. En una búsqueda de CTI o hunting, este campo puede
servir para construir un pivote, siempre que se conozca su procedencia y su comportamiento en
la fuente concreta.

**Riesgo de interpretación.** Preferirlo sobre hostname cuando hay equipos clonados. La
interpretación cambia cuando una fuente normaliza, enmascara o deja nulos los valores. Antes
de correlacionar, comparar un evento crudo con otro procesado permite detectar diferencias
reales.

**Decisión práctica.** Si `host.id` no está disponible o no es estable, conviene reformular
la consulta con una clave alternativa, limitar la confianza del resultado y dejar ese límite
en el informe. Ningún campo aislado vuelve verdadero un relato completo de incidente.

### A.16 — Interpretación de `event.action`

**Significado.** Acción normalizada. En una búsqueda de CTI o hunting, este campo puede
servir para construir un pivote, siempre que se conozca su procedencia y su comportamiento en
la fuente concreta.

**Riesgo de interpretación.** El significado depende del esquema y origen. La interpretación
cambia cuando una fuente normaliza, enmascara o deja nulos los valores. Antes de
correlacionar, comparar un evento crudo con otro procesado permite detectar diferencias
reales.

**Decisión práctica.** Si `event.action` no está disponible o no es estable, conviene
reformular la consulta con una clave alternativa, limitar la confianza del resultado y dejar
ese límite en el informe. Ningún campo aislado vuelve verdadero un relato completo de
incidente.

### A.17 — Interpretación de `event.outcome`

**Significado.** Resultado declarado. En una búsqueda de CTI o hunting, este campo puede
servir para construir un pivote, siempre que se conozca su procedencia y su comportamiento en
la fuente concreta.

**Riesgo de interpretación.** Éxito no significa autorización. La interpretación cambia
cuando una fuente normaliza, enmascara o deja nulos los valores. Antes de correlacionar,
comparar un evento crudo con otro procesado permite detectar diferencias reales.

**Decisión práctica.** Si `event.outcome` no está disponible o no es estable, conviene
reformular la consulta con una clave alternativa, limitar la confianza del resultado y dejar
ese límite en el informe. Ningún campo aislado vuelve verdadero un relato completo de
incidente.

### A.18 — Interpretación de `rule.name`

**Significado.** Etiqueta de detección. En una búsqueda de CTI o hunting, este campo puede
servir para construir un pivote, siempre que se conozca su procedencia y su comportamiento en
la fuente concreta.

**Riesgo de interpretación.** No debe confundirse con un hecho verificado. La interpretación
cambia cuando una fuente normaliza, enmascara o deja nulos los valores. Antes de
correlacionar, comparar un evento crudo con otro procesado permite detectar diferencias
reales.

**Decisión práctica.** Si `rule.name` no está disponible o no es estable, conviene reformular
la consulta con una clave alternativa, limitar la confianza del resultado y dejar ese límite
en el informe. Ningún campo aislado vuelve verdadero un relato completo de incidente.

### A.19 — Interpretación de `threat.indicator.first_seen`

**Significado.** Primera observación. En una búsqueda de CTI o hunting, este campo puede
servir para construir un pivote, siempre que se conozca su procedencia y su comportamiento en
la fuente concreta.

**Riesgo de interpretación.** No equivale a fecha de creación del dominio. La interpretación
cambia cuando una fuente normaliza, enmascara o deja nulos los valores. Antes de
correlacionar, comparar un evento crudo con otro procesado permite detectar diferencias
reales.

**Decisión práctica.** Si `threat.indicator.first_seen` no está disponible o no es estable,
conviene reformular la consulta con una clave alternativa, limitar la confianza del resultado
y dejar ese límite en el informe. Ningún campo aislado vuelve verdadero un relato completo de
incidente.

### A.20 — Interpretación de `threat.indicator.last_seen`

**Significado.** Última observación. En una búsqueda de CTI o hunting, este campo puede
servir para construir un pivote, siempre que se conozca su procedencia y su comportamiento en
la fuente concreta.

**Riesgo de interpretación.** Una actualización del feed no implica actividad reciente. La
interpretación cambia cuando una fuente normaliza, enmascara o deja nulos los valores. Antes
de correlacionar, comparar un evento crudo con otro procesado permite detectar diferencias
reales.

**Decisión práctica.** Si `threat.indicator.last_seen` no está disponible o no es estable,
conviene reformular la consulta con una clave alternativa, limitar la confianza del resultado
y dejar ese límite en el informe. Ningún campo aislado vuelve verdadero un relato completo de
incidente.

### A.21 — Interpretación de `confidence`

**Significado.** Confianza de una evaluación. En una búsqueda de CTI o hunting, este campo
puede servir para construir un pivote, siempre que se conozca su procedencia y su
comportamiento en la fuente concreta.

**Riesgo de interpretación.** Confirmar escala, autor y evidencia. La interpretación cambia
cuando una fuente normaliza, enmascara o deja nulos los valores. Antes de correlacionar,
comparar un evento crudo con otro procesado permite detectar diferencias reales.

**Decisión práctica.** Si `confidence` no está disponible o no es estable, conviene
reformular la consulta con una clave alternativa, limitar la confianza del resultado y dejar
ese límite en el informe. Ningún campo aislado vuelve verdadero un relato completo de
incidente.

### A.22 — Interpretación de `severity`

**Significado.** Severidad técnica. En una búsqueda de CTI o hunting, este campo puede servir
para construir un pivote, siempre que se conozca su procedencia y su comportamiento en la
fuente concreta.

**Riesgo de interpretación.** No reemplaza criticidad del activo ni impacto. La
interpretación cambia cuando una fuente normaliza, enmascara o deja nulos los valores. Antes
de correlacionar, comparar un evento crudo con otro procesado permite detectar diferencias
reales.

**Decisión práctica.** Si `severity` no está disponible o no es estable, conviene reformular
la consulta con una clave alternativa, limitar la confianza del resultado y dejar ese límite
en el informe. Ningún campo aislado vuelve verdadero un relato completo de incidente.

### A.23 — Interpretación de `tlp`

**Significado.** Restricción de difusión. En una búsqueda de CTI o hunting, este campo puede
servir para construir un pivote, siempre que se conozca su procedencia y su comportamiento en
la fuente concreta.

**Riesgo de interpretación.** Determina condiciones de compartición; revisar política
vigente. La interpretación cambia cuando una fuente normaliza, enmascara o deja nulos los
valores. Antes de correlacionar, comparar un evento crudo con otro procesado permite detectar
diferencias reales.

**Decisión práctica.** Si `tlp` no está disponible o no es estable, conviene reformular la
consulta con una clave alternativa, limitar la confianza del resultado y dejar ese límite en
el informe. Ningún campo aislado vuelve verdadero un relato completo de incidente.

### A.24 — Interpretación de `session.id`

**Significado.** Identificador de sesión. En una búsqueda de CTI o hunting, este campo puede
servir para construir un pivote, siempre que se conozca su procedencia y su comportamiento en
la fuente concreta.

**Riesgo de interpretación.** Unión sólida sólo si lo define de forma consistente el
proveedor. La interpretación cambia cuando una fuente normaliza, enmascara o deja nulos los
valores. Antes de correlacionar, comparar un evento crudo con otro procesado permite detectar
diferencias reales.

**Decisión práctica.** Si `session.id` no está disponible o no es estable, conviene
reformular la consulta con una clave alternativa, limitar la confianza del resultado y dejar
ese límite en el informe. Ningún campo aislado vuelve verdadero un relato completo de
incidente.

### A.25 — Interpretación de `actor.alias`

**Significado.** Etiqueta de seguimiento. En una búsqueda de CTI o hunting, este campo puede
servir para construir un pivote, siempre que se conozca su procedencia y su comportamiento en
la fuente concreta.

**Riesgo de interpretación.** No prueba identidad civil ni solapamiento total de clusters. La
interpretación cambia cuando una fuente normaliza, enmascara o deja nulos los valores. Antes
de correlacionar, comparar un evento crudo con otro procesado permite detectar diferencias
reales.

**Decisión práctica.** Si `actor.alias` no está disponible o no es estable, conviene
reformular la consulta con una clave alternativa, limitar la confianza del resultado y dejar
ese límite en el informe. Ningún campo aislado vuelve verdadero un relato completo de
incidente.

### A.26 — Interpretación de `asset.criticality`

**Significado.** Importancia del activo. En una búsqueda de CTI o hunting, este campo puede
servir para construir un pivote, siempre que se conozca su procedencia y su comportamiento en
la fuente concreta.

**Riesgo de interpretación.** Derivada de negocio, no del motor de detección. La
interpretación cambia cuando una fuente normaliza, enmascara o deja nulos los valores. Antes
de correlacionar, comparar un evento crudo con otro procesado permite detectar diferencias
reales.

**Decisión práctica.** Si `asset.criticality` no está disponible o no es estable, conviene
reformular la consulta con una clave alternativa, limitar la confianza del resultado y dejar
ese límite en el informe. Ningún campo aislado vuelve verdadero un relato completo de
incidente.

### A.27 — Interpretación de `http.status_code`

**Significado.** Código de respuesta. En una búsqueda de CTI o hunting, este campo puede
servir para construir un pivote, siempre que se conozca su procedencia y su comportamiento en
la fuente concreta.

**Riesgo de interpretación.** 200 no demuestra descarga maliciosa; 403 no siempre significa
ataque. La interpretación cambia cuando una fuente normaliza, enmascara o deja nulos los
valores. Antes de correlacionar, comparar un evento crudo con otro procesado permite detectar
diferencias reales.

**Decisión práctica.** Si `http.status_code` no está disponible o no es estable, conviene
reformular la consulta con una clave alternativa, limitar la confianza del resultado y dejar
ese límite en el informe. Ningún campo aislado vuelve verdadero un relato completo de
incidente.

### A.28 — Interpretación de `network.bytes_out`

**Significado.** Volumen saliente. En una búsqueda de CTI o hunting, este campo puede servir
para construir un pivote, siempre que se conozca su procedencia y su comportamiento en la
fuente concreta.

**Riesgo de interpretación.** Necesita baseline, contenido y destino para inferir
exfiltración. La interpretación cambia cuando una fuente normaliza, enmascara o deja nulos
los valores. Antes de correlacionar, comparar un evento crudo con otro procesado permite
detectar diferencias reales.

**Decisión práctica.** Si `network.bytes_out` no está disponible o no es estable, conviene
reformular la consulta con una clave alternativa, limitar la confianza del resultado y dejar
ese límite en el informe. Ningún campo aislado vuelve verdadero un relato completo de
incidente.

### A.29 — Interpretación de `file.path`

**Significado.** Ruta de artefacto. En una búsqueda de CTI o hunting, este campo puede servir
para construir un pivote, siempre que se conozca su procedencia y su comportamiento en la
fuente concreta.

**Riesgo de interpretación.** Puede repetirse en miles de sistemas legítimos. La
interpretación cambia cuando una fuente normaliza, enmascara o deja nulos los valores. Antes
de correlacionar, comparar un evento crudo con otro procesado permite detectar diferencias
reales.

**Decisión práctica.** Si `file.path` no está disponible o no es estable, conviene reformular
la consulta con una clave alternativa, limitar la confianza del resultado y dejar ese límite
en el informe. Ningún campo aislado vuelve verdadero un relato completo de incidente.

### A.30 — Interpretación de `file.signature.status`

**Significado.** Estado de firma. En una búsqueda de CTI o hunting, este campo puede servir
para construir un pivote, siempre que se conozca su procedencia y su comportamiento en la
fuente concreta.

**Riesgo de interpretación.** Firma válida no vuelve legítima toda acción del binario. La
interpretación cambia cuando una fuente normaliza, enmascara o deja nulos los valores. Antes
de correlacionar, comparar un evento crudo con otro procesado permite detectar diferencias
reales.

**Decisión práctica.** Si `file.signature.status` no está disponible o no es estable,
conviene reformular la consulta con una clave alternativa, limitar la confianza del resultado
y dejar ese límite en el informe. Ningún campo aislado vuelve verdadero un relato completo de
incidente.

## Anexo B — Tiempo, identidad, NAT y causalidad

### UTC y hora local

Dos eventos con horas distintas pueden ser simultáneos si uno viene en UTC y el otro en
UTC−03:00. Guardar ambos timestamps sin convertir puede invertir la investigación.

**Ejemplo analizado.** 2026-12-01T12:00:00Z y 2026-12-01T09:00:00-03:00 representan el mismo
instante.

### Horario de verano

Una zona puede cambiar su offset a lo largo del año; un offset fijo no resuelve todas las
series históricas.

**Ejemplo analizado.** Para reconstrucciones, conservar zona IANA y offset observado cuando
estén disponibles.

### Identidad humana y cuenta

Un nombre de usuario puede corresponder a una persona, un robot, una integración SaaS o un
servicio del sistema.

**Ejemplo analizado.** Diez inicios de servicio automatizado no representan diez accesos
humanos.

### Sesiones concurrentes

Una persona puede abrir varias sesiones legítimas o un adversario puede reutilizar un token;
el login exitoso no cuenta toda la historia.

**Ejemplo analizado.** Comparar dispositivo, sesión, autenticación y actividades posteriores.

### IP pública por NAT

Muchos clientes pueden compartir una IP de salida y sólo los puertos, tiempos y logs internos
permiten separar ciertos flujos.

**Ejemplo analizado.** Tres solicitudes desde 203.0.113.15 pueden representar tres equipos,
no una persona.

### CDN y servidores compartidos

Coincidir con una IP de proveedor global no demuestra que el servicio visitado fuera el
indicado por un feed.

**Ejemplo analizado.** Preferir hostname, URL y datos de aplicación cuando existan.

### Causalidad frente a proximidad

Que dos eventos ocurran cerca en el tiempo no significa que uno causó el otro.

**Ejemplo analizado.** Un archivo descargado y un proceso iniciado un minuto después pueden
no estar relacionados.

### Duplicación

Forwarders, reintentos y replicación pueden presentar el mismo evento varias veces.

**Ejemplo analizado.** Contar registros sin deduplicar puede inflar un supuesto password
spraying.

### Datos perdidos

La caída de un sensor no implica que el atacante borró registros, pero impide asegurar
ausencia de actividad.

**Ejemplo analizado.** Documentar la ventana sin logs y usar fuentes alternativas.

### Retención desigual

La identidad puede retener 90 días y el proxy siete; no se debe exigir una correlación que el
entorno no conserva.

**Ejemplo analizado.** Separar preguntas respondidas de preguntas no comprobables.

### Parsers y normalización

Un parser puede truncar comandos o atribuir un campo al rol equivocado.

**Ejemplo analizado.** Revisar un registro sin procesar antes de crear una regla crítica.

### Cambios aprobados

Una tarea programada, una cuenta nueva o una transferencia grande pueden ser parte de
operaciones legítimas.

**Ejemplo analizado.** Cruzar tickets y calendario de mantenimiento sin usar una excepción
irrestricta.

## Anexo C — Consultas de Threat Hunting explicadas

### C.01 — KQL: diversidad de cuentas

```kql
SecurityEvent
| where TimeGenerated > ago(1d)
| where EventID == 4625
| where isnotempty(IpAddress) and isnotempty(TargetUserName)
| summarize intentos=count(), cuentas=dcount(TargetUserName) by IpAddress
| where intentos >= 12 and cuentas >= 6
| order by cuentas desc
```

**Lectura del resultado.** Una misma IP concentra fallos contra varias cuentas. Si representa
VPN, proxy o NAT, no permite atribución de origen físico.

### C.02 — KQL: secuencia de contraseña y MFA

```kql
// Esquema conceptual: nombres de tablas y campos deben adaptarse.
SigninLogs
| where TimeGenerated > ago(7d)
| summarize accesos=count(), apps=make_set(AppDisplayName, 10)
  by UserPrincipalName, bin(TimeGenerated, 1h)
| where accesos >= 8
```

**Lectura del resultado.** Muestra actividad concentrada por identidad; no demuestra por sí
sola cambio MFA ni compromiso. Hay que unir eventos específicos de auditoría.

### C.03 — KQL: descargas SaaS aproximadas

```kql
OfficeActivity
| where TimeGenerated > ago(2d)
| where Operation in ('FileDownloaded', 'FileSyncDownloadedFull')
| summarize descargas=count(), archivos=dcount(OfficeObjectId)
  by UserId, bin(TimeGenerated, 1h)
| where descargas >= 100
```

**Lectura del resultado.** La disponibilidad de eventos y nombres depende de conectores. El
volumen merece baseline y revisión de autorización.

### C.04 — KQL: cambios administrativos

```kql
AuditLogs
| where TimeGenerated > ago(7d)
| where Category has 'RoleManagement'
| project TimeGenerated, ActivityDisplayName, Result, InitiatedBy, TargetResources
```

**Lectura del resultado.** Los cambios de roles son señales de control plane; requieren
identificar actor, objeto y aprobación.

### C.05 — SPL: fallos por usuario e IP

```spl
index=security sourcetype=WinEventLog:Security EventCode=4625 earliest=-24h
| stats count as intentos dc(Account_Name) as cuentas by src_ip
| where intentos>=12 AND cuentas>=6
| sort -cuentas
```

**Lectura del resultado.** Los nombres de campo varían según TA y extracción. Revisar valores
crudos antes de tomar la tabla como verdad.

### C.06 — SPL: nuevos servicios

```spl
index=windows EventCode=7045 earliest=-7d
| table _time host Service_Name Service_File_Name Account_Name
| sort -_time
```

**Lectura del resultado.** Un servicio creado es una configuración observada; se necesita
corroborar su inicio y propósito.

### C.07 — SPL: DNS por origen

```spl
index=dns earliest=-24h
| stats count as consultas dc(query) as dominios by src_ip
| where dominios>150
| sort -dominios
```

**Lectura del resultado.** Diversidad elevada puede ser navegación legítima, DNS recursivo o
generación algorítmica; no se infiere DGA sin validar más.

### C.08 — SPL: patrón periódico

```spl
index=proxy earliest=-24h
| bin _time span=1m
| stats count by src_ip dest_domain _time
| stats count as minutos_activos by src_ip dest_domain
| sort -minutos_activos
```

**Lectura del resultado.** Esta búsqueda identifica persistencia en intervalos de un minuto,
no regularidad exacta ni C2 confirmado.

### C.09 — Linux: autenticación SSH

```bash
journalctl -u ssh --since '24 hours ago' --no-pager
# En algunas distribuciones: -u sshd
```

**Lectura del resultado.** Analizar errores y éxitos junto a usuario, IP y configuración SSH;
no asumir que toda línea es autenticación humana.

### C.10 — Linux: actividad de servicio

```bash
journalctl -u cron --since '2 days ago' --no-pager
# Nombre de unidad puede variar por distribución
```

**Lectura del resultado.** Una ejecución de cron requiere interpretación de la tarea y de su
aprobación.

### C.11 — PowerShell: eventos Windows

```powershell
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4624,4625; StartTime=(Get-Date).AddHours(-24)} -MaxEvents 200 | Select-Object TimeCreated, Id, Message
```

**Lectura del resultado.** Es una lectura local limitada a permisos, retención y auditoría
habilitada; no representa todos los sistemas de la red.

### C.12 — PowerShell: creación de procesos

```powershell
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational'; Id=1} -MaxEvents 50 | Select-Object TimeCreated, Message
```

**Lectura del resultado.** Requiere Sysmon y configuración que genere esos eventos. El
comando no prueba malicia.

## Anexo D — Cronología de hechos históricos y lecturas

| Fecha del hecho o publicación | Descripción | Fuente |
|---|---|---|
| 2023 | Mandiant describió campañas de UNC3944 y el uso de ingeniería social y abuso de identidades. | [Documento](https://cloud.google.com/blog/topics/threat-intelligence/unc3944-sms-phishing-sim-swapping-ransomware) |
| 07-02-2024 | CISA difundió advisory conjunto sobre Volt Typhoon, living off the land e infraestructura crítica. | [Documento](https://content.govdelivery.com/accounts/USDHSCISA/bulletins/389465e) |
| 28-05-2024 | Comenzaron las acciones internacionales de Operation Endgame contra infraestructura de malware. | [Documento](https://www.fbi.gov/news/press-releases/operation-endgame-coordinated-worldwide-law-enforcement-action-against-network-of-cybercriminals) |
| 25-10-2024 | Comunicado institucional relativo a actividad Salt Typhoon, según cronología del FBI. | [Documento](https://www.fbi.gov/investigate/cyber/alerts/2025/fbi-seeking-tips-about-prc-targeting-of-us-telecommunications) |
| 13-11-2024 | Otro comunicado público vinculado a Salt Typhoon según la recopilación del FBI. | [Documento](https://www.fbi.gov/investigate/cyber/alerts/2025/fbi-seeking-tips-about-prc-targeting-of-us-telecommunications) |
| 28-10-2025 | MITRE ATT&CK v18 publicó Detection Strategies y Analytics dentro de la revisión de marco. | [Documento](https://attack.mitre.org/resources/updates/updates-october-2025/) |
| 10–13-11-2025 | Nueva fase de Operation Endgame coordinada por Europol; noticia publicada posteriormente. | [Documento](https://www.europol.europa.eu/media-press/newsroom/news/end-of-game-for-cybercrime-infrastructure-1025-servers-taken-down) |

### D.01 — 2023

Mandiant describió campañas de UNC3944 y el uso de ingeniería social y abuso de identidades.

[Leer referencia institucional](https://cloud.google.com/blog/topics/threat-intelligence/unc3944-sms-phishing-sim-swapping-ransomware)

### D.02 — 07-02-2024

CISA difundió advisory conjunto sobre Volt Typhoon, living off the land e infraestructura
crítica.

[Leer referencia institucional](https://content.govdelivery.com/accounts/USDHSCISA/bulletins/389465e)

### D.03 — 28-05-2024

Comenzaron las acciones internacionales de Operation Endgame contra infraestructura de
malware.

[Leer referencia institucional](https://www.fbi.gov/news/press-releases/operation-endgame-coordinated-worldwide-law-enforcement-action-against-network-of-cybercriminals)

### D.04 — 25-10-2024

Comunicado institucional relativo a actividad Salt Typhoon, según cronología del FBI.

[Leer referencia institucional](https://www.fbi.gov/investigate/cyber/alerts/2025/fbi-seeking-tips-about-prc-targeting-of-us-telecommunications)

### D.05 — 13-11-2024

Otro comunicado público vinculado a Salt Typhoon según la recopilación del FBI.

[Leer referencia institucional](https://www.fbi.gov/investigate/cyber/alerts/2025/fbi-seeking-tips-about-prc-targeting-of-us-telecommunications)

### D.06 — 28-10-2025

MITRE ATT&CK v18 publicó Detection Strategies y Analytics dentro de la revisión de marco.

[Leer referencia institucional](https://attack.mitre.org/resources/updates/updates-october-2025/)

### D.07 — 10–13-11-2025

Nueva fase de Operation Endgame coordinada por Europol; noticia publicada posteriormente.

[Leer referencia institucional](https://www.europol.europa.eu/media-press/newsroom/news/end-of-game-for-cybercrime-infrastructure-1025-servers-taken-down)

## Anexo E — Miniatlas de decisiones profesionales

### E.01 — El feed parece confiable pero carece de first_seen

Importarlo solo a zona de observación, conservar procedencia y pedir fecha. Evitar bloqueo
automático.

### E.02 — Un IOC coincide con CDN

Revisar hostname, URL, sesión y recurso real antes de atribuir actividad.

### E.03 — Un host tiene 4624 y 4625 alternados

Separar usuarios, logon types, IP de origen, políticas y servicios.

### E.04 — Un dominio antiguo cambia de propietario

Revalidar propiedad, observación reciente y categorías de uso antes de conservar bloqueo.

### E.05 — El SIEM no devuelve resultados

Revisar rango temporal, tabla, campos, ingesta, permisos y estado del sensor.

### E.06 — La técnica aparece en ATT&CK

Definir qué analítica concreta y qué telemetría permitiría observarla.

### E.07 — Un actor tiene muchos alias

Registrar taxonomía del proveedor y evitar igualar clusters sin evidencia.

### E.08 — Dos campañas comparten un VPS

No asumir autor común; la infraestructura puede ser alquilada o revendida.

### E.09 — Un feed STIX muestra relación débil

Preservar confianza y fuente; no promoverla automáticamente a atribución firme.

### E.10 — Una aplicación OAuth pide scopes amplios

Revisar consentimiento, uso posterior, propietario y autorización.

### E.11 — Un inicio MFA es exitoso pero raro

Comprobar dispositivo, sesión, cambios recientes y eventos de ayuda técnica.

### E.12 — Se detecta beacon cada 60 segundos

Buscar proceso, propósito del software, variación y datos del destino.

### E.13 — Un servidor envía 8 GB fuera de horario

Comparar backup, ventana operativa, datos de flujo y proceso de origen.

### E.14 — Se crea servicio nuevo en Windows

Corroborar ticket, binario, firma, ejecución y actividad posterior.

### E.15 — Una tarea cron aparece de madrugada

Ver usuario, archivo editado, aprobación y cuándo ejecutó realmente.

### E.16 — Un hunter encuentra 0 resultados

Explicar cobertura antes de declarar ausencia de amenaza.

### E.17 — Una regla genera 700 alertas por día

Medir duplicados, baselines y exclusiones acotadas sin perder detección.

### E.18 — Un producto informa gravedad crítica

Relacionar con activo, exposición, explotación observada y urgencia.

### E.19 — Una muestra tiene reputación mixta

Contrastar conducta, firmas, procedencia y falsos positivos.

### E.20 — Una noticia menciona intrusión sectorial

Revisar si organización utiliza tecnología afectada; no confundir riesgo con caso propio.

### E.21 — Entra un cambio de política IAM

Analizar actor, contexto, permisos concedidos y primer uso efectivo.

### E.22 — El hash es idéntico al de un reporte

Puede facilitar identidad de contenido; no prueba ejecución, origen ni impacto.

### E.23 — Un reporte necesita compartirse

Aplicar clasificación, TLP, minimización y permisos antes de enviarlo.

### E.24 — El hunting descubre cobertura ausente

Registrar la carencia como resultado y definir dueño de remediación.

### E.25 — Se necesita escalar un posible incidente

Separar hechos observados, hipótesis y acciones autorizadas.

# Mapa conceptual integral

```mermaid
flowchart TD
    CTI["Inteligencia de amenazas"] --> REQ["Requisitos y PIR"]
    REQ --> COL["Fuentes y recolección"]
    COL --> EVAL["Evaluación y análisis"]
    EVAL --> CTX["Contexto de campañas, TTP e indicadores"]
    CTX --> HYP["Hipótesis de hunting"]
    HYP --> TEL["Cobertura de telemetría"]
    TEL --> HUNT["Búsquedas en SIEM, EDR, red, identidad y nube"]
    HUNT --> DEC{ "¿Qué demuestra la evidencia?" }
    DEC -->|Actividad legítima| DOC["Documentar y ajustar baseline"]
    DEC -->|Sospechoso| TRI["Escalar o investigar más"]
    DEC -->|Cobertura insuficiente| VIS["Mejorar visibilidad"]
    TRI --> ENG["Reglas y validación"]
    DOC --> FEED["Retroalimentación"]
    VIS --> FEED
    ENG --> FEED
    FEED --> REQ
```

## Referencia rápida de diferencias

| Términos | Diferencia esencial |
|---|---|
| CTI / hunting | CTI explica amenazas y orienta decisiones; hunting busca actividad en el entorno. |
| IOC / IOA | IOC identifica observables; IOA conecta comportamiento y acción. |
| Fuente / evidencia | Una fuente produce registros; la evidencia surge de hechos relevantes para una hipótesis. |
| Observación / atribución | Observar una técnica no identifica a un grupo. |
| Threat actor / malware | El actor ejecuta operaciones; una familia de malware puede ser usada por varios actores. |
| Kill Chain / ATT&CK | Una organiza fases; el otro cataloga comportamientos y conocimiento defensivo. |
| STIX / TAXII | Uno estructura información; el otro facilita intercambio mediante API. |
| MISP / OpenCTI | Enfoques y modelos de organización distintos, que pueden complementarse. |
| Hunting / triage | El primero parte de una hipótesis proactiva; el segundo normalmente de un alerta o caso. |
| Detección / respuesta | Detectar observa; responder implica decisiones y acciones autorizadas. |
| Severidad / prioridad | La gravedad técnica no equivale a urgencia operativa. |
| Sin eventos / sin cobertura | No encontrar registros no prueba ausencia cuando el sensor no observó. |

# Fuentes y lecturas

Se priorizan fuentes institucionales, estándares y documentación oficial. Las publicaciones
de eventos públicos se usan para comprender antecedentes, no para reemplazar la verificación
local. Los enlaces se ofrecen para comprobar fechas, contenido y versiones.

- **ATT&CK:** https://attack.mitre.org/
- **ATT&CK v18:** https://attack.mitre.org/resources/updates/updates-october-2025/
- **Detection strategies:** https://attack.mitre.org/detectionstrategies/
- **STIX y TAXII:** https://oasis-open.github.io/cti-documentation/
- **Volt Typhoon:** https://content.govdelivery.com/accounts/USDHSCISA/bulletins/389465e
- **Scattered Spider:** https://attack.mitre.org/groups/G1015/
- **UNC3944:** https://cloud.google.com/blog/topics/threat-intelligence/unc3944-targets-saas-applications
- **Operation Endgame:** https://www.fbi.gov/news/press-releases/operation-endgame-coordinated-worldwide-law-enforcement-action-against-network-of-cybercriminals
- **Endgame 2025:** https://www.europol.europa.eu/media-press/newsroom/news/end-of-game-for-cybercrime-infrastructure-1025-servers-taken-down
- **Salt Typhoon:** https://www.fbi.gov/investigate/cyber/alerts/2025/fbi-seeking-tips-about-prc-targeting-of-us-telecommunications
- **MITRE group overview:** https://attack.mitre.org/groups/
- **MISP:** https://www.misp-project.org/documentation/
- **OpenCTI:** https://docs.opencti.io/latest/
- **NIST 800-61 r3:** https://csrc.nist.gov/pubs/sp/800/61/r3/final
- **NIST 800-92:** https://csrc.nist.gov/pubs/sp/800/92/final
- **CISA Cybersecurity Advisories:** https://www.cisa.gov/news-events/cybersecurity-advisories
- **Sigma:** https://sigmahq.io/docs/
- **Microsoft KQL:** https://learn.microsoft.com/en-us/kusto/query/
- **Splunk SPL:** https://docs.splunk.com/Documentation/Splunk/latest/SearchReference/WhatsInThisManual
- **Wazuh:** https://documentation.wazuh.com/current/

**Cierre de la unidad.** Una investigación útil no necesita confirmar un incidente para
aportar valor: puede revelar una hipótesis descartada, una falta de cobertura, una
dependencia mal inventariada o una regla que genera ruido. El criterio profesional consiste
en distinguir lo que sabemos, lo que inferimos y lo que todavía tenemos que medir.
