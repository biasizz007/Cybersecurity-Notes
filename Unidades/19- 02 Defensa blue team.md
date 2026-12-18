# Defensa de Red 02 — Segmentación, seguridad inalámbrica, autenticación y alta disponibilidad

> Manual de estudio y referencia técnica para Blue Team, SOC y administración defensiva de redes.
>
> **Alcance:** conceptos, diseño, implementación autorizada, diagnóstico, monitoreo, continuidad y situaciones de investigación. Los datos, IP y organizaciones de los ejemplos son ficticios, salvo las referencias históricas citadas.

## Cómo recorrer este manual

Se puede leer de principio a fin o usar como material de consulta. No hace falta memorizar todas las siglas juntas: primero conviene reconocer **qué problema resuelve cada tecnología**, después entender el intercambio real de mensajes y recién entonces configurar y monitorear. Una red puede tener protocolos correctos y seguir siendo insegura si los permisos son demasiado amplios, las personas no saben qué equipos existen o los caminos de respaldo nunca se prueban.

**Convención de los ejemplos:** `192.0.2.0/24`, `198.51.100.0/24` y `203.0.113.0/24` son redes reservadas para documentación; los dominios `.example` también son ilustrativos. Las configuraciones son orientativas y deben adaptarse a versiones, topología, restricciones y autorización del entorno. No aplicarlas a un equipo en producción sin un plan de cambios.

## Índice

1. [Historia y evolución de las defensas de red](#1-historia-y-evolución-de-las-defensas-de-red)
2. [De una LAN plana a una red segmentada](#2-de-una-lan-plana-a-una-red-segmentada)
3. [Diseño de VLAN y políticas entre segmentos](#3-diseño-de-vlan-y-políticas-entre-segmentos)
4. [DMZ, zonas de riesgo y redes no confiables](#4-dmz-zonas-de-riesgo-y-redes-no-confiables)
5. [Zero Trust: decisiones por identidad y contexto](#5-zero-trust-decisiones-por-identidad-y-contexto)
6. [Gestión de amenazas de una LAN](#6-gestión-de-amenazas-de-una-lan)
7. [Fundamentos de radio y redes Wi-Fi](#7-fundamentos-de-radio-y-redes-wi-fi)
8. [WEP, WPA, WPA2, WPA3 y WPS](#8-wep-wpa-wpa2-wpa3-y-wps)
9. [Diseño y configuración de una WLAN segura](#9-diseño-y-configuración-de-una-wlan-segura)
10. [Autenticación: identidad, factores y control de acceso](#10-autenticación-identidad-factores-y-control-de-acceso)
11. [802.1X, EAP, RADIUS y métodos empresariales](#11-8021x-eap-radius-y-métodos-empresariales)
12. [Autenticación mutua y confianza](#12-autenticación-mutua-y-confianza)
13. [Wi-Fi, Bluetooth, NFC, infrarrojo y USB](#13-wi-fi-bluetooth-nfc-infrarrojo-y-usb)
14. [Alta disponibilidad y los cinco nueves](#14-alta-disponibilidad-y-los-cinco-nueves)
15. [N+1, RAID, Spanning Tree y redundancia de router](#15-n1-raid-spanning-tree-y-redundancia-de-router)
16. [Sedes, clustering, recursos compartidos y puntos únicos de falla](#16-sedes-clustering-recursos-compartidos-y-puntos-únicos-de-falla)
17. [Backups, energía, HVAC y seguridad física](#17-backups-energía-hvac-y-seguridad-física)
18. [Operación cotidiana: qué revisar y cómo investigar](#18-operación-cotidiana-qué-revisar-y-cómo-investigar)
19. [Tres informes Blue Team resueltos](#19-tres-informes-blue-team-resueltos)
20. [Mapas conceptuales, glosario y referencias](#20-mapas-conceptuales-glosario-y-referencias)

---


## 1. Historia y evolución de las defensas de red

En redes pequeñas era habitual conectar equipos a un mismo segmento Ethernet y resolver la seguridad con contraseñas de usuarios y, más tarde, un firewall entre la oficina e Internet. Esa arquitectura era sencilla de administrar, pero tenía una debilidad clara: si una máquina quedaba comprometida, podía compartir el mismo dominio de difusión con otras estaciones y descubrir servicios internos con relativa facilidad.

Los switches sustituyeron gradualmente a los hubs y permitieron separar dominios de colisión. Después, la definición de redes virtuales mediante IEEE 802.1Q hizo posible compartir infraestructura física manteniendo dominios de capa 2 diferenciados. La segmentación pasó de depender solo de edificios y cables a expresarse también como política lógica. No hay que confundir esa evolución con una garantía automática de seguridad: separar el tráfico entre VLAN no significa que el tráfico entre ellas esté denegado.

La aparición de Internet comercial y de servicios expuestos volvió común la DMZ. El principio era no colocar servidores accesibles desde Internet en la misma red donde estaban las estaciones o la base de datos central. Con el tiempo aparecieron firewalls internos, IPS, sistemas de identificación de dispositivos, políticas por identidad, microsegmentación y estrategias Zero Trust.

En paralelo, el acceso Wi-Fi pasó de WEP a WPA y WPA2, y luego a WPA3. La evolución no fue solamente criptográfica: también cambió cómo se autentican los equipos, cómo se manejan las claves y qué se hace frente a redes públicas, dispositivos IoT y métodos heredados.

Para alta disponibilidad ocurrió algo parecido. Antes se pensaba en «tener un equipo de repuesto». En sistemas críticos hoy también importan los dominios de falla, la replicación, el tiempo de conmutación, la consistencia de los datos, los procedimientos de recuperación y el error humano. Tener dos servidores no sirve si ambos dependen del mismo switch sin respaldo.

### Línea temporal de ideas clave

| Evolución | Qué permitió | Qué problema siguió existiendo |
|---|---|---|
| Ethernet compartido | Conectividad local simple | Amplia exposición a fallas y escuchas en medios compartidos |
| Switching | Mejor rendimiento y separación de colisiones | Dominio de difusión y permisos todavía amplios |
| VLAN / 802.1Q | Segmentos lógicos sobre switches compartidos | Hacen falta controles de enrutamiento y autorización |
| DMZ y firewall interno | Aislar servicios expuestos y rutas sensibles | Políticas demasiado permisivas siguen siendo posibles |
| 802.1X y NAC | Condicionar acceso a una identidad y atributos | Fallas de certificados, excepciones y disponibilidad de AAA |
| WPA3 y OWE | Mejorar la seguridad de acceso inalámbrico | Errores de configuración, endpoints débiles y redes mixtas |
| Zero Trust | Evaluar acceso a recursos según identidad y contexto | Se necesita inventario, operación y monitoreo sostenidos |
| Diseños resilientes | Sobrevivir a componentes y eventos de falla | Complejidad, dependencias comunes y pruebas insuficientes |

### Mapa conceptual histórico

```mermaid
flowchart LR
  A[LAN compartida] --> B[Switches]
  B --> C[VLAN y ACL]
  C --> D[DMZ y segmentación interna]
  D --> E[Identidad y NAC]
  E --> F[Zero Trust y microsegmentación]
  F --> G[Resiliencia y monitoreo continuo]
```

**Situación profesional:** una organización tiene firewall de última generación pero todos los puestos, impresoras y servidores comparten la misma VLAN. El principal problema no está en el perímetro, sino en el tránsito interno. Antes de contratar otra herramienta, conviene levantar inventario, flujos permitidos, dependencias y segmentos de mayor impacto.


## 2. De una LAN plana a una red segmentada

Una **LAN** es una red de área local. No significa que necesariamente sea insegura: describe alcance y conectividad. Una **VLAN** es un dominio lógico de capa 2 que permite separar equipos aunque estén conectados a la misma infraestructura física. En muchos diseños cada VLAN corresponde a una subred IP diferente, aunque esa relación responde a una decisión de arquitectura, no a que VLAN y subred sean el mismo concepto.

Imaginemos 60 puestos, 12 impresoras, cámaras, un servidor de archivos y una sala de visitas. Si todo vive en el mismo dominio de difusión, los broadcasts, parte del descubrimiento de servicios y muchos intentos de conexión quedan mezclados. Cuando un equipo de visitas necesita Internet, no hay razón para que alcance la interfaz administrativa de las cámaras.

### Qué cambia cuando paso de LAN plana a VLAN

| Pregunta | LAN plana | LAN con VLAN bien diseñadas |
|---|---|---|
| ¿Quién comparte difusión de capa 2? | Muchos equipos distintos | Equipos agrupados por necesidad |
| ¿Hay límite al acceso entre departamentos? | Depende de filtros locales | Se puede controlar en el punto de enrutamiento |
| ¿El acceso entre VLAN es imposible? | No aplica | **No:** puede habilitarse con router o switch capa 3 |
| ¿Se reducen ciertos movimientos laterales? | Hay mayor exposición | Sí, si existen ACL/firewalls y políticas restrictivas |
| ¿Qué pasa con DHCP? | Puede haber un único dominio | Suele haber ámbito por VLAN y, si corresponde, relay |
| ¿Hace falta proteger puertos? | Sí | Todavía más: trunks, puertos no usados y VLAN nativa |

### El 802.1Q y lo que pasa en un trunk

En un puerto de acceso, el switch asocia tramas de un dispositivo a una VLAN. En un **trunk**, una trama Ethernet puede llevar una etiqueta 802.1Q con el identificador VLAN; eso permite transportar varias VLAN entre switches o hacia equipos capaces de reconocerlas. La etiqueta no autentica al usuario ni cifra el contenido. No debe usarse como reemplazo de un firewall.

```mermaid
flowchart TD
  A[PC de Recursos Humanos] --> B[Puerto de acceso VLAN 10]
  C[PC de Finanzas] --> D[Puerto de acceso VLAN 20]
  B --> E[Switch de acceso]
  D --> E
  E --> F[Trunk 802.1Q]
  F --> G[Switch capa 3 / Firewall]
  G --> H{Política entre VLAN}
  H -->|Permitido| I[Servicio autorizado]
  H -->|Denegado| J[Registro de bloqueo]
```

### Ejemplo de red con cinco segmentos

| VLAN | Red de ejemplo | Uso | Política orientativa |
|---|---|---|---|
| 10 | 192.0.2.0/27 | Administración | Acceso a aplicaciones y servicios aprobados |
| 20 | 192.0.2.32/27 | Personal | Acceso limitado a aplicaciones de negocio |
| 30 | 192.0.2.64/27 | IoT / impresoras | Solo a servidores de gestión estrictamente necesarios |
| 40 | 192.0.2.96/27 | Visitas | Internet; sin acceso a redes internas |
| 50 | 192.0.2.128/27 | Gestión de infraestructura | Acceso restringido desde estaciones administrativas |

Las subredes aquí son **ilustrativas** y pertenecen al bloque reservado de documentación. En una red real se eligen rangos privados y planes de direccionamiento adaptados al entorno.

### Qué mejora y qué no

La segmentación acota el alcance de fallas y facilita investigar conexiones no esperadas. También ordena políticas y puede reducir tráfico broadcast. Pero una mala ACL como `permit ip any any`, un trunk mal configurado o una cuenta administradora con acceso excesivo puede deshacer gran parte del beneficio.

**Caso resuelto — impresora comprometida:** la impresora `PRN-08` intenta conectarse a un controlador de dominio por SMB. La política permite únicamente impresión hacia el servidor correspondiente y bloquea el resto. El firewall registra la denegación. **Conclusión:** la segmentación limitó un intento de comunicación no necesario; ese registro justifica investigar la impresora, pero no demuestra por sí mismo que haya malware. Se revisan firmware, credenciales, tareas y conexiones previas.

**Caso resuelto — invitados con acceso a la intranet:** una red de invitados usa VLAN 40, pero una ruta inter-VLAN permite llegar al servidor de archivos. El equipo está separado en capa 2, no en política de acceso. **Corrección:** denegar por defecto el tránsito hacia zonas internas, definir solo servicios necesarios, probar acceso permitido y denegado, y registrar eventos de rechazo.

### Protección de los datos dentro de una VLAN

La VLAN ayuda a separar caminos, pero no garantiza confidencialidad ni integridad extremo a extremo. Para datos sensibles hacen falta protocolos cifrados (TLS, SSH, IPsec según el caso), autenticación de aplicaciones, mínimo privilegio, controles de almacenamiento y monitoreo. En una auditoría, preguntar «¿los datos están en una VLAN protegida?» es insuficiente: hay que comprobar qué credenciales autorizan la consulta y qué ocurre si se compromete una estación de trabajo.


## 3. Diseño de VLAN y políticas entre segmentos

La segmentación útil empieza por **flujos**, no por números de VLAN. Antes de crear diez segmentos conviene saber quién usa cada aplicación, qué puertos y protocolos necesita, qué dependencia comparte con otros servicios y quién administra los dispositivos.

### Método de diseño profesional

1. **Inventariar:** estaciones, servidores, AP, cámaras, impresoras, equipos OT y activos que no pueden actualizarse.
2. **Clasificar:** sensibilidad de los datos, criticidad y exposición. Los dispositivos de gestión deberían quedar separados de usuarios e invitados.
3. **Mapear flujos:** origen, destino, servicio, puerto, sentido e identidad. Evitar permitir subredes completas sin una razón concreta.
4. **Definir zonas:** usuarios, servidores, gestión, IoT, visitas, DMZ y servicios compartidos.
5. **Crear segmentos:** puertos de acceso, trunks con VLAN explícitas, gateways y DHCP relay según necesidad.
6. **Aplicar políticas:** denegar entre zonas salvo excepciones documentadas; permitir lo necesario a DNS, NTP y autenticación.
7. **Validar:** pruebas positivas y negativas, observabilidad, rollback y comunicación de cambios.

### Un ejemplo de configuración orientativa, no universal

```text
! Sintaxis tipo Cisco IOS; verificar plataforma y versión antes de usar.
vlan 10
 name ADMINISTRACION
vlan 20
 name PERSONAL
vlan 40
 name INVITADOS

interface GigabitEthernet1/0/5
 description Puesto de administracion
 switchport mode access
 switchport access vlan 10
 spanning-tree portfast

interface GigabitEthernet1/0/48
 description Uplink hacia distribucion
 switchport mode trunk
 switchport trunk allowed vlan 10,20,40
```

Esto crea la segmentación de capa 2, **no** la política de filtrado entre VLAN. El control inter-VLAN debe existir en el firewall o las ACL del equipo de capa 3. `portfast` solo corresponde a puertos de borde, no a enlaces entre switches; las protecciones BPDU Guard y la política STP dependen del diseño.

### Microsegmentación

La microsegmentación suele llevar el control más cerca de la carga de trabajo: una VM, un contenedor, un proceso o una identidad. Dos servidores de la misma subred podrían tener permisos distintos porque pertenecen a aplicaciones diferentes. Se implementa con firewalls de host, controles de virtualización, service mesh o sistemas de políticas.

| Enfoque | Unidad de control | Ventaja | Límite |
|---|---|---|---|
| VLAN | Dominio de capa 2 | Separación y operación de red | No filtra por sí sola |
| ACL de red | IP, puerto, protocolo | Simple y rápida | Difícil de mantener con cargas cambiantes |
| Firewall entre zonas | Sesión, app, contexto | Control central y registro | Depende de rutas visibles y reglas correctas |
| Microsegmentación | Workload, identidad, etiqueta | Granularidad | Exige inventario y gobernanza |
| Zero Trust | Decisión contextual por recurso | Reduce confianza implícita | No es un producto único |

### Qué miraría durante una investigación

Un bloque inter-VLAN repetido puede ser un equipo mal configurado, un escaneo o un usuario intentando usar un servicio que cambió de ubicación. Para distinguirlo, conviene reunir origen, destino, hora en UTC, política aplicada, volumen, frecuencia y contexto de cambios. **La regla que bloquea es parte de la defensa; el log que deja permite comprobar si la defensa realmente está haciendo lo previsto.**


## 4. DMZ, zonas de riesgo y redes no confiables

La **DMZ** (zona desmilitarizada) es un segmento destinado a alojar servicios que necesitan intercambiar tráfico con redes menos confiables, normalmente Internet. La idea es evitar que un sistema expuesto comparta directamente el mismo nivel de confianza que los sistemas internos sensibles.

No tiene por qué ser un conjunto de máquinas físicas. Puede existir mediante redes virtuales, interfaces de firewall, ACL, balanceadores y controles en la nube. Lo importante no es el nombre DMZ: es **qué caminos están permitidos**.

### Modelo de tres zonas

```mermaid
flowchart LR
  I[Internet - no confiable] --> FW1[Firewall perimetral]
  FW1 --> W[DMZ - reverse proxy / web]
  W --> FW2[Firewall interno]
  FW2 --> A[Aplicación interna]
  A --> DB[(Base de datos privada)]
  FW1 -. denegado .-> DB
  I -. sin ruta directa .-> A
```

**Ejemplo:** una tienda publica HTTPS desde un reverse proxy de la DMZ. Este se conecta únicamente a la aplicación interna por el puerto requerido. La base de datos solo acepta conexiones desde el servidor de aplicación, nunca desde Internet ni desde el proxy. El ingreso administrativo ocurre por una red de gestión con MFA.

### Cómo se decide una regla en una DMZ

| Flujo solicitado | Decisión posible | Razón |
|---|---|---|
| Internet → reverse proxy :443 | Permitir | Servicio publicado y necesario |
| Internet → base de datos :5432 | Denegar | No es un servicio público |
| DMZ → aplicación interna :8443 | Permitir con origen acotado | Dependencia documentada |
| DMZ → cualquier equipo interno :any | Denegar | Riesgo de movimiento lateral |
| Administración → DMZ por SSH | Permitir desde jump host autorizado | Trazabilidad y aislamiento |
| DMZ → Internet saliente | Restringir | Evitar salidas arbitrarias de un servidor expuesto |

### Zonas de riesgo

No hay una única escala universal de «zonas seguras». Una clasificación útil puede hablar de **zona pública**, **zona de servicios expuestos**, **zona de usuarios**, **zona de servidores**, **zona de datos críticos** y **zona de gestión**. La criticidad proviene de los activos y permisos, no solamente de la dirección IP.

### Redes no confiables y acceso remoto

Considerar una red «no confiable» no implica que todo paquete sea malicioso; significa que su ubicación no constituye una prueba suficiente de identidad. Un empleado conectado desde una cafetería puede acceder a una aplicación autorizada si supera controles de identidad, dispositivo y sesión. Un equipo dentro de la oficina no debería recibir automáticamente permisos de administrador.

**Caso resuelto — servidor web de la DMZ que consulta Active Directory:** un proxy publicado comienza a buscar servicios LDAP en controladores de dominio. El diseño aprobado solo necesitaba tráfico HTTPS hacia un backend. Esa diferencia no prueba compromiso, pero sí señala una dependencia inesperada. Se revisan los procesos, cambios recientes, autenticaciones y la regla de salida; la primera corrección es restringir lo no autorizado, con aprobación del responsable del servicio.


## 5. Zero Trust: decisiones por identidad y contexto

**Zero Trust no significa «no confiar nunca en ninguna persona».** Significa no conceder acceso implícito únicamente por estar conectado a una red determinada. La solicitud se evalúa para el recurso concreto: quién la hace, desde qué dispositivo, con qué sesión, en qué condiciones y para realizar qué acción.

NIST SP 800-207 describe esta arquitectura como una estrategia integral de protección de recursos, no como una marca de firewall. Es compatible con segmentación, MFA, identidad, monitoreo y decisiones continuas de autorización.

### Componentes conceptuales

- **Sujeto:** persona, servicio o proceso que solicita acceso.
- **Recurso:** aplicación, base de datos, API o dispositivo que se quiere usar.
- **Motor de política:** evalúa atributos y decide si corresponde acceso.
- **Punto de aplicación de política:** permite, limita o bloquea la conexión.
- **Telemetría:** señales de identidad, endpoint, riesgo, sesión y actividad.

```mermaid
flowchart TD
  U[Usuario / servicio solicita recurso] --> ID[Verificación de identidad]
  ID --> POST[Estado del dispositivo y sesión]
  POST --> POLICY{Política: recurso y acción}
  POLICY -->|Aprobado| PEP[Control aplica acceso mínimo]
  POLICY -->|Rechazado| LOG[Deniega y registra]
  PEP --> R[Recurso específico]
  R --> RE[Monitoreo y reevaluación]
  RE --> POLICY
```

### Ejemplo concreto

Una analista de finanzas inicia sesión correctamente con MFA desde una notebook corporativa actualizada. La política permite ver reportes, pero no modificar los registros de nómina. Si intenta descargar miles de documentos desde un equipo no administrado, esa solicitud puede requerir una decisión distinta. **Autenticación y autorización no son lo mismo**: saber quién es alguien no equivale a darle permiso para todo.

### Cómo se relaciona con DMZ y VLAN

Las VLAN ordenan el tráfico de red. La DMZ reduce conexiones directas entre zonas expuestas y sensibles. Zero Trust agrega controles basados en identidad, recursos y contexto. Es razonable utilizarlos juntos. Una arquitectura Zero Trust puede seguir necesitando VLAN y firewalls, y una red muy segmentada puede no aplicar todavía principios Zero Trust.

**Nota profesional:** las políticas se construyen alrededor de recursos reales. Si nadie sabe qué aplicaciones existen ni quién depende de ellas, se pueden producir interrupciones masivas o reglas de excepción permanentes que terminan anulando el modelo.


## 6. Gestión de amenazas de una LAN

En una LAN los riesgos no se limitan a «alguien que entra desde Internet». También importan el equipo de una persona que se conecta a una sala, una impresora con firmware desactualizado, una conexión inalámbrica no autorizada, errores de spanning tree o un servidor que quedó en una VLAN equivocada.

### Amenazas y controles

| Riesgo | Señal observable | Control preventivo | Respuesta operativa |
|---|---|---|---|
| DHCP no autorizado | Clientes reciben gateway o DNS inesperado | DHCP snooping y puertos confiables | Identificar puerto físico y retirar servicio no aprobado |
| ARP spoofing | Cambios anómalos de MAC / gateway | Dynamic ARP Inspection donde aplique | Correlacionar ARP, switch y sesión del cliente |
| VLAN mal asignada | Tráfico aparece en zona inesperada | Plantillas, 802.1X, cambios controlados | Revisar puerto, trunk y perfil NAC |
| Dispositivo desconocido | Nueva MAC/OUI o certificado ausente | NAC, inventario y puertos deshabilitados | Localizar punto de conexión y responsable |
| Credenciales comprometidas | Accesos anómalos a varios recursos | MFA, mínimos privilegios y segmentación | Investigar sesión, permisos y cambios |
| Ataque de capa 2 / loop | Tormenta broadcast, MAC flapping | RSTP, BPDU Guard, storm control | Aislar segmento afectado de forma autorizada |
| IoT vulnerable | DNS raro, acceso a servicios internos | VLAN IoT y administración separada | Revisar firmware, credenciales y egress |
| Pérdida de monitoreo | Caída de syslog/NTP/SNMP | Supervisión de salud y rutas alternativas | Tratar pérdida de visibilidad como riesgo operativo |

### Qué haría un Blue Team en el día a día

Al comenzar el turno revisaría los cambios aprobados, el estado de los sensores y los segmentos con activos sensibles. Ante una alerta nueva, ubicaría **qué VLAN tiene el origen**, cuál es el servicio de destino, qué firewall intervino, qué usuario o dispositivo estaba detrás y qué comportamiento se considera normal en esa zona. No empezaría bloqueando direcciones IP de forma indiscriminada: una IP puede pertenecer a un balanceador, NAT o DNS compartido.

### Historia breve de un incidente simulado

A las 09:14 se disparan alertas por conexiones desde una cámara IP hacia estaciones administrativas. En el switch aparece la cámara conectada a un puerto de la VLAN de usuarios, no a la VLAN IoT. No hay evidencia suficiente para afirmar que la cámara está infectada, pero sí existe un fallo de control: el puerto quedó con la VLAN incorrecta durante un reemplazo. Se corrige la asignación, se verifica el inventario y se revisa el firmware. **La lección no es que todo tráfico raro sea ataque; es que la configuración de red también forma parte de la seguridad.**


## 7. Fundamentos de radio y redes Wi-Fi

Wi-Fi es una familia de tecnologías de red inalámbrica basada en IEEE 802.11. El medio compartido es radioeléctrico; varios dispositivos compiten por tiempo de transmisión en un canal. Por eso no alcanza con pensar en IP, router y contraseña: también importan potencia, interferencias, distancia, canales, bandas, roaming y capacidad del punto de acceso.

### Elementos básicos

- **STA (estación):** dispositivo cliente, como notebook o teléfono.
- **AP (access point):** equipo que ofrece la WLAN y conecta clientes a la infraestructura.
- **SSID:** nombre lógico de una red WLAN; no es por sí mismo una medida de seguridad.
- **BSSID:** identificador asociado al conjunto de servicios básicos, normalmente relacionado con una interfaz de radio del AP.
- **Asociación:** establecimiento de una relación de enlace entre estación y AP.
- **Autenticación/negociación de seguridad:** según modo, puede incluir SAE o 802.1X/EAP.
- **Roaming:** cambio de AP al moverse dentro de una WLAN; requiere diseño de cobertura y continuidad de sesiones.

### 2,4 GHz, 5 GHz y 6 GHz

| Banda | Fortalezas habituales | Riesgos o límites de diseño |
|---|---|---|
| 2,4 GHz | Mayor alcance relativo y compatibilidad | Más interferencias y pocos canales no superpuestos |
| 5 GHz | Más canales y mejor capacidad en muchos entornos | Menor alcance relativo; DFS puede influir |
| 6 GHz | Más espectro disponible para equipos compatibles | Requiere clientes y modos de seguridad compatibles; cobertura variable |

El mejor diseño no es el que muestra la mayor cantidad de barras de señal, sino el que ofrece **cobertura, capacidad y seguridad estable**. En un edificio grande se necesitan relevamientos, canales bien elegidos, potencia razonable, AP administrados y pruebas de roaming.

### Flujo básico de conexión

```mermaid
sequenceDiagram
  participant C as Cliente
  participant A as Punto de acceso
  participant N as Red
  C->>A: Descubre SSID / capacidades
  C->>A: Autenticación y asociación según modo
  A-->>C: Respuesta y estado
  C->>A: Negociación de claves / control de acceso
  C->>N: Solicita configuración IP (DHCP o equivalente)
  N-->>C: Parámetros de red
  C->>N: DNS y acceso a servicios autorizados
```

**Precisión importante:** este diagrama resume caminos posibles; en WPA3-Enterprise, por ejemplo, la negociación EAP/RADIUS tiene una secuencia particular, y una conexión Wi-Fi puede existir sin que aún haya conectividad IP. En redes empresariales conviene distinguir si falló radio, asociación, autenticación, autorización, DHCP o resolución DNS.


## 8. WEP, WPA, WPA2, WPA3 y WPS

Este capítulo tiene varias siglas parecidas, pero conviene separarlas bien. **WPA, WPA2 y WPA3** identifican generaciones de protección Wi-Fi promovidas por Wi-Fi Alliance; **WPS** es una función para incorporar equipos a una red de manera más simple, no un «WPA4» ni una nueva versión del cifrado. WEP es la protección histórica anterior, considerada insegura.

### 8.1 WEP: por qué quedó atrás

WEP intentó proteger la confidencialidad de 802.11 mediante RC4 y mecanismos de integridad insuficientes. El diseño tenía debilidades conocidas: vectores de inicialización limitados, gestión de claves deficiente y vulnerabilidades criptográficas. No debe seleccionarse para redes modernas. Si un dispositivo solo acepta WEP, la decisión correcta suele ser reemplazarlo o aislarlo mientras se planifica su retiro.

### 8.2 WPA original: transición desde WEP

WPA apareció como una mejora que pudiera adoptarse en parte del hardware anterior a WPA2. Su asociación histórica con **TKIP** explica muchas confusiones: TKIP introdujo cambios de claves y mecanismos de protección para superar problemas de WEP, pero hoy es una tecnología heredada que no conviene habilitar. WPA original no equivale a WPA2-AES ni a WPA3.

**Dónde se usó:** redes domésticas y empresariales de transición. **Qué haría hoy:** revisar si el equipo anuncia TKIP y planificar su eliminación. Conservarlo por un dispositivo viejo afecta a toda la política inalámbrica.

#### Flujo conceptual de WPA-TKIP (histórico)

```mermaid
flowchart TD
  A[Cliente descubre WLAN WPA] --> B[Conoce parámetros de seguridad]
  B --> C[PSK o autenticación empresarial]
  C --> D[Intercambio de claves]
  D --> E[Protección histórica con TKIP]
  E --> F[Comunicación protegida según capacidades]
  F --> G[Estado actual: tecnología obsoleta, migrar]
```

### 8.3 WPA2-Personal: contraseña compartida y AES-CCMP

WPA2 se volvió el estándar dominante durante años. En modo Personal se configura una contraseña compartida para el SSID y se derivan claves de sesión mediante el intercambio correspondiente. La protección recomendada es **AES-CCMP**. Esto no significa que toda instalación WPA2 sea segura: una contraseña corta o reutilizada, WPS habilitado, una configuración mixta obsoleta o un endpoint vulnerable pueden generar riesgos.

**El handshake de cuatro vías** comprueba posesión de material de clave compartido y deriva claves temporales. No envía la contraseña de Wi-Fi en texto claro. Un error habitual es creer que, porque hay cuatro mensajes, el acceso a la aplicación ya está autorizado; solo se estableció seguridad de enlace.

#### Flujo propio de WPA2-Personal

```mermaid
flowchart TD
  C[Cliente selecciona SSID WPA2-Personal] --> S[Asociación con AP]
  S --> P[Cliente y AP disponen de material derivado de PSK]
  P --> H[Handshake de 4 vías]
  H --> K[Derivación e instalación de claves de sesión]
  K --> T[Tramas protegidas con AES-CCMP]
  T --> I[Configuración IP y políticas de acceso a recursos]
```

### 8.4 WPA2-Enterprise: 802.1X/EAP

En lugar de compartir una contraseña entre toda una oficina, la WLAN puede autenticarse a través de un servidor de identidad. El cliente negocia un método EAP, el AP actúa como **authenticator**, y un servidor AAA —frecuentemente RADIUS— evalúa las credenciales o certificados. Las claves de sesión se derivan del resultado autenticado.

**Ventaja:** cada persona o equipo puede tener identidad y permisos propios. **Riesgo habitual:** aceptar certificados del servidor sin validación adecuada o permitir métodos de autenticación débiles. Un AP con WPA2-Enterprise mal configurado no es necesariamente mejor que WPA2-Personal correctamente gestionado.

#### Flujo propio de WPA2-Enterprise

```mermaid
sequenceDiagram
  participant C as Cliente
  participant AP as AP / authenticator
  participant R as RADIUS / EAP server
  C->>AP: Asociación y EAPOL
  AP->>R: Mensajes EAP transportados por RADIUS
  R-->>AP: Desafíos / solicitud de credenciales
  AP-->>C: Mensajes EAP
  C->>AP: Respuesta EAP / certificado según método
  AP->>R: Respuestas EAP
  R-->>AP: Accept / Reject y material autorizado
  AP-->>C: Resultado y negociación de claves de enlace
  C->>AP: Tráfico protegido; acceso según política
```

### 8.5 WPA3-Personal: SAE

WPA3-Personal reemplaza el mecanismo PSK tradicional de WPA2-Personal por **SAE (Simultaneous Authentication of Equals)**. SAE utiliza un intercambio autenticado basado en la contraseña, con propiedades que dificultan ataques de diccionario fuera de línea a partir de una captura pasiva. No elimina el riesgo de contraseñas pobres, engaño al usuario ni vulnerabilidades de implementación.

WPA3 también requiere protecciones modernas de tramas de gestión (**PMF**, Protected Management Frames) en modos correspondientes. Es importante comprobar cliente, firmware y AP; decir «el router soporta WPA3» no significa que todos los clientes se conecten necesariamente con WPA3.

#### Flujo propio de WPA3-Personal

```mermaid
flowchart TD
  A[Cliente elige SSID WPA3-Personal] --> B[Capacidades y asociación]
  B --> C[SAE commit / confirm entre pares]
  C --> D{¿SAE exitoso?}
  D -->|No| E[Rechazo / registro]
  D -->|Sí| F[Derivación de material de claves]
  F --> G[Handshake de claves y PMF]
  G --> H[Datos protegidos y acceso posterior]
```

### 8.6 WPA3-Enterprise y modo de 192 bits

WPA3-Enterprise está orientado a redes administradas con autenticación empresarial. Existen perfiles y requisitos específicos, incluido un modo de seguridad de 192 bits para determinados entornos de alta exigencia. **No hay que reducirlo a «WPA3 siempre usa 192 bits»**: WPA3-Personal y los perfiles empresariales convencionales no se describen de esa manera.

Para desplegarlo se necesita verificar compatibilidad de AP, controladores, clientes, certificados y servicios AAA. En organizaciones con cientos de dispositivos conviene pilotear con grupos pequeños y registrar modos reales de asociación antes de exigir una migración total.

#### Flujo propio de WPA3-Enterprise

```mermaid
flowchart TD
  A[Cliente identifica SSID Enterprise] --> B[Asociación con AP]
  B --> C[802.1X / EAP con servidor AAA]
  C --> D{¿Identidad y política válidas?}
  D -->|No| E[Acceso rechazado]
  D -->|Sí| F[Derivación de claves / cifrado de enlace]
  F --> G[PMF y controles del perfil WPA3]
  G --> H[Asignación de rol / VLAN / permisos]
```

### 8.7 WPS: onboarding, no seguridad del enlace

WPS se diseñó para simplificar la incorporación de equipos a Wi-Fi mediante métodos como botón físico (**PBC**) o PIN. El mecanismo de PIN tuvo riesgos históricos graves por la forma de comprobar combinaciones y por implementaciones sin límites adecuados. Por eso, la recomendación defensiva general es **deshabilitar WPS cuando sea posible**, especialmente la modalidad PIN, y administrar el enrolamiento con métodos más robustos.

#### Flujo propio de WPS-PBC

```mermaid
flowchart TD
  A[Administrador habilita ventana WPS por botón] --> B[Dispositivo solicita enrolarse]
  B --> C{¿Se cumplen condiciones de ventana y compatibilidad?}
  C -->|No| D[Sin incorporación]
  C -->|Sí| E[AP entrega o establece parámetros Wi-Fi]
  E --> F[Equipo intenta asociación normal]
  F --> G[Se aplica seguridad del SSID, no una versión WPS de cifrado]
```

### 8.8 WPA2/WPA3 Transitional y OWE

En el modo **WPA2/WPA3 de transición**, un mismo SSID puede admitir clientes antiguos y modernos. La conveniencia es operativa, pero se necesita observar a qué modo se conecta realmente cada equipo y revisar riesgos de downgrade y compatibilidad. No presentar el modo mixto como equivalente a una red WPA3 exclusiva.

**OWE (Opportunistic Wireless Encryption)**, comercializado como *Wi-Fi Enhanced Open*, aporta cifrado de enlace a redes abiertas compatibles sin requerir contraseña compartida. **No autentica por sí mismo la identidad del punto de acceso**: cifrar el enlace no equivale a confiar en la red pública ni protege contra todos los ataques de intermediario.

### 8.9 Comparación integral

| Tecnología | Modo / autenticación típica | Protección | Estado o recomendación |
|---|---|---|---|
| WEP | Claves históricas, mecanismos débiles | RC4/WEP | Retirar |
| WPA original | PSK o Enterprise, TKIP | TKIP histórico | Obsoleto; migrar |
| WPA2-Personal | PSK | AES-CCMP | Usable si está bien administrado; migrar cuando sea posible |
| WPA2-Enterprise | 802.1X/EAP | AES-CCMP | Adecuado con métodos/certificados robustos |
| WPA3-Personal | SAE | Protecciones modernas + PMF | Preferible en redes personales compatibles |
| WPA3-Enterprise | 802.1X/EAP | Controles reforzados y PMF | Preferible en entornos empresariales compatibles |
| WPA3-Enterprise 192-bit | Perfil empresarial específico | Suite criptográfica de alta exigencia | Aplicar donde sea requerido y compatible |
| WPA2/WPA3 Transitional | PSK y SAE coexistentes | Depende del cliente | Usar como puente migratorio controlado |
| OWE / Enhanced Open | Sin autenticación de identidad de AP | Cifrado oportunista | Mejor que abierto sin cifrar; no reemplaza VPN/TLS |
| WPS | Botón / PIN de enrolamiento | No define cifrado final | Deshabilitar si es posible, sobre todo PIN |

### Tres escenarios que aclaran las diferencias

**A. Un dispositivo antiguo exige WPA-TKIP.** No conviene debilitar todo el SSID corporativo. Se analiza reemplazo o un segmento muy restringido y temporal, con vencimiento de excepción.

**B. WPA3 activado y un cliente sigue usando WPA2.** El AP está en modo mixto. La revisión debe mirar eventos de asociación por cliente y no solamente la pantalla de configuración del SSID.

**C. Una cafetería ofrece Wi-Fi abierto con OWE.** La conexión puede protegerse frente a escucha pasiva local, pero el usuario debe seguir verificando HTTPS y la legitimidad del servicio. OWE no convierte a la cafetería en red de confianza.


## 9. Diseño y configuración de una WLAN segura

En un entorno empresarial es preferible tomar decisiones sobre **identidad, seguridad, radio y red de datos** de manera coordinada. Una WLAN excelente desde el punto de vista de cobertura puede seguir siendo insegura si todos usan la misma clave durante años.

### Modelo recomendado para una oficina

| SSID | Usuarios | Protección | Segmentación | Política posterior |
|---|---|---|---|---|
| EMPRESA | Equipos administrados | WPA3-Enterprise / EAP-TLS cuando sea compatible | VLAN corporativa dinámica o por rol | Acceso a aplicaciones autorizadas |
| INVITADOS | Visitantes | Portal/OWE o modo compatible según contexto | VLAN invitados | Internet únicamente; sin LAN interna |
| IOT-CONTROLADO | Dispositivos sin 802.1X | Perfil separado y enrolamiento controlado | VLAN IoT | Solo servicios concretos |
| ADMIN-WIFI | Personal autorizado | Enterprise con certificados y controles adicionales | Zona de gestión | Acceso restringido y auditado |

No existe una cifra ideal universal de SSID. Crear demasiados aumenta la señalización y complica operaciones; conviene equilibrar funciones, compatibilidad y segmentación.

### Configuración profesional paso a paso

1. Relevar modelos de cliente y versiones de sistema/firmware.
2. Definir qué SSID realmente hace falta y asociarlo con una política de acceso.
3. Si se elige WPA3-Enterprise, disponer de PKI, perfiles EAP y AAA redundantes.
4. Configurar certificado del servidor AAA y **validarlo en los clientes**; no aceptar cualquier certificado.
5. Separar invitados y dispositivos heredados de sistemas internos.
6. Habilitar registros de asociación, rechazo, eventos RADIUS y cambios de configuración.
7. Revisar PMF, deshabilitar WPS, actualizar firmware y administrar claves.
8. Probar clientes reales, roaming, cambios de AP y caída de un servidor RADIUS.
9. Documentar compatibilidad y excepciones con responsable y vencimiento.

### Diagnóstico: el usuario dice «Wi-Fi conectado, sin Internet»

Esto puede ocurrir con radio y asociación correctas. Hay que identificar en qué etapa se rompe el flujo:

```mermaid
flowchart TD
  A[Cliente ve SSID] --> B{¿Asocia con AP?}
  B -->|No| C[Radio, potencia, canal, seguridad compatible]
  B -->|Sí| D{¿Autenticación exitosa?}
  D -->|No| E[EAP, SAE, certificados, RADIUS, clave]
  D -->|Sí| F{¿Obtiene IP, gateway y DNS?}
  F -->|No| G[DHCP, VLAN, relay, scope]
  F -->|Sí| H{¿Llega a gateway y resuelve DNS?}
  H -->|No| I[ACL, routing, DNS]
  H -->|Sí| J[Revisar firewall, proxy, TLS y aplicación]
```

**Caso resuelto — certificado renovado:** después del cambio de certificado de RADIUS, una parte de los portátiles deja de conectarse. Los logs muestran rechazo de validación de confianza; no es un problema de señal ni de contraseña. La remediación correcta es distribuir la cadena de confianza y el perfil del servidor esperado, no desactivar la verificación de certificado para «hacerlo funcionar».

**Caso resuelto — IoT en VLAN equivocada:** sensores inalámbricos se conectan bien, reciben IP y fallan al enviar lecturas. El controlador les asignó una VLAN diferente por un cambio de perfil. Se detecta con logs de autenticación, DHCP y firewall. La solución es restablecer política y verificar flujos exactos, no abrir temporalmente toda la red.


## 10. Autenticación: identidad, factores y control de acceso

**Autenticación** es el proceso de comprobar una identidad o una afirmación sobre ella. No debe confundirse con **identificación** (decir quién soy), **autorización** (decidir qué puedo hacer) ni **contabilidad/auditoría** (registrar qué ocurrió). En redes suele usarse la sigla AAA: Authentication, Authorization, Accounting.

### Cuadro conceptual

```mermaid
flowchart LR
  A[Dispositivo o persona afirma identidad] --> B[Autenticación: ¿quién es?]
  B --> C{¿Prueba válida?}
  C -->|No| D[Rechazo / auditoría]
  C -->|Sí| E[Autorización: ¿qué recurso y acción?]
  E --> F[Acceso mínimo]
  F --> G[Accounting: registrar sesión, actividad y resultado]
```

### Factores de autenticación

- **Conocimiento:** algo que sé, como una contraseña o PIN.
- **Posesión:** algo que tengo, como token físico o clave privada en un dispositivo.
- **Inherencia:** alguna característica biométrica, con las limitaciones inherentes a ese método.

Dos contraseñas no equivalen a dos factores distintos. Para autenticación fuerte conviene evaluar resistencia a phishing, gestión de credenciales, recuperación de cuenta y protección del canal, no solo contar cuántas pantallas aparecen.

### Autenticación abierta en 802.11

En el contexto histórico de 802.11, **Open System Authentication** es un procedimiento de autenticación de capa de enlace que no demuestra conocimiento de una clave secreta. Esto no equivale a decir que toda red con una fase «open authentication» funciona sin cifrado: según la generación y el modo, la protección se establece en fases posteriores.

### Autenticación de clave compartida: término ambiguo

En el 802.11 histórico existió **Shared Key Authentication** asociado a WEP, hoy inseguro. No conviene equipararlo sin más con la modalidad **PSK** de WPA2-Personal: ambos involucran conocimiento compartido en distintos puntos de la arquitectura, pero no son el mismo intercambio ni ofrecen la misma seguridad.

| Concepto | Qué verifica | Estado / aplicación |
|---|---|---|
| Open System Authentication (802.11 histórico) | No prueba una clave secreta | Paso de enlace; no implica seguridad total |
| Shared Key Authentication con WEP | Desafío/respuesta con WEP | Histórica e insegura |
| WPA2-Personal PSK | Posesión de material derivado de contraseña compartida | WLAN doméstica o pequeña |
| WPA3-Personal SAE | Intercambio autenticado por contraseña | WLAN moderna compatible |
| 802.1X/EAP | Identidad mediante método EAP | WLAN / cable empresarial |
| Autenticación mutua | Cada extremo verifica al otro | Crucial para evitar servidores falsos |

### Autenticación vs. sesión de aplicación

Ingresar correctamente al Wi-Fi no da automáticamente derecho a consultar una base de datos. La capa inalámbrica puede autenticar al dispositivo y, aun así, la aplicación exigir MFA y limitar operaciones por rol. De hecho, una buena arquitectura combina las dos cosas: acceso seguro a la red más controles de identidad y autorización en los servicios.


## 11. 802.1X, EAP, RADIUS y métodos empresariales

Para entender EAP conviene imaginar tres actores: el **supplicant** (cliente), el **authenticator** (switch o AP) y el **authentication server** (a menudo RADIUS). El AP no necesita conocer la contraseña o la clave privada del cliente: transporta mensajes y aplica el resultado de la política.

**802.1X** define control de acceso basado en puertos. **EAP** es un marco extensible para métodos de autenticación. **EAPOL** transporta EAP en el enlace local; **RADIUS** puede transportar mensajes EAP entre el AP/switch y el backend AAA. No son cuatro sinónimos de un mismo protocolo.

```mermaid
sequenceDiagram
  participant S as Supplicant
  participant A as Authenticator (AP/switch)
  participant R as Servidor RADIUS/EAP
  S->>A: Solicitud de acceso y EAPOL
  A->>R: EAP encapsulado en RADIUS
  R-->>A: EAP Request / desafío
  A-->>S: EAP Request
  S->>A: EAP Response
  A->>R: EAP Response
  R-->>A: Accept / Reject y atributos
  A-->>S: Resultado y apertura o rechazo del puerto
```

### EAP-TLS

Utiliza TLS y certificados digitales. Bien implementado, permite verificar al servidor y al cliente, evitando depender de una contraseña de usuario transmitida como credencial interna. Es una opción sólida para dispositivos corporativos administrados, pero requiere ciclo de vida de certificados: emisión, renovación, revocación, protección de claves y perfiles correctos.

**Funcionamiento:** el cliente inicia el intercambio EAP; se negocia TLS; se valida la identidad del servidor y del cliente según el perfil; el backend comunica un resultado; el AP/switch habilita o no el acceso y se establecen claves apropiadas para el enlace. RFC 5216 define EAP-TLS y RFC 9190 describe su uso con TLS 1.3.

**Falla común:** el certificado del servidor RADIUS expira. Puede afectar a cientos de clientes aunque la red física siga perfecta. El equipo SOC debe correlacionar hora de vencimiento, cambios de PKI y rechazos masivos.

### PEAP

**Protected EAP (PEAP)** usa un túnel TLS para proteger un método de autenticación interior, frecuentemente basado en credenciales de usuario. Su seguridad depende en gran parte de **validar correctamente el certificado del servidor externo** y del método interior elegido. Es común encontrar configuraciones donde el usuario hace clic en «conectar igual» ante un certificado no esperado; esa costumbre reduce el valor del túnel.

En una migración profesional se debe revisar compatibilidad y considerar métodos con certificados de cliente cuando sea viable. No es preciso tratar PEAP como una simple «versión de EAP-TLS»: difieren en el mecanismo de identidad interior y la gestión de credenciales.

### EAP-TTLS

**EAP-Tunneled Transport Layer Security (EAP-TTLS)** establece un túnel TLS y después permite autenticación interior. Su especificación está en RFC 5281, con actualizaciones relativas a TLS 1.3 en RFC 9427 y documentos posteriores. La seguridad vuelve a depender de verificar el servidor y de seleccionar un método interior apropiado.

**Situación operativa:** una universidad administra clientes heterogéneos y utiliza EAP-TTLS. Si un perfil deshabilita la verificación del nombre del servidor, los usuarios quedan expuestos a autenticarse frente a infraestructura impostora. La corrección es distribuir perfiles gestionados y una lista explícita de servidores de confianza.

### EAP-FAST

**EAP-Flexible Authentication via Secure Tunneling (EAP-FAST)** está descrito en RFC 4851. Utiliza un túnel seguro y, en implementaciones históricas, mecanismos como **PAC (Protected Access Credential)** para establecer confianza y realizar autenticación interna. Conviene conocerlo para administrar redes heredadas, pero no se debe elegir automáticamente en un proyecto nuevo sin estudiar compatibilidad, soporte y garantías de configuración.

**Detalle importante:** las distintas fases y métodos dependen de la configuración; no es correcto describir EAP-FAST como «siempre usa contraseña y no certificados».

### Cuadro comparativo de EAP

| Método | Modelo esencial | Qué hay que cuidar | Cuándo aparece |
|---|---|---|---|
| EAP-TLS | TLS y certificados de identidad | PKI, revocación, nombres, claves privadas | Equipos administrados |
| PEAP | Túnel TLS con método interno | Validación del servidor y resistencia del método interior | Instalaciones empresariales existentes |
| EAP-TTLS | Túnel TLS + autenticación interna flexible | Certificado del servidor y método interno | Redes heterogéneas / históricas |
| EAP-FAST | Túnel protegido y mecanismos como PAC | Aprovisionamiento seguro, compatibilidad | Redes heredadas y entornos específicos |
| TEAP | Túnel EAP para autenticaciones compuestas | Soporte, certificados, políticas | Diseños actuales específicos |

### Qué registros reunir en un fallo de 802.1X

| Fuente | Qué buscar |
|---|---|
| Controlador/AP | SSID, BSSID, razón de rechazo, modo de seguridad, roaming |
| Switch | Puerto, MAC, estado 802.1X/MAB, VLAN resultante |
| RADIUS | Identidad, NAS, método, resultado, atributos y política |
| PKI | Certificados vencidos/revocados, cadena, emisión reciente |
| Endpoint | Perfil EAP, hora, confianza en CA y mensaje de error |
| DHCP | Asignación posterior; ayuda a separar autenticación de conectividad IP |

### Implementación orientativa

1. Tener un servidor AAA y su alta disponibilidad definida.
2. Publicar certificados del servidor y perfiles confiables para clientes.
3. Configurar el AP/switch como cliente RADIUS y restringir el secreto compartido y su gestión.
4. Elegir EAP-TLS para endpoints administrados si el soporte lo permite.
5. Definir VLAN/rol por usuario o dispositivo, con cuidado ante errores de política.
6. Auditar rechazos, accesos exitosos, cambios de método y vencimientos.
7. Probar caída de un RADIUS y documentar si el servicio queda cerrado o admite continuidad controlada.

**Caso resuelto — certificados y desvío de autenticación:** se registra un pico de fallos EAP-TLS en un único grupo de portátiles. Todos comparten un certificado cliente vencido por un error de renovación. La identidad no se prueba correctamente, por lo que la política rechaza el acceso. La acción correcta es reparar el ciclo de vida del certificado; abrir el SSID sin autenticación para recuperar conectividad introduciría un riesgo mucho mayor.


## 12. Autenticación mutua y confianza

Después de estudiar los métodos EAP se entiende mejor por qué **autenticación mutua** es tan importante: no alcanza con que el servidor compruebe al cliente. El cliente también debe poder determinar que está hablando con el servidor correcto.

En una red de empresa, una persona podría encontrar un SSID con el nombre esperado en un AP no autorizado. El nombre visible no demuestra propiedad. Una configuración EAP-TLS administrada puede exigir que el servidor AAA presente un certificado válido, emitido por una CA confiable y con identidad coincidente con el perfil. Del lado contrario, el servidor valida el certificado del cliente.

```mermaid
flowchart TD
  A[Cliente intenta autenticarse] --> B[Servidor presenta identidad/certificado]
  B --> C{¿Cliente valida cadena, nombre y vigencia?}
  C -->|No| D[No seguir; registrar error]
  C -->|Sí| E[Cliente presenta credencial según método]
  E --> F{¿Servidor verifica cliente y política?}
  F -->|No| G[Acceso denegado]
  F -->|Sí| H[Acceso conforme a permisos]
```

### Lo que no es autenticación mutua

- Ver un candado o un SSID conocido sin revisar a quién corresponde.
- Compartir una contraseña estática entre cientos de usuarios.
- Tener cifrado de enlace pero aceptar cualquier certificado del servidor.
- Confiar únicamente en la MAC del dispositivo, que puede modificarse o suplantarse.

### Certificados: tres comprobaciones útiles

1. **Cadena de confianza:** ¿la autoridad emisora coincide con el perfil administrado?
2. **Identidad esperada:** ¿el nombre del servidor coincide con el configurado?
3. **Validez temporal y estado:** ¿el certificado está vigente y no revocado según controles aplicables?

**Nota de criterio profesional:** al investigar una WLAN falsa, no basta con una captura del nombre SSID. Son más útiles los BSSID, canales, certificados ofrecidos, registros de los AP autorizados, potencia/ubicación y el contexto temporal. Aun con esa evidencia, se debe distinguir una mala configuración de una acción maliciosa deliberada.


## 13. Wi-Fi, Bluetooth, NFC, infrarrojo y USB

Todos permiten intercambiar información, pero **no son alternativas equivalentes**. Un Wi-Fi de oficina transporta tráfico IP durante todo el día; NFC funciona a distancias muy cortas para ciertos intercambios; USB conecta periféricos físicamente; Bluetooth ofrece enlaces personales e IoT; infrarrojo depende de una señal óptica y, en muchos equipos, de una línea de visión bastante directa. Cada uno exige amenazas y controles diferentes.

### Cuadro general de métodos de comunicación

| Tecnología | Medio | Alcance típico | Casos de uso | Protección principal |
|---|---|---|---|---|
| Wi-Fi | Radio IEEE 802.11 | Local, según radio y entorno | LAN, movilidad, Internet | WPA2/3, 802.1X, segmentación |
| Bluetooth / BLE | Radio 2,4 GHz | Corto/medio según clase y diseño | Auriculares, sensores, periféricos | Emparejamiento seguro, actualización, mínimo acceso |
| NFC | Radio de proximidad | Muy corto | Pagos, credenciales, intercambio puntual | Protección de aplicación y verificación de intención |
| Infrarrojo | Luz infrarroja | Corto, a menudo línea de visión | Controles remotos, sensores | Control físico, evitar aceptación de órdenes no verificadas |
| USB | Cable/conector físico | Longitud de cable | Discos, teclados, teléfonos, adaptadores | Control de dispositivos y puertos, inspección de origen |

### 13.1 Wi-Fi: comunicación general de red

Para utilizar Wi-Fi de forma segura conviene distinguir **seguridad del canal de radio**, **seguridad de acceso a red** y **seguridad de aplicación**. WPA3 puede proteger el primer nivel; 802.1X puede aportar identidad en la WLAN; HTTPS y políticas de aplicación protegen servicios finales. Si alguien compromete una cuenta SaaS, el cifrado Wi-Fi no lo impide por sí mismo.

**Ejemplo:** una notebook corporativa se asocia con WPA3-Enterprise, autentica mediante EAP-TLS, recibe VLAN 20, consigue IP por DHCP y consulta una intranet con HTTPS. Son cinco piezas distintas. Cuando falla el acceso, la ubicación exacta de la falla cambia por completo el diagnóstico.

**Protección:** administrar clientes y AP, evitar contraseñas compartidas en red corporativa, cerrar accesos de invitados a LAN, revisar AP no autorizados, registrar eventos y aplicar actualizaciones.

### 13.2 Bluetooth clásico y Bluetooth Low Energy

Bluetooth agrupa tecnologías con perfiles diversos. El **Bluetooth clásico** es frecuente en audio; **BLE** se diseñó para comunicaciones de bajo consumo y tiene características de conexión, publicidad y servicios diferentes. El emparejamiento establece una relación de confianza; su nivel de seguridad depende del método usado, la capacidad de los dispositivos y la versión implementada.

No es correcto asumir que un dispositivo «emparejado» queda protegido contra todos los riesgos. Existen perfiles con permisos amplios, firmware vulnerable, claves reutilizadas o interfaces que aceptan conexiones inesperadas. Para sensores conviene identificar qué servicios GATT se exponen y quién puede leer o modificar datos.

#### Flujo conceptual de emparejamiento Bluetooth

```mermaid
flowchart TD
  A[Dispositivo detecta otro] --> B[Identifica capacidad y método de emparejamiento]
  B --> C{¿Método ofrece verificación adecuada?}
  C -->|No| D[Reconsiderar uso / exigir aprobación]
  C -->|Sí| E[Intercambio seguro y establecimiento de claves]
  E --> F[Autorización para perfiles o servicios]
  F --> G[Comunicación; revisar permisos y mantener firmware]
```

**Protección profesional:** mantener Bluetooth apagado cuando no se necesita en equipos sensibles; limitar visibilidad; requerir aprobación de emparejamiento; evitar métodos sin verificación cuando el dispositivo admite alternativas; actualizar firmware; retirar emparejamientos viejos y auditar dispositivos autorizados.

**Caso resuelto:** un auricular Bluetooth sigue conectado a una notebook que cambió de usuario. El problema no necesariamente es un ataque por radio: es la falta de baja de vínculos durante la reasignación del equipo. La corrección es reinicializar emparejamientos según procedimiento y controlar el inventario de periféricos.

### 13.3 NFC: proximidad no equivale a identidad

NFC opera a distancias reducidas y se utiliza en pagos, credenciales y automatizaciones. La proximidad dificulta ciertas interacciones remotas, pero **no es una garantía absoluta de confianza**: hay riesgos de pérdida de credencial, terminales manipuladas, lecturas no deseadas o aplicaciones que aceptan datos sin validarlos.

En pagos y acceso, la seguridad real depende de protocolos superiores, elementos seguros, tokenización, validación de transacciones y controles del emisor o sistema de acceso. Una etiqueta NFC con una URL no debería ejecutar acciones privilegiadas automáticamente.

```mermaid
flowchart TD
  A[Terminal / lector inicia interacción NFC] --> B[Dispositivo o etiqueta aporta datos]
  B --> C[Aplicación interpreta formato y contexto]
  C --> D{¿Origen, operación y permisos válidos?}
  D -->|No| E[Rechazar / solicitar confirmación]
  D -->|Sí| F[Ejecutar transacción autorizada]
  F --> G[Registrar resultado]
```

**Protección:** pedir confirmación del usuario para acciones sensibles, validar contenido de etiquetas, actualizar dispositivos, utilizar sistemas de credenciales revocables y evitar que la sola cercanía autorice operaciones de alto impacto.

### 13.4 Infrarrojo: señal física sencilla, controles en el receptor

El infrarrojo se encuentra en controles remotos, sensores y ciertos enlaces de corto alcance. Muchas implementaciones son unidireccionales y utilizan códigos simples, sin autenticación criptográfica. La seguridad depende en gran parte de la ubicación física y de lo que el dispositivo receptor permite ejecutar.

**Ejemplo:** un televisor en una sala de reuniones puede aceptar órdenes de cualquier control compatible cercano. Eso es incómodo; en un equipo industrial o médico, aceptar órdenes no autenticadas podría ser mucho más grave. El riesgo lo determina **la función del receptor**, no solo la tecnología de transmisión.

**Protección:** restringir acceso físico, proteger receptores críticos, usar equipos con autenticación cuando el caso lo requiera, controlar exposición y documentar interfaces de mantenimiento.

### 13.5 USB: conectividad física con mucha capacidad

USB no es solamente un medio para copiar archivos. Un dispositivo puede presentarse como teclado, tarjeta de red, almacenamiento, cámara, adaptador serial o varios perfiles a la vez. Por eso, el riesgo no se limita a un pendrive con documentos infectados.

**Ejemplo defensivo:** una persona conecta un dispositivo desconocido que aparece como un adaptador Ethernet USB. El sistema crea una nueva interfaz y cambia la prioridad de rutas; el usuario cree que «solo enchufó un cable». La investigación revisa inventario PnP, interfaces, cambios de rutas, hora y procedencia del periférico.

#### Flujo de autorización de periféricos

```mermaid
flowchart TD
  A[Conexión física USB] --> B[Sistema enumera dispositivo y clases]
  B --> C[Política de control de dispositivos]
  C --> D{¿Clase, identificador y contexto permitidos?}
  D -->|No| E[Bloquear y registrar]
  D -->|Sí| F[Activar función autorizada]
  F --> G[Monitoreo de comportamiento y transferencia]
```

**Protección profesional:** listas de clases permitidas, bloqueo de almacenamiento removible cuando sea necesario, cifrado de unidades, control de dispositivos, puertos físicos protegidos, educación al personal y procesos de excepción documentados.

### Relación entre los cinco medios en una oficina

Una notebook puede usar Wi-Fi para la red, Bluetooth para un teclado, NFC para un sistema de credencial y USB para una estación de acoplamiento. Los controles no deben contradecirse: exigir MFA en la nube pero permitir un teclado USB desconocido en una estación sin bloqueo de pantalla deja otra vía de riesgo. La defensa se construye viendo el **dispositivo completo** y los datos que procesa.


## 14. Alta disponibilidad y los cinco nueves

**Disponibilidad** significa que un servicio puede cumplir su función cuando se necesita. No es lo mismo que seguridad total, integridad de datos o velocidad. **Alta disponibilidad (HA)** es un diseño para reducir interrupciones y recuperarse de fallas mediante componentes y procesos preparados para continuar prestando el servicio.

### Los cinco nueves

**99,999 % de disponibilidad** expresa un objetivo estadístico: el servicio estaría disponible el 99,999 % del intervalo evaluado. Sobre un año de 365 días, eso equivale a aproximadamente **315,36 segundos = 5 minutos y 15 segundos de indisponibilidad**. No significa que «nunca se cae» ni garantiza que los datos no se pierdan.

| Objetivo anual | Indisponibilidad máxima aprox. por año de 365 días |
|---|---|
| 99 % | 3 días, 15 h y 36 min |
| 99,9 % | 8 h, 45 min y 36 s |
| 99,95 % | 4 h, 22 min y 48 s |
| 99,99 % | 52 min y 34 s |
| **99,999 %** | **5 min y 15 s** |
| 99,9999 % | 31,5 s |

**Cálculo:** `downtime = intervalo_total × (1 − disponibilidad)`. La cifra depende de qué intervalos cuenta el contrato, qué se considera indisponibilidad y cómo se mide. Una SLA puede excluir mantenimiento programado o usar ventanas mensuales; no se debe mezclar su fórmula con una medición interna sin verificar.

### Qué significa realmente cumplir una SLA

Un proveedor podría tener un servicio disponible pero la aplicación del usuario fallar porque su DNS está mal configurado. Por eso conviene medir desde distintas perspectivas: estado del equipo, respuesta de la API, transacción de usuario, latencia y error. Un «ping responde» no prueba que la aplicación funcione.

### Disponibilidad, RTO, RPO y resiliencia

- **RTO (Recovery Time Objective):** objetivo de tiempo para restablecer el servicio tras una interrupción.
- **RPO (Recovery Point Objective):** punto de recuperación de datos; expresa cuánta pérdida temporal de información se tolera.
- **MTTR:** según contexto puede significar tiempo medio para reparar/restaurar; definirlo antes de usar la métrica.
- **MTBF:** tiempo medio entre fallas; es una medida de confiabilidad en ciertos modelos, no garantía de continuidad.
- **Resiliencia:** capacidad de soportar, adaptarse y recuperarse de fallas y eventos adversos.

| Escenario | RTO ejemplo | RPO ejemplo | Diseño que podría necesitar |
|---|---|---|---|
| Portal informativo | 8 horas | 24 horas | Backup diario y recuperación probada |
| Sistema administrativo | 2 horas | 15 minutos | Replicación y procedimientos operativos |
| Autorización de pagos | Minutos | Segundos o menor | Arquitectura crítica y consistencia estricta |
| Registro de monitoreo SOC | Variable | Muy bajo para eventos críticos | Buffer local y envío redundante |

Los números del cuadro son **ejemplos ilustrativos**, no requisitos universales. Deben derivarse del análisis de impacto al negocio.

### El costo de una caída

No basta con multiplicar minutos por dinero. En una institución un sistema puede tener impacto educativo, operativo, reputacional, de seguridad física o legal. El análisis BIA identifica procesos críticos, dependencias, tiempos máximos tolerables y prioridades. Conviene empezar por ese análisis antes de comprar componentes duplicados.

### Modelo de cinco capas de disponibilidad

```mermaid
flowchart TD
  A[Servicio que necesita el usuario] --> B[Aplicación y dependencias]
  B --> C[Red: switches, routers, DNS, AAA]
  C --> D[Cómputo y almacenamiento]
  D --> E[Energía, climatización, sitio físico]
  E --> F[Operación, cambios, backups y recuperación]
  F --> G{¿Existen puntos únicos de falla?}
  G -->|Sí| H[Diseño no alcanza objetivo HA]
  G -->|No| I[Pruebas de falla y medición continua]
```

### Situación resuelta: «tenemos dos servidores, así que estamos cubiertos»

Un servicio web corre en dos VMs, pero ambas están en el mismo host físico y usan el mismo almacenamiento. Cuando falla el host, se pierde todo el servicio. La aplicación tiene redundancia de instancias, **pero no independencia de infraestructura**. La revisión descubre el punto único de falla; para elevar disponibilidad se requiere separación real de dominios de falla y pruebas de conmutación.

**Nota profesional:** un objetivo de cinco nueves no se obtiene simplemente comprando más equipos. Los despliegues, errores humanos, certificados vencidos, dependencias externas y cambios sin rollback consumen el mismo presupuesto de indisponibilidad que una falla eléctrica.


## 15. N+1, RAID, Spanning Tree y redundancia de router

Los cuatro términos aparecen juntos en muchos cursos, aunque solucionan problemas distintos. **N+1** es una estrategia de capacidad de reserva; **RAID** organiza discos; **Spanning Tree** evita bucles de capa 2 cuando hay enlaces redundantes; **redundancia de router** intenta mantener el camino de capa 3 si falla un dispositivo.

### 15.1 Redundancia N+1

Si un sistema necesita **N** unidades para soportar la carga, en un diseño N+1 dispone de una unidad adicional que permite mantener servicio ante la falla de una de las necesarias, **siempre que esa unidad pueda asumir la carga y las dependencias lo permitan**.

**Ejemplo:** tres equipos de climatización son necesarios para sostener temperatura en verano; se instala un cuarto. Si uno falla, quedan tres. Esto es N+1. En servidores, si dos nodos alcanzan para sostener la demanda y existe un tercero libre, el principio es parecido.

No confundir con **2N**, donde se dispone de dos conjuntos completos de capacidad necesaria. Tampoco asumir que N+1 protege contra pérdida de alimentación compartida, inundación o error de configuración global.

```mermaid
flowchart TD
  A[Carga requiere 3 unidades] --> B[Hay 4 unidades: 3 + 1]
  B --> C{¿Falla una?}
  C -->|No| D[Capacidad disponible]
  C -->|Sí| E{¿Las 3 restantes soportan la carga?}
  E -->|Sí| F[Servicio continúa, menor margen]
  E -->|No| G[Degradación / interrupción]
```

### 15.2 RAID: disponibilidad del almacenamiento, no backup

**RAID** combina discos físicos de diferentes formas para mejorar tolerancia a fallas, rendimiento o ambos. No protege contra todos los riesgos: borrado por error, ransomware, corrupción replicada, incendio del edificio o robo del equipo pueden afectar el conjunto entero.

| Nivel | Esquema esencial | Tolerancia de fallas (orientativa) | Límite importante |
|---|---|---|---|
| RAID 0 | Striping sin redundancia | Ningún disco | Falla de un miembro puede destruir el volumen |
| RAID 1 | Espejo | Puede perder un miembro del espejo | Borrado lógico se replica |
| RAID 5 | Datos + paridad distribuida | Usualmente un disco | Reconstrucción, rendimiento y riesgo con discos grandes |
| RAID 6 | Doble paridad | Usualmente dos discos | Costo/capacidad y reconstrucción |
| RAID 10 | Espejos con striping | Depende de pares que fallen | No tolera cualquier combinación de dos fallas |

La capacidad útil y la tolerancia real dependen de cantidad, tamaño, controlador, implementación y estado de los discos. **No usar RAID para justificar la ausencia de copias independientes y probadas.**

**Caso resuelto:** un NAS en RAID 5 sufre cifrado de archivos por una cuenta comprometida. Los cuatro discos siguen sanos, pero el conjunto presenta archivos cifrados porque RAID replica operaciones legítimas de escritura. La recuperación depende de backups limpios y controles de acceso, no del estado SMART de los discos.

### 15.3 Spanning Tree: redundancia sin bucles

En Ethernet de capa 2, conectar switches por varias rutas físicas puede crear **bucles**: una trama broadcast puede circular repetidamente, generar tormentas y alterar tablas MAC. STP (IEEE 802.1D, históricamente) y sus evoluciones seleccionan una topología lógica sin bucles. **RSTP**, asociado a IEEE 802.1w e incorporado en estándares posteriores, mejora convergencia.

No significa «apagar todos los enlaces secundarios». Se determinan funciones y estados de puertos según la topología. Cuando falla el camino activo, el protocolo puede habilitar una alternativa conforme al diseño.

```mermaid
flowchart TD
  A[Switch raíz] --> B[Switch B]
  A --> C[Switch C]
  B -. camino redundante controlado por STP .- C
  D{¿Falla enlace principal?} -->|Sí| E[Reconvergencia y camino alternativo]
  D -->|No| F[Topología lógica libre de bucles]
```

**Puntos operativos:** identificar el root bridge esperado; evitar cambios accidentales de root; aplicar BPDU Guard a puertos de borde donde corresponda; revisar PortFast; usar mecanismos de agregación de enlaces apropiados en lugar de «cablear de más»; monitorear cambios de topología y MAC flapping.

**Caso resuelto:** al conectar dos switches con un cable extra, la red empieza a perder paquetes. El análisis identifica tormenta broadcast y flapping de MAC. STP estaba deshabilitado en una parte de la topología. No es un DDoS externo: un error de cableado y control de capa 2 creó una falla interna. Se aísla el segmento con cambio autorizado, se corrige STP y se prueba la convergencia.

### 15.4 Redundancia de router: gateway y salida

Dos routers pueden ofrecer continuidad si el gateway predeterminado deja de responder. Protocolos como **VRRP** (RFC 5798, con actualizaciones posteriores) definen una dirección virtual y roles de routers que permiten un cambio de responsable. Otros entornos utilizan HSRP u otros mecanismos de proveedor. La redundancia del gateway no garantiza que el enlace WAN funcione ni que el firewall, DNS o NAT sean redundantes.

```mermaid
flowchart TD
  C[Cliente usa gateway virtual] --> V[Dirección IP virtual]
  V --> R1[Router activo]
  V -. respaldo .-> R2[Router alternativo]
  R1 --> I[Red de salida]
  R2 --> I
  F{¿Falla router activo?} --> G[Router alternativo asume rol]
  G --> H[Tráfico continúa si resto de dependencias funciona]
```

**Implementación conceptual:** definir dominio de falla, router primario y alternativo, gateway virtual, prioridad/preferencia, seguimiento de enlaces y pruebas de fallo real. Mantener configuraciones coherentes de ACL, rutas y servicios. Dos routers conectados al mismo enlace único de proveedor todavía dependen de una salida compartida.

### Comparación de las cuatro estrategias

| Estrategia | Protege principalmente contra | No resuelve |
|---|---|---|
| N+1 | Pérdida de una unidad de capacidad | Fallas comunes o capacidad insuficiente |
| RAID | Fallas definidas de discos | Borrado, cifrado malicioso, sitio destruido |
| STP/RSTP | Bucles L2 y continuidad de caminos | Políticas de seguridad, fallas L3 o de aplicación |
| VRRP / router redundante | Caída de gateway local | DNS, ISP único, aplicación, energía compartida |

**Nota profesional:** el diseño debe registrar qué falla se espera tolerar. Decir «tenemos redundancia» sin nombrar la falla concreta, el RTO esperado y el resultado de una prueba no aporta una evidencia suficiente.


## 16. Sedes, clustering, recursos compartidos y puntos únicos de falla

### 16.1 Redundancia de ubicación

Tener dos sedes o zonas de disponibilidad ayuda frente a incendios, fallas de energía regionales, cortes de conectividad y ciertos eventos físicos. Pero dos edificios cercanos que dependen de la misma subestación o fibra pueden compartir riesgos. La distancia geográfica es solo uno de los factores; también importa qué proveedor suministra energía, qué rutas siguen los cables, dónde están los datos y quién autoriza los cambios.

**Activo-activo:** dos o más sitios pueden atender solicitudes simultáneamente. **Activo-pasivo:** uno atiende y otro espera. Ninguno es universalmente superior. El primero agrega complejidad de consistencia y balanceo; el segundo debe garantizar que el sitio pasivo esté realmente preparado.

### 16.2 Diseño resiliente

Un sistema resiliente no solo «se mantiene encendido». Puede degradar funciones controladamente, continuar servicios esenciales y recuperarse después de un incidente. Es útil separar **funciones críticas** de funciones opcionales: si falla un servicio de reportes, no debería necesariamente detener la autorización de operaciones principales.

### 16.3 Clustering y sistemas estandarizados

Un **cluster** reúne nodos coordinados que prestan un servicio. Puede enfocarse en disponibilidad, capacidad o procesamiento. Los sistemas estandarizados —por ejemplo, imágenes base uniformes, configuración como código, políticas consistentes, inventario automatizado— facilitan reemplazar nodos y reducen errores de recuperación.

Pero la estandarización también tiene un peligro: si una plantilla defectuosa se distribuye a todos los nodos, la misma falla aparece de manera simultánea. Es necesario combinar consistencia con pruebas, despliegues graduales y rollback.

### 16.4 Agrupaciones y componentes compartidos

Un grupo de servidores web puede compartir balanceador, base de datos, secretos, directorio de identidad, DNS, certificados y almacenamiento. Muchas caídas «de todos los nodos a la vez» provienen justamente de una dependencia compartida.

| Componente compartido | Consecuencia si falla | Protección razonable |
|---|---|---|
| Balanceador único | Se pierde punto de entrada | Instancias/rutas redundantes |
| Base de datos única | Aplicación sin datos | Replicación y recuperación verificadas |
| Servidor DNS único | Servicios no resuelven nombres | DNS redundante y monitoreo |
| RADIUS único | Fallan nuevas autenticaciones | AAA redundante y política de continuidad |
| Secreto/certificado común vencido | Fallan todos los nodos | Gestión de ciclo de vida y alertas |
| Almacenamiento compartido | Caída transversal | Diseño HA y backups independientes |
| Hipervisor único | Todas las VMs alojadas quedan afectadas | Distribución entre hosts |
| Misma UPS | Caída simultánea ante un defecto | Caminos energéticos independientes |

### 16.5 Punto único de falla (SPOF)

Un **Single Point of Failure** es un componente o dependencia cuya falla puede causar una interrupción del servicio sin un camino alternativo funcional. No siempre es un dispositivo: puede ser un procedimiento manual, un administrador único, una clave de recuperación que solo una persona conoce o una ruta de fibra compartida.

```mermaid
flowchart TD
  A[Servicio importante] --> B[Balanceador redundante]
  B --> C1[App 1]
  B --> C2[App 2]
  C1 --> D[(Base de datos única)]
  C2 --> D
  D --> E[Almacenamiento compartido]
  E --> F[UPS única]
  G{SPOF reales} --> D
  G --> F
```

### 16.6 Ejemplo de evaluación de dependencias

Una empresa anuncia «cuatro nueves» de disponibilidad para su API. Tiene dos aplicaciones y dos balanceadores, pero su base de datos se guarda en una única cabina ubicada en un único edificio. En una prueba de corte energético, el respaldo de la cabina no arranca por batería degradada. El incidente demuestra que duplicar la capa web era insuficiente. La remediación prioriza pruebas de energía, integridad de respaldos y arquitectura de datos.

### 16.7 Integridad y consistencia en cluster

Replicar datos no asegura que sean correctos. Una operación errónea puede propagarse de manera automática a nodos sanos. Para sistemas con transacciones hay que definir consistencia, mecanismo de líder/quórum, protección ante particiones de red, idempotencia y procedimiento de restauración.

**Cuidado con el split-brain:** cuando dos partes de un cluster creen ser primarias pueden aceptar escrituras incompatibles. El diseño requiere un mecanismo de arbitraje o quórum, más pruebas de pérdida de red. No alcanza con «dos nodos en distintas salas».

### 16.8 Pruebas de conmutación

Un ensayo útil no consiste únicamente en desconectar un cable y mirar un LED verde. Debería medir inicio de la falla, momento de detección, decisión de conmutación, recuperación de transacciones, consistencia de datos y restauración de la redundancia. Cada prueba termina con evidencia, responsables y cambios pendientes.

**Nota profesional:** antes de anunciar una meta de cinco nueves, verificar la **cadena completa de servicio**, desde autenticación de usuarios hasta dependencia externa. La disponibilidad real suele ser tan fuerte como su eslabón menos preparado.


## 17. Backups, energía, HVAC y seguridad física

### 17.1 Backups del sistema y de los datos

Una copia de seguridad es un punto recuperable independiente del sistema original. No debe confundirse con RAID, snapshot local, replicación automática ni sincronización de archivos. Esas tecnologías pueden mejorar disponibilidad, pero también reproducen rápidamente un borrado o cifrado no deseado.

La idea **3-2-1** se usa como principio orientativo: tres copias, dos tipos de soporte, una fuera del sitio. Hoy también se habla de copias inmutables/offline y pruebas de recuperación; el número exacto de capas depende del riesgo y del entorno.

| Control | Qué aporta | Qué exige para ser confiable |
|---|---|---|
| Backup programado | Recuperar un punto anterior | Retención y monitoreo de ejecuciones |
| Copia offline / inmutable | Separación frente a alteración | Control de acceso y política de retención |
| Snapshot | Reversión rápida de ciertos estados | No depender de él como único respaldo |
| Replicación | Continuidad / distribución | Entender propagación de errores |
| Restore de prueba | Confianza en recuperación | Verificar datos y aplicación, no solo arranque |
| Cifrado de backup | Confidencialidad | Gestión independiente de claves |

**Ejemplo:** un sistema tiene backups diarios, pero nunca probó restaurarlos. Tras una falla del servidor, la restauración requiere credenciales que estaban almacenadas únicamente en el propio servidor caído. El control existía en papel y falló en operación. Un plan sólido contempla recuperación de credenciales y herramientas fuera del entorno afectado.

### 17.2 Energía

El centro de datos depende de red eléctrica, distribución interna, UPS, baterías, generadores, transferencias automáticas y protección de circuitos. Una UPS absorbe ciertos cortes y variaciones, pero no reemplaza indefinidamente al suministro eléctrico. Los generadores tampoco sirven si no se prueban, no tienen combustible o comparten un tablero vulnerable.

```mermaid
flowchart TD
  RED[Red eléctrica] --> ATS[Transferencia y protección]
  GEN[Generador probado] --> ATS
  ATS --> UPS[UPS / almacenamiento temporal]
  UPS --> PDU[Distribución eléctrica]
  PDU --> A[Equipo con fuente A]
  PDU --> B[Equipo con fuente B]
  C{¿Hay circuitos realmente independientes?} -->|No| SPOF[SPOF energético]
  C -->|Sí| MON[Monitoreo y pruebas de falla]
```

**Detalle de diseño:** dos fuentes de alimentación conectadas a la misma regleta no aportan independencia real ante la pérdida de esa regleta. Hay que conocer caminos A/B, capacidades, cargas y puntos donde convergen.

### 17.3 HVAC: calefacción, ventilación y aire acondicionado

Los equipos generan calor. Un problema de climatización puede provocar reducción de rendimiento, apagados por temperatura, daño de hardware y errores intermitentes. La arquitectura HVAC incluye capacidad, control de humedad, circulación de aire, sensores y redundancia; debe coordinarse con energía y disposición física de racks.

N+1 en HVAC significa disponer de capacidad adicional suficiente para tolerar la falla prevista. No significa instalar «un equipo más» sin hacer el cálculo de carga térmica real.

**Señal SOC/operaciones:** múltiples servidores registran temperaturas crecientes antes de apagarse. El SIEM muestra pérdidas simultáneas de agentes; el evento inicial no fue necesariamente malware ni ataque de denegación de servicio. Correlacionar SNMP, sensores ambientales, BMS y energía permite atribuir el problema a infraestructura.

### 17.4 Armarios de cableado y salas de computadoras

La seguridad física de la red incluye racks, patch panels, puertos, consolas, tomas de red, cableado estructurado y llaves de acceso. Un armario abierto permite desconectar dispositivos, insertar equipos no autorizados o alterar cableados. El control puede incluir cerraduras, cámaras, inventario, registro de ingreso, etiquetado y detección de apertura.

### 17.5 Gestión de amenazas a instalaciones físicas

El riesgo incluye incendio, inundación, robo, vandalismo, acceso interno no autorizado, corte de fibra y errores de mantenimiento. No todo se soluciona con una cámara: importa que exista una política de visitas, separación de funciones, documentación de cambios, protección de medios y un plan de respuesta.

**Caso resuelto — rack sin llave:** durante una revisión aparecen desconexiones repetidas en un switch de distribución. No hay eventos de ataque remoto, pero una puerta de armario estaba sin cerrar y personal externo usó sus puertos para una instalación temporal. La conclusión es una falla de control físico y de gestión de cambios. Se verifica cableado, se inventarian conexiones, se restringe acceso y se correlacionan las fechas con el ingreso de contratistas.

### 17.6 Administrador de amenazas físicas

El rótulo del material «administrador de amenazas» se entiende como la **función de gestionar riesgos**, no como una única herramienta universal: inventariar amenazas, asignar responsables, evaluar probabilidad/impacto, priorizar controles y revisar incidentes. Las responsabilidades normalmente se reparten entre seguridad física, infraestructura, continuidad, redes y seguridad de la información.

### 17.7 Nota sobre «Avatar» de la imagen

El temario de la imagen menciona «2.6.16 Avatar», pero sin definición ni contexto. **No sería responsable inventar que es un estándar de alta disponibilidad.** Puede tratarse de un nombre de producto, un título interno del curso o un término ajeno a estos controles. Este punto queda identificado como término del material original que necesita verificación con la fuente docente antes de asignarle una explicación técnica.

### 17.8 Resiliencia frente a incidentes combinados

Un corte prolongado de luz puede coincidir con una falla de refrigeración y una pérdida de conectividad entre sedes. Los planes deben contemplar fallas correlacionadas; no diseñar cada control como si el resto continuara perfecto. El análisis de continuidad debería incluir comunicaciones de crisis, personas de reemplazo, proveedores y restauración de la telemetría de seguridad.


## 18. Operación cotidiana: qué revisar y cómo investigar

Una red segura se mantiene a través de tareas pequeñas: revisar cambios de configuración, certificados próximos a vencer, controladores de Wi-Fi, estado de switches, backups, alertas ambientales y comportamientos inesperados. No hace falta tratar cada notificación como un incidente, pero sí saber qué es normal y quién puede actuar.

### Un turno de ejemplo

**08:00.** El analista recibe los pendientes del turno anterior: renovación de RADIUS, switch con puerto inestable y un AP fuera de línea. Primero confirma si el monitoreo está completo, porque una consola verde con sensores caídos no es una buena señal.

**09:10.** Un grupo de usuarios reporta Wi-Fi conectado sin acceso a intranet. El análisis empieza por asociación y autenticación; se comprueba que los clientes reciben IP, pero el firewall registra una denegación inter-VLAN no esperada. La causa es una política aplicada durante la madrugada. Se escala a redes, se ejecuta rollback autorizado y se valida el flujo.

**11:30.** En el controlador aparecen intentos de asociación a un SSID parecido al corporativo. Se registran BSSID, canal, intensidad y ubicaciones aproximadas con las herramientas autorizadas. No se concluye que exista un atacante hasta contrastar los AP de un local vecino, repetidores y cambios registrados.

**13:00.** La telemetría de temperatura de una sala supera umbrales habituales. Se contacta al equipo de facilities y se comprueba redundancia HVAC. No se espera a que los servidores se apaguen para avisar: el objetivo de disponibilidad incluye prevención de incidentes físicos.

**15:40.** Se documentan tres situaciones con resultados distintos: error de política corregido, emisión de SSID en investigación y riesgo de temperatura mitigado. El siguiente turno recibe hechos, cambios, fuentes y tareas pendientes, sin conclusiones inventadas.

### Matriz de investigación por síntoma

| Síntoma | Comenzaría por | Después revisaría |
|---|---|---|
| Wi-Fi no aparece | Radio/SSID/AP | Canal, firmware, política de emisión |
| Ve SSID, no conecta | Asociación/WPA/EAP | RADIUS, certificado, compatibilidad |
| Conecta, sin IP | VLAN/DHCP/relay | ACL de DHCP, agotamiento del scope |
| Tiene IP, no accede a web | DNS/routing/firewall | Proxy, HTTPS, aplicación |
| Una VLAN alcanza otra indebidamente | ACL y rutas | Cambios, reglas amplias, origen real |
| Caen muchos switches a la vez | Energía/uplink/loop | STP, PDU, cambios de topología |
| Un cluster pierde servicio | Dependencia compartida | Quórum, storage, LB, DNS, certificados |
| Backups «exitosos» no restauran | Integridad y prueba de recuperación | Credenciales, dependencias y cifrado |

### Qué registraría en un ticket de Blue Team

No hace falta una ficha idéntica para cada incidente. Sí es importante conservar un mínimo: hora con zona horaria, descripción observada, equipos y servicios, fuente de evidencia, hipótesis, actividades autorizadas, resultado y dueño del siguiente paso. Evitar palabras absolutas como «intrusión confirmada» si solo se observó una conexión inesperada.

### Comandos de consulta en entornos propios/autorizados

**Windows (cliente):**

```powershell
Get-NetIPConfiguration
Get-DnsClientServerAddress
Get-NetRoute | Sort-Object InterfaceIndex,DestinationPrefix
netsh wlan show interfaces
Test-NetConnection example.com -Port 443
```

**Linux (cliente):**

```bash
ip -br address
ip route
resolvectl status
nmcli -f GENERAL,IP4,IP6 dev show 2>/dev/null
journalctl -b --no-pager -n 80
```

Estos comandos permiten inspección básica, pero no prueban por sí solos el estado de la autenticación enterprise ni identifican una causa definitiva. El resultado depende de permisos, servicios instalados y distribución.

### Recomendaciones concretas de operación

- Usar cambios aprobados con ventana, responsable, prueba y rollback.
- Monitorear vencimientos de certificados, no solo el estado «up» del servidor AAA.
- Medir intentos de autenticación por razón de rechazo y por AP, no solamente un total global.
- Revisar distribución de clientes WPA2/WPA3 en SSID mixtos antes de retirar compatibilidad.
- Conservar backup versionado de configuraciones de red y probar restauración.
- Ensayar caída de uplink, RADIUS, energía y un nodo de cluster en ventanas controladas.
- Anotar qué evidencia sostiene la conclusión y qué datos faltan.

### Cómo practicar sin poner en riesgo la red

Un simulador de red, un switch propio administrable o un entorno virtual son suficientes para aprender VLAN, rutas y reglas. Para Wi-Fi, se pueden analizar registros sintéticos de RADIUS y AP; para HA, simular fallas en un entorno de prueba. No hace falta desactivar protecciones ni interferir con redes vecinas para comprender los protocolos.


## 19. Tres informes Blue Team resueltos

Los siguientes informes representan **situaciones sintéticas**. Incluyen evidencias inventadas para enseñar el formato; las horas, activos y resultados no corresponden a una investigación real.

### Informe 1 — Acceso lateral impedido desde una VLAN IoT

**Resumen ejecutivo.** A las 10:17 UTC, un dispositivo etiquetado como `CAM-04` en VLAN 30 inició conexiones TCP hacia un servidor de administración en VLAN 50. La política de firewall rechazó los intentos. El análisis no pudo atribuir el comportamiento a malware, pero identificó una configuración de mantenimiento incorrecta en la cámara.

**Contexto.** La cámara debería consultar NTP y contactar únicamente con su servidor de video. La conexión al puerto administrativo no formaba parte del mapa de flujos.

**Evidencias sintéticas:**

```text
2026-12-18T10:17:02Z fw-01 action=deny src=192.0.2.70 dst=192.0.2.140 dport=22 policy=IOT_TO_MGMT_DENY
2026-12-18T10:17:04Z fw-01 action=deny src=192.0.2.70 dst=192.0.2.140 dport=22 policy=IOT_TO_MGMT_DENY
2026-12-18T10:19:13Z sw-03 mac=02:00:00:00:30:04 port=Gi1/0/12 vlan=30
2026-12-18T10:22:41Z asset-cmdb asset=CAM-04 owner=Facilities last_change=2026-12-17
```

**Análisis.** El dispositivo estaba en la VLAN prevista; no se observó un fallo de segmentación. Dos intentos denegados no son evidencia de ejecución remota ni de acceso exitoso. La revisión con el propietario encontró un perfil de mantenimiento que apuntaba a un servidor obsoleto.

**Conclusión.** Comunicación no autorizada bloqueada por segmentación; no se confirma compromiso. Recomendaciones: corregir el perfil, revisar firmware y credenciales, mantener denegación inter-VLAN y comprobar si otros equipos heredaron la misma configuración. **Estado:** cerrado como error de configuración tras validación del propietario.

### Informe 2 — Fallos de autenticación Wi-Fi por certificado vencido

**Resumen ejecutivo.** A las 08:30 UTC, 47 notebooks de un grupo dejaron de conectarse a `EMPRESA`. El controlador registró rechazos EAP-TLS y el servidor AAA confirmó errores vinculados a certificados cliente vencidos. No se observó un AP no autorizado.

```text
2026-12-18T08:29:58Z radius-01 user=host/LAP-021 eap=EAP-TLS result=reject reason=client_certificate_expired
2026-12-18T08:30:04Z radius-01 user=host/LAP-022 eap=EAP-TLS result=reject reason=client_certificate_expired
2026-12-18T08:30:11Z wlan-ctrl ssid=EMPRESA station=LAP-021 event=auth_failure
2026-12-18T08:32:00Z pki job=renew-workstations status=failed group=OFICINA-ESTE
```

**Análisis.** La radio y el SSID estaban disponibles; fallaba la autenticación de clientes. La correlación con PKI reveló que la renovación no se había ejecutado en el grupo afectado. Desactivar la validación del servidor o pasar a un SSID abierto no era una solución aceptable.

**Acción autorizada.** El equipo de identidades reejecutó el proceso de renovación, validó cadena y perfiles y restauró acceso de forma escalonada. **Conclusión:** incidente de disponibilidad vinculado al ciclo de vida de certificados, sin evidencia de intrusión. **Aprendizaje:** la infraestructura de autenticación y PKI forma parte del diseño de alta disponibilidad.

### Informe 3 — Alta disponibilidad degradada por componente compartido

**Resumen ejecutivo.** El servicio `Portal-01` reportó interrupciones intermitentes aunque sus dos servidores web permanecían activos. Las métricas mostraron un problema del almacenamiento compartido y un sensor HVAC fuera de rango en el mismo sitio. Se confirmó una dependencia compartida que anulaba la tolerancia a fallas de la capa web.

```text
2026-12-18T13:04:12Z lb-01 backend=web-a health=ok
2026-12-18T13:04:12Z lb-01 backend=web-b health=ok
2026-12-18T13:04:16Z storage-01 latency_ms=820 state=degraded
2026-12-18T13:04:19Z app-01 error=database_timeout count=47
2026-12-18T13:06:50Z env-01 rack=R12 temp_c=36.8 threshold_c=32
```

**Análisis.** La disponibilidad de los web servers no equivalía a disponibilidad del servicio completo. La temperatura elevada requirió intervención de facilities; la degradación de almacenamiento explicaba la latencia y los timeouts. Se documentó el posible vínculo causal, confirmado posteriormente por el equipo de infraestructura.

**Acciones autorizadas.** Reducir carga, activar capacidad de refrigeración alternativa, verificar estado del almacenamiento y realizar restauración funcional del servicio. **Conclusión:** interrupción por dependencia compartida; no hay indicadores de ataque en los datos aportados. **Mejora:** revisar dominios de falla, HA de storage, telemetría ambiental y pruebas de recuperación con RTO registrado.


## 20. Mapas conceptuales, glosario y referencias

### Mapa general de Defensa de Red 02

```mermaid
flowchart TD
  A[Defensa de Red 02] --> B[Segmentación]
  A --> C[Confianza y autenticación]
  A --> D[Comunicación inalámbrica]
  A --> E[Disponibilidad]
  B --> B1[VLAN / ACL / DMZ / microsegmentación]
  C --> C1[Zero Trust / 802.1X / EAP / RADIUS]
  D --> D1[WPA2 / WPA3 / Wi-Fi / BLE / NFC / USB]
  E --> E1[N+1 / RAID / STP / routers / sitios]
  E --> E2[Backups / energía / HVAC / seguridad física]
  B1 --> F[SOC: evidencias y decisiones]
  C1 --> F
  D1 --> F
  E1 --> F
  E2 --> F
```

### Mapa de decisión: proteger el acceso a una aplicación

```mermaid
flowchart TD
  A[Persona necesita aplicación] --> B[Identificar dispositivo y red]
  B --> C[Wi-Fi WPA3 o Ethernet seguro]
  C --> D[802.1X / identidad si corresponde]
  D --> E[Segmentación y política de zona]
  E --> F[Autenticación de aplicación + MFA]
  F --> G[Autorización mínima por recurso]
  G --> H[Registrar acceso y monitorear comportamiento]
```

### Mapa de decisión: diseñar continuidad

```mermaid
flowchart TD
  A[Servicio crítico] --> B[BIA: impacto y dependencias]
  B --> C[Definir RTO y RPO]
  C --> D[Identificar SPOF]
  D --> E[Redundancia adecuada: N+1 / clustering / redes]
  E --> F[Backups independientes + pruebas de restore]
  F --> G[Ensayo de falla completa]
  G --> H[Medir disponibilidad real]
  H --> I[Corregir puntos débiles]
  I --> D
```

### Glosario de consulta rápida

| Término | Significado en el contexto del manual |
|---|---|
| LAN | Red local, por alcance y entorno operativo |
| VLAN | Dominio lógico de capa 2 |
| 802.1Q | Etiquetado de VLAN en Ethernet |
| Trunk | Enlace que transporta varias VLAN |
| DMZ | Zona intermedia para servicios con exposición controlada |
| Zero Trust | Modelo sin confianza implícita por ubicación de red |
| NAC | Control de admisión a red según identidad/contexto |
| SSID | Nombre lógico de una WLAN |
| BSSID | Identificador del conjunto de servicios básicos |
| WPA | Familia de protecciones Wi-Fi |
| SAE | Mecanismo de autenticación basado en contraseña de WPA3-Personal |
| PSK | Pre-shared key; material compartido derivado de contraseña |
| PMF | Protección de ciertas tramas de gestión |
| WPS | Mecanismo simplificado de incorporación a Wi-Fi |
| OWE | Cifrado oportunista para redes abiertas compatibles |
| 802.1X | Control de acceso basado en puertos |
| EAP | Marco de métodos de autenticación |
| EAPOL | Transporte local de EAP en LAN |
| RADIUS | Protocolo AAA usado para acceso de red |
| EAP-TLS | Método EAP basado en TLS y certificados |
| PEAP | EAP protegido por túnel TLS con método interior |
| EAP-TTLS | EAP tunelizado con TLS y autenticación interior |
| EAP-FAST | EAP con túnel protegido y mecanismos de aprovisionamiento |
| BLE | Bluetooth Low Energy |
| NFC | Comunicación de campo cercano |
| N+1 | Capacidad de reserva para soportar falla prevista de una unidad |
| RAID | Organización de discos para rendimiento o redundancia definidos |
| STP / RSTP | Prevención de bucles en redes Ethernet de capa 2 |
| VRRP | Redundancia de gateway/router virtual |
| SPOF | Punto único de falla |
| HA | Alta disponibilidad |
| RTO | Objetivo de tiempo de recuperación |
| RPO | Objetivo de punto de recuperación de datos |
| UPS | Sistema de alimentación ininterrumpida |
| HVAC | Calefacción, ventilación y aire acondicionado |
| BIA | Análisis de impacto al negocio |
| SLA | Compromiso de nivel de servicio; definir alcance de medición |

### Referencias técnicas y normativas

Las siguientes fuentes permiten profundizar y actualizar la unidad. No todas son normativas obligatorias para cualquier empresa; algunas describen estándares, otras buenas prácticas y otras documentación de producto.

1. NIST SP 800-207, **Zero Trust Architecture** — https://csrc.nist.gov/pubs/sp/800/207/final
2. NIST SP 800-207A, controles de acceso Zero Trust para aplicaciones cloud-native — https://csrc.nist.gov/pubs/sp/800/207/a/final
3. IETF RFC 3748, **Extensible Authentication Protocol (EAP)** — https://www.rfc-editor.org/rfc/rfc3748
4. IETF RFC 5216, **EAP-TLS** — https://www.rfc-editor.org/rfc/rfc5216
5. IETF RFC 9190, **EAP-TLS 1.3** — https://www.rfc-editor.org/rfc/rfc9190
6. IETF RFC 5281, **EAP-TTLS** — https://www.rfc-editor.org/rfc/rfc5281
7. IETF RFC 4851, **EAP-FAST** — https://www.rfc-editor.org/rfc/rfc4851
8. IETF RFC 9427, métodos EAP sobre TLS 1.3 — https://www.rfc-editor.org/rfc/rfc9427
9. IETF RFC 3579, **RADIUS con EAP** — https://www.rfc-editor.org/rfc/rfc3579
10. IETF RFC 5798, **VRRPv3** — https://www.rfc-editor.org/rfc/rfc5798
11. CISA, recomendaciones de protección inalámbrica — https://www.cisa.gov/
12. Canadian Centre for Cyber Security, **Wi-Fi security ITSP.80.002** — https://www.cyber.gc.ca/en/guidance/wi-fi-security-itsp80002
13. Microsoft Learn, **Wi-Fi protection (WPA3, OWE)** — https://learn.microsoft.com/en-us/windows/security/operating-system-security/network-security/wi-fi-protection
14. Android Open Source Project, **WPA3 y OWE** — https://source.android.com/docs/core/connect/wifi-wpa3-owe
15. Cisco, **Spanning Tree Protocol** — https://www.cisco.com/c/en/us/tech/lan-switching/spanning-tree-protocol/index.html
16. NIST SP 800-34, **Contingency Planning Guide** — https://csrc.nist.gov/pubs/sp/800/34/r1/upd1/final
17. IEEE 802.1Q, redes puenteadas y VLAN — consultar catálogo oficial IEEE.
18. IEEE 802.1X, control de acceso basado en puertos — consultar catálogo oficial IEEE.
19. IEEE 802.11, familia de estándares WLAN — consultar catálogo oficial IEEE.
20. Wi-Fi Alliance, certificaciones y generaciones WPA — https://www.wi-fi.org/

### Cierre

Lo central de esta unidad es aprender a reconocer **límites de confianza y puntos de falla**. Una VLAN sin reglas es organización de tráfico, no seguridad suficiente. Una WLAN cifrada no reemplaza la identidad y la autorización de una aplicación. Dos equipos idénticos no garantizan continuidad si comparten una UPS defectuosa. Y una meta de cinco nueves tiene que verificarse con métricas de servicio, no con una promesa de proveedor.

Para trabajar en Blue Team conviene volver siempre a tres preguntas: **¿qué función debería cumplir este componente?, ¿qué evidencia tengo de su comportamiento real?, y ¿qué cambiaría para reducir riesgo sin provocar una interrupción mayor?**
