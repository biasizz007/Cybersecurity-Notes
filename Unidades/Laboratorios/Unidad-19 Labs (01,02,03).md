# Defensa de Red — 20 casos prácticos

> Cuadernillo de ejercicios basado en **Defensa de Red 01**, **Defensa de Red 02** y **Defensa de Red — Complementos**.
>
> Todos los datos, nombres, direcciones y registros de este cuadernillo son **sintéticos**. Se usan rangos de ejemplo y dominios `.test` cuando corresponde. No representan incidentes reales ni pruebas ejecutadas en una red de producción.

## Cómo usar el cuadernillo

Los casos están ordenados de forma progresiva, pero no son veinte copias de la misma consigna. Hay diagnóstico de protocolos, diseño de controles, lectura de evidencias, integridad, disponibilidad, evaluación de hipótesis y redacción Blue Team. Primero conviene resolverlos sin mirar las soluciones. Después se puede comparar el criterio y, sobre todo, **qué afirmaciones permite la evidencia**.

Este archivo **no contiene respuestas**. El solucionario independiente conserva la misma numeración y los mismos escenarios. Algunas situaciones admiten diseños alternativos igualmente válidos si respetan mínimo privilegio, evidencia, disponibilidad y cambios autorizados.

## Índice de casos

| N.º | Caso | Dificultad | Fuente principal |
|---:|---|---|---|
| 01 | [La notebook tiene IP, pero no navega](#caso-01) | Inicial | 01 · DHCP, DNS, ICMP; Complementos · diagnóstico |
| 02 | [El correo llegó, pero aparece sin adjunto](#caso-02) | Inicial | 01 · SMTP, MIME, IMAP/POP3, DNS |
| 03 | [FTP autentica, pero no lista el directorio](#caso-03) | Intermedio | 01 · FTP, FTPS, SFTP, NAT |
| 04 | [Una cuenta consulta pedidos ajenos](#caso-04) | Intermedio | 01 · validación, autorización, OWASP, base de datos |
| 05 | [El archivo coincide, pero la fuente no es confiable](#caso-05) | Intermedio | 01 · hash, checksum, HMAC, firmas, backups |
| 06 | [De LAN plana a tres VLAN](#caso-06) | Inicial | 02 · segmentación, VLAN, DMZ, ACL |
| 07 | [La DMZ publica una API, pero expone la base](#caso-07) | Intermedio | 02 · DMZ, Zero Trust, zonas de riesgo; Complementos · firewalls |
| 08 | [Wi-Fi: dos SSID, un control mal entendido](#caso-08) | Intermedio | 02 · WPA2/WPA3, WPS, seguridad WLAN |
| 09 | [EAP-TLS falla el lunes para toda una planta](#caso-09) | Intermedio | 02 · EAP-TLS, 802.1X, RADIUS, autenticación mutua |
| 10 | [N+1 que no resistió un corte eléctrico](#caso-10) | Intermedio | 02 · alta disponibilidad, cinco nueves, N+1, UPS, HVAC |
| 11 | [RAID sano, recuperación imposible](#caso-11) | Inicial | 02 · RAID, backups, RPO/RTO; Complementos · resiliencia |
| 12 | [Una cámara IoT alcanza la consola administrativa](#caso-12) | Avanzado | Complementos · ACL, IDS/NDR, NAC, capa 2; 02 · VLAN |
| 13 | [IPv4 está aislado, IPv6 no](#caso-13) | Avanzado | Complementos · IPv6, NDP/RA, RA Guard; 02 · segmentación |
| 14 | [La VPN conecta, la aplicación no responde](#caso-14) | Intermedio | Complementos · VPN, rutas, split tunneling; 01 · DNS, TLS |
| 15 | [El switch parece caído, pero falla SNMP](#caso-15) | Intermedio | 01 · SNMP; Complementos · telemetría |
| 16 | [Alerta DDoS o pico legítimo](#caso-16) | Avanzado | Complementos · DDoS, NetFlow/IPFIX, NDR; 01 · HTTP |
| 17 | [Rutas inestables tras mantenimiento](#caso-17) | Avanzado | 01 · RIP/OSPF/BGP; Complementos · seguridad del enrutamiento |
| 18 | [Un script de ofuscación oculta un error de acceso](#caso-18) | Intermedio | 01 · ofuscación, SDK, stored procedures, OWASP |
| 19 | [El backup cambió y los relojes también](#caso-19) | Avanzado | 01 · NTP, hashes, backups; 02 · alta disponibilidad |
| 20 | [Informe final: fallo de autenticación y pérdida de visibilidad](#caso-20) | Avanzado | 01+02+Complementos · SOC integrador, certificados, NAC, telemetría |

---

<a id="caso-01"></a>

## Caso 01 — La notebook tiene IP, pero no navega

**Nivel:** Inicial  
**Relación con los apuntes:** 01 · DHCP, DNS, ICMP; Complementos · diagnóstico

### Situación

Un usuario informa que su notebook se conecta por cable a la oficina, pero ningún sitio abre. El switch muestra enlace activo. No se modificaron credenciales.

### Evidencia disponible

```text
ipconfig /all
IPv4            192.168.40.87/24
Gateway         192.168.40.1
DNS Servers     192.168.99.10
DHCP Server     192.168.40.250
Lease Obtained  09:04:12

ping 192.168.40.1        -> 4/4 respuestas
nslookup intranet.empresa.test
Server: 192.168.99.10   -> timeout

Inventario: DHCP autorizado = 192.168.40.5
            DNS autorizado  = 192.168.40.53
```

### Actividades

1. Explicá qué descartan y qué no descartan los cuatro pings al gateway.
2. Identificá el indicio más fuerte y formulá una hipótesis, sin tratarla como confirmada.
3. Indicá tres fuentes adicionales para verificar el origen del problema.
4. Proponé una respuesta autorizada y la prueba de recuperación.

---

<a id="caso-02"></a>

## Caso 02 — El correo llegó, pero aparece sin adjunto

**Nivel:** Inicial  
**Relación con los apuntes:** 01 · SMTP, MIME, IMAP/POP3, DNS

### Situación

Un proveedor envió una orden de compra a dos empleados. Uno ve el PDF; el otro ve únicamente texto. El mensaje llegó a ambos buzones.

### Evidencia disponible

```text
From: compras@proveedor.test
To: equipo@empresa.test
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary="b-440"

--b-440
Content-Type: text/plain; charset=UTF-8

Adjuntamos pedido.
--b-440
Content-Type: application/pdf; name="pedido.pdf"
Content-Disposition: attachment; filename="pedido.pdf"
Content-Transfer-Encoding: base64

JVBERi0xLjQK... [truncado para el ejercicio]
--b-440--

Servidor SMTP: aceptado (250 2.0.0). Cliente A: IMAP.
Cliente B: POP3 con regla local "descartar adjuntos > 1 MB".
```

### Actividades

1. Distinguí el papel de SMTP, MIME, IMAP y POP3 en este caso.
2. ¿El código 250 demuestra que el empleado vio el PDF?
3. Señalá la causa probable y dos comprobaciones.

---

<a id="caso-03"></a>

## Caso 03 — FTP autentica, pero no lista el directorio

**Nivel:** Intermedio  
**Relación con los apuntes:** 01 · FTP, FTPS, SFTP, NAT

### Situación

Un socio usa un servidor FTP legado publicado detrás de un firewall. Puede iniciar sesión, pero LIST queda esperando. SSH/SFTP funciona hacia otro servidor.

### Evidencia disponible

```text
Control TCP: cliente -> 203.0.113.20:21  OK
USER socio   331 Password required
PASS ******  230 Login successful
PASV         227 Entering Passive Mode (10,10,5,20,195,80)
LIST         [timeout]

Firewall: NAT 203.0.113.20 -> 10.10.5.20
Regla: permitir TCP/21; negar resto entrante
```

### Actividades

1. Calculá el puerto pasivo anunciado: p1 × 256 + p2.
2. Identificá dos problemas independientes en el material.
3. Explicá por qué SFTP no es “FTP con otro puerto”.
4. Proponé solución de servicio y alternativa preferible.

---

<a id="caso-04"></a>

## Caso 04 — Una cuenta consulta pedidos ajenos

**Nivel:** Intermedio  
**Relación con los apuntes:** 01 · validación, autorización, OWASP, base de datos

### Situación

Una API de facturación recibe un identificador de pedido en la URL. La validación comprueba que sea un número positivo. Un usuario autenticado consulta dos pedidos.

### Evidencia disponible

```http
GET /api/pedidos/8101  Authorization: Bearer TOKEN_A
HTTP/1.1 200 OK
{"pedido":8101,"cliente":"A","importe":12000}

GET /api/pedidos/8102  Authorization: Bearer TOKEN_A
HTTP/1.1 200 OK
{"pedido":8102,"cliente":"B","importe":30000}
```
```sql
SELECT id,cliente,importe FROM pedidos WHERE id = :pedido_id;
```

### Actividades

1. ¿Qué control sí se aplicó y cuál falta?
2. ¿Parametrizar la consulta evita este problema?
3. Redactá una corrección a nivel aplicación y base de datos.
4. Detallá qué evidencia conservarías sin exponer el token.

---

<a id="caso-05"></a>

## Caso 05 — El archivo coincide, pero la fuente no es confiable

**Nivel:** Intermedio  
**Relación con los apuntes:** 01 · hash, checksum, HMAC, firmas, backups

### Situación

Una empresa recibió un instalador por un enlace externo. El SHA-256 calculado coincide con el hash indicado en una página que no está autenticada. Un administrador afirma que el archivo es seguro.

### Evidencia disponible

```text
archivo.zip   SHA-256: 5ec...9b2
pagina.html   SHA-256 publicado: 5ec...9b2
No se verificó firma digital.
La URL del distribuidor se recibió por mensaje no solicitado.
```

### Actividades

1. ¿Qué demuestra la coincidencia de hashes y qué no?
2. Compará checksum, SHA-256, HMAC y firma digital.
3. ¿Qué pasos permitirían confiar más en el origen?

---

<a id="caso-06"></a>

## Caso 06 — De LAN plana a tres VLAN

**Nivel:** Inicial  
**Relación con los apuntes:** 02 · segmentación, VLAN, DMZ, ACL

### Situación

Una oficina de 75 equipos comparte un mismo segmento con PCs, cámaras y un servidor de administración. Se propone separar por funciones.

### Evidencia disponible

```text
VLAN 10 Usuarios     10.10.10.0/24
VLAN 20 Cámaras      10.10.20.0/24
VLAN 30 Gestión      10.10.30.0/24
Servidor de gestión  10.10.30.10:443
Grabador de cámaras  10.10.30.20:554
```
Objetivo: cámaras solo hacia grabador; usuarios hacia portal de gestión autorizado;
solo equipo TI administra switches y cámaras.

### Actividades

1. Diseñá una matriz mínima de acceso entre VLAN.
2. Explicá por qué una VLAN sin filtrado inter-VLAN no basta.
3. Señalá un control de capa 2 adicional.

---

<a id="caso-07"></a>

## Caso 07 — La DMZ publica una API, pero expone la base

**Nivel:** Intermedio  
**Relación con los apuntes:** 02 · DMZ, Zero Trust, zonas de riesgo; Complementos · firewalls

### Situación

La aplicación pública tiene frontend en DMZ y base de datos interna. Se detecta una regla temporal convertida en permanente.

### Evidencia disponible

```text
Internet -> DMZ frontend 172.16.10.10 TCP/443 : PERMITIR
DMZ      -> DB interna 10.2.0.15 TCP/5432   : PERMITIR
Internet -> DB interna 10.2.0.15 CUALQUIERA: PERMITIR (regla #417)
Usuarios -> gestión DMZ TCP/22              : PERMITIR desde cualquier IP
```

### Actividades

1. Identificá las reglas inseguras y proponé sustituciones específicas.
2. ¿Qué aporta Zero Trust además de las zonas?
3. ¿Cómo verificarías que el cambio no rompe la aplicación?

---

<a id="caso-08"></a>

## Caso 08 — Wi-Fi: dos SSID, un control mal entendido

**Nivel:** Intermedio  
**Relación con los apuntes:** 02 · WPA2/WPA3, WPS, seguridad WLAN

### Situación

Un comercio tiene SSID personal WPA2-Personal y red de invitados WPA3-Personal. El router conserva WPS activado y ambas redes alcanzan el NAS.

### Evidencia disponible

```text
SSID Personal   WPA2-Personal (AES-CCMP)
SSID Invitados  WPA3-Personal (SAE)
WPS            Activado, PIN habilitado
Invitados -> 192.168.1.60:445 (NAS) : permitido
```

### Actividades

1. Diferenciá WPA2-Personal, WPA3-Personal y WPS.
2. ¿Qué riesgo no resuelve cambiar el SSID a WPA3?
3. Proponé tres medidas, incluyendo prueba de aislamiento.

---

<a id="caso-09"></a>

## Caso 09 — EAP-TLS falla el lunes para toda una planta

**Nivel:** Intermedio  
**Relación con los apuntes:** 02 · EAP-TLS, 802.1X, RADIUS, autenticación mutua

### Situación

Decenas de notebooks corporativas no logran entrar al Wi-Fi. Los equipos personales de visitantes sí acceden a su SSID. Hubo mantenimiento de certificados el domingo.

### Evidencia disponible

```text
AP: EAP exchange started
RADIUS: Access-Reject
TLS: certificate verify failed: certificate has expired
Certificado de servidor RADIUS: NotAfter = domingo 23:59 UTC
NTP AP / RADIUS: sincronizados
```

### Actividades

1. Describí la cadena supplicant -> AP -> RADIUS.
2. Explicá por qué no conviene desactivar la validación del certificado.
3. Indicá restauración y prevención.

---

<a id="caso-10"></a>

## Caso 10 — N+1 que no resistió un corte eléctrico

**Nivel:** Intermedio  
**Relación con los apuntes:** 02 · alta disponibilidad, cinco nueves, N+1, UPS, HVAC

### Situación

Una sala de equipos tiene dos servidores de aplicación activos, dos switches y dos fuentes por servidor. Sin embargo, una falla de energía provocó 48 minutos de caída.

### Evidencia disponible

```text
Servidor A -> PSU1 y PSU2 -> PDU A -> UPS 1
Servidor B -> PSU1 y PSU2 -> PDU A -> UPS 1
Switch 1  -> PDU A -> UPS 1
Switch 2  -> PDU A -> UPS 1
```
SLA objetivo: 99,999 % por año de 365 días.

### Actividades

1. Identificá el punto único de falla.
2. Calculá el presupuesto anual de caída para cinco nueves.
3. ¿La caída de 48 minutos entra en ese presupuesto?
4. Proponé un rediseño y una prueba.

---

<a id="caso-11"></a>

## Caso 11 — RAID sano, recuperación imposible

**Nivel:** Inicial  
**Relación con los apuntes:** 02 · RAID, backups, RPO/RTO; Complementos · resiliencia

### Situación

Un servidor tiene RAID 1 y el operador afirma que nunca hace falta backup. Un usuario borra una carpeta compartida; la desaparición se refleja instantáneamente en ambos discos.

### Evidencia disponible

```text
Estado RAID: espejo sincronizado, discos saludables
Última copia fuera del servidor: hace 21 días
RPO requerido por negocio: 4 horas
RTO requerido: 2 horas
```

### Actividades

1. ¿Por qué el RAID no recupera la carpeta?
2. Diferenciá RAID, réplica, snapshot y backup.
3. Proponé una estrategia verificable para RPO/RTO.

---

<a id="caso-12"></a>

## Caso 12 — Una cámara IoT alcanza la consola administrativa

**Nivel:** Avanzado  
**Relación con los apuntes:** Complementos · ACL, IDS/NDR, NAC, capa 2; 02 · VLAN

### Situación

El NDR alerta conexiones TCP entre la VLAN de cámaras y la consola de administración. La consola responde en un puerto de gestión que no debería estar accesible desde IoT.

### Evidencia disponible

```text
10:14:01  10.50.20.8 -> 10.50.30.5:8443  SYN
10:14:01  10.50.30.5 -> 10.50.20.8      SYN/ACK
10:14:02  10.50.20.8 -> 10.50.30.5      ACK
10:14:03  10.50.20.8 -> 10.50.30.5      TLS ClientHello
Inventario: 10.50.20.8 = cámara de acceso; 10.50.30.5 = consola TI.
```

### Actividades

1. ¿Qué prueba el handshake y qué no prueba?
2. Identificá falla de segmentación y controles relevantes.
3. ¿Qué revisarías para decidir entre error de configuración y compromiso de cámara?

---

<a id="caso-13"></a>

## Caso 13 — IPv4 está aislado, IPv6 no

**Nivel:** Avanzado  
**Relación con los apuntes:** Complementos · IPv6, NDP/RA, RA Guard; 02 · segmentación

### Situación

Una red de invitados tiene bloqueo IPv4 hacia administración. Un investigador autorizado observa que puede alcanzar por IPv6 el servidor de gestión.

### Evidencia disponible

```text
ACL IPv4: 192.0.2.0/24 -> 10.0.30.0/24 DENY
Cliente invitado: 2001:db8:20::44/64
Servidor gestión: 2001:db8:30::10/64
Firewall IPv6: política por defecto ALLOW
Router advertisements: activos
```

### Actividades

1. Explicá la causa, separando direccionamiento y política.
2. ¿Qué funciones cumplen NDP, RA y SLAAC?
3. Diseñá una corrección y una verificación de doble pila.

---

<a id="caso-14"></a>

## Caso 14 — La VPN conecta, la aplicación no responde

**Nivel:** Intermedio  
**Relación con los apuntes:** Complementos · VPN, rutas, split tunneling; 01 · DNS, TLS

### Situación

Un empleado inicia una VPN y recibe IP privada. Puede resolver el nombre de la aplicación, pero la conexión HTTPS falla. La aplicación funciona desde la oficina.

### Evidencia disponible

```text
VPN asignada: 10.70.10.25/24
DNS app.interna.test -> 10.30.5.8
Ruta en cliente: 10.70.10.0/24 por tun0
                  0.0.0.0/0 por Wi-Fi doméstico
Firewall central: 10.70.10.0/24 -> 10.30.5.8:443 DENY
```

### Actividades

1. Separá autenticación VPN, resolución DNS, enrutamiento y autorización de red.
2. Señalá los dos controles que parecen faltar.
3. Proponé corrección y prueba sin abrir toda la red.

---

<a id="caso-15"></a>

## Caso 15 — El switch parece caído, pero falla SNMP

**Nivel:** Intermedio  
**Relación con los apuntes:** 01 · SNMP; Complementos · telemetría

### Situación

El monitoreo declara 14 switches offline, pero el personal informa que los usuarios navegan. Todos los dispositivos respondían ayer.

### Evidencia disponible

```text
Ping equipos: OK (14/14)
SSH administración: OK (2 equipos muestreados)
Monitor: SNMP timeout
Cambios de ayer: SNMPv2c retirado, SNMPv3 habilitado
Monitor: community public, UDP/161
```

### Actividades

1. ¿Qué significa “offline” en este monitor?
2. Contrastá SNMPv2c y SNMPv3.
3. Proponé la corrección con cuidado de credenciales y continuidad.

---

<a id="caso-16"></a>

## Caso 16 — Alerta DDoS o pico legítimo

**Nivel:** Avanzado  
**Relación con los apuntes:** Complementos · DDoS, NetFlow/IPFIX, NDR; 01 · HTTP

### Situación

El portal de inscripción escolar recibe un pico de conexiones a las 09:00; alguien propone bloquear inmediatamente todas las IP de un proveedor móvil.

### Evidencia disponible

```text
08:50  req/min=280    HTTP 5xx=0,5%   p95=220 ms
09:05  req/min=9200   HTTP 5xx=1,1%   p95=680 ms
09:10  req/min=9800   HTTP 5xx=0,8%   p95=640 ms
Evento: apertura oficial de inscripciones 09:00
CDN: hit ratio 91%, tráfico principalmente GET /inscripcion
```

### Actividades

1. ¿Es suficiente para clasificar DDoS?
2. Qué datos faltan para confirmar abuso o saturación?
3. Definí medidas proporcionadas y efecto esperado.

---

<a id="caso-17"></a>

## Caso 17 — Rutas inestables tras mantenimiento

**Nivel:** Avanzado  
**Relación con los apuntes:** 01 · RIP/OSPF/BGP; Complementos · seguridad del enrutamiento

### Situación

Una sucursal dejó de acceder a la sede después de incorporar un router. Los hosts mantienen sus direcciones IP y DNS. El equipo de red detecta cambios de ruta.

### Evidencia disponible

```text
Destino 10.80.0.0/16
09:55 next hop 10.1.1.1  (principal)
10:01 next hop 10.1.1.9  (nuevo router)
10:03 next hop 10.1.1.1
10:04 next hop 10.1.1.9
Nuevo vecino OSPF autorizado? pendiente de revisión
```

### Actividades

1. ¿Por qué no alcanza con diagnosticar DNS?
2. Definí hipótesis de control-plane y datos a reunir.
3. Planteá contención del cambio, validaciones y prevención.

---

<a id="caso-18"></a>

## Caso 18 — Un script de ofuscación oculta un error de acceso

**Nivel:** Intermedio  
**Relación con los apuntes:** 01 · ofuscación, SDK, stored procedures, OWASP

### Situación

Una aplicación móvil ofusca nombres de funciones y cifra cadenas. El equipo afirma que ya no es posible descubrir su API. Un auditor autorizado detecta que la API acepta `role=admin` enviado por la app.

### Evidencia disponible

```http
POST /api/reportes/exportar
Authorization: Bearer TOKEN_USUARIO
Content-Type: application/json

{"tipo":"ventas","role":"admin"}

HTTP/1.1 200 OK
{"url":"/descargas/reporte-global.csv"}
```

### Actividades

1. ¿Qué protege y qué no protege la ofuscación?
2. Identificá la vulnerabilidad real.
3. Proponé rediseño, pruebas y criterio de registro de logs.

---

<a id="caso-19"></a>

## Caso 19 — El backup cambió y los relojes también

**Nivel:** Avanzado  
**Relación con los apuntes:** 01 · NTP, hashes, backups; 02 · alta disponibilidad

### Situación

Una copia nocturna tiene hash distinto del archivo que se esperaba guardar. Además, la fecha del respaldo parece anterior al inicio del proceso. Un operador atribuye todo a malware.

### Evidencia disponible

```text
Servidor DB hora local: 01:15:00 -03:00
Servidor backup hora UTC: 04:13:25 +00:00
Inicio export: 04:14:10 UTC
Hash export original: SHA-256 AAA...111
Hash archivo destino: SHA-256 BBB...222
Transfer log: 18.3 GB enviados / 17.1 GB recibidos
```

### Actividades

1. Normalizá las horas y explicá si hay discrepancia temporal real.
2. ¿Qué demuestra el hash distinto?
3. Relacioná tamaño transferido y recibido con hipótesis posibles.
4. Definí plan de investigación y recuperación.

---

<a id="caso-20"></a>

## Caso 20 — Informe final: fallo de autenticación y pérdida de visibilidad

**Nivel:** Avanzado  
**Relación con los apuntes:** 01+02+Complementos · SOC integrador, certificados, NAC, telemetría

### Situación

Una planta pierde Wi-Fi corporativo a las 08:10. A la vez el SIEM deja de recibir Syslog de dos switches. El NOC informa que la red de invitados sigue activa. Se debe redactar una conclusión ejecutiva y definir prioridades.

### Evidencia disponible

```text
08:09 Cert RADIUS vence a las 08:00 UTC
08:10 AP1-AP8: EAP failure (TLS certificate expired)
08:11 switch SW1, SW2: Syslog exporter config changed
08:12 SIEM: no events from SW1/SW2
08:13 SSID Invitados (PSK): OK
08:16 Syslog collector: puerto 6514/TCP disponible
Registro de cambios: renovación RADIUS programada, export de syslog NO programado
```

### Actividades

1. Separá hechos, hipótesis e incertidumbres.
2. Priorizá recuperación de acceso y pérdida de telemetría.
3. Indicá fuentes y controles para investigar el cambio Syslog.
4. Redactá un resumen ejecutivo de hasta 110 palabras y tres acciones preventivas.

---

## Criterio de autoevaluación

Para cada caso, valorá tu resolución en cuatro dimensiones: **interpretación de evidencias (0–3 puntos)**, **precisión técnica (0–3)**, **decisión proporcionada y autorizada (0–2)**, **claridad del informe (0–2)**. El total es 10 puntos por caso, 200 en los 20 casos. No es una certificación ni una evaluación estandarizada; es una herramienta de práctica.

Lo ideal es justificar por qué descartás otras hipótesis. Una conclusión que reconoce incertidumbre puede ser más profesional que una afirmación tajante sin datos suficientes.
