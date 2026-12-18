# Defensa de Red — Solucionario de los 20 casos

> **Versión resuelta** del cuadernillo de ejercicios basado en Defensa de Red 01, Defensa de Red 02 y Defensa de Red — Complementos.
>
> Los registros son **sintéticos**. Las decisiones descritas son propuestas para entornos autorizados y deben adaptarse a la topología, políticas y responsabilidades de cada organización.

## Cómo leer el solucionario

Cada caso mantiene el **mismo número, situación, evidencia y consignas** que el cuadernillo sin resolver. Debajo figura una resolución razonada, que distingue lo observado de las hipótesis y propone validaciones concretas. Algunas respuestas posibles pueden ser igualmente válidas; lo decisivo es que la conclusión no afirme más de lo que los datos demuestran.

## Índice

- [Caso 01 — La notebook tiene IP, pero no navega](#solucion-01)
- [Caso 02 — El correo llegó, pero aparece sin adjunto](#solucion-02)
- [Caso 03 — FTP autentica, pero no lista el directorio](#solucion-03)
- [Caso 04 — Una cuenta consulta pedidos ajenos](#solucion-04)
- [Caso 05 — El archivo coincide, pero la fuente no es confiable](#solucion-05)
- [Caso 06 — De LAN plana a tres VLAN](#solucion-06)
- [Caso 07 — La DMZ publica una API, pero expone la base](#solucion-07)
- [Caso 08 — Wi-Fi: dos SSID, un control mal entendido](#solucion-08)
- [Caso 09 — EAP-TLS falla el lunes para toda una planta](#solucion-09)
- [Caso 10 — N+1 que no resistió un corte eléctrico](#solucion-10)
- [Caso 11 — RAID sano, recuperación imposible](#solucion-11)
- [Caso 12 — Una cámara IoT alcanza la consola administrativa](#solucion-12)
- [Caso 13 — IPv4 está aislado, IPv6 no](#solucion-13)
- [Caso 14 — La VPN conecta, la aplicación no responde](#solucion-14)
- [Caso 15 — El switch parece caído, pero falla SNMP](#solucion-15)
- [Caso 16 — Alerta DDoS o pico legítimo](#solucion-16)
- [Caso 17 — Rutas inestables tras mantenimiento](#solucion-17)
- [Caso 18 — Un script de ofuscación oculta un error de acceso](#solucion-18)
- [Caso 19 — El backup cambió y los relojes también](#solucion-19)
- [Caso 20 — Informe final: fallo de autenticación y pérdida de visibilidad](#solucion-20)

---

<a id="solucion-01"></a>

## Caso 01 — La notebook tiene IP, pero no navega

**Nivel:** Inicial  
**Temas de origen:** 01 · DHCP, DNS, ICMP; Complementos · diagnóstico

### Situación

Un usuario informa que su notebook se conecta por cable a la oficina, pero ningún sitio abre. El switch muestra enlace activo. No se modificaron credenciales.

### Evidencia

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

### Consignas originales

1. Explicá qué descartan y qué no descartan los cuatro pings al gateway.
2. Identificá el indicio más fuerte y formulá una hipótesis, sin tratarla como confirmada.
3. Indicá tres fuentes adicionales para verificar el origen del problema.
4. Proponé una respuesta autorizada y la prueba de recuperación.

### Resolución explicada

El enlace y el ping al gateway muestran que **hay conectividad IPv4 local hasta ese salto**, no que funcionen Internet, DNS ni el camino completo. La concesión viene de `192.168.40.250`, distinta del DHCP autorizado (`.5`), y entrega un DNS (`192.168.99.10`) que no es el previsto. La **hipótesis principal** es un servidor DHCP no autorizado o mal configurado; el timeout de DNS refuerza que la configuración recibida falla, pero no prueba quién la generó.

Para verificar: comparar concesiones de varios clientes, revisar registros del servidor DHCP legítimo y de los switches (puerto/MAC), y capturar intercambios DHCP DORA en un puerto de observación autorizado. No bloquearía un puerto por una IP aislada sin identificar el equipo. Tras localizarlo, infraestructura puede aislar el origen, aplicar DHCP snooping y renovar concesiones en clientes afectados. La recuperación se demuestra comprobando **servidor DHCP y DNS correctos**, resolución de `intranet.empresa.test` y acceso al servicio por HTTPS. El reporte registra alcance y horario.

---

<a id="solucion-02"></a>

## Caso 02 — El correo llegó, pero aparece sin adjunto

**Nivel:** Inicial  
**Temas de origen:** 01 · SMTP, MIME, IMAP/POP3, DNS

### Situación

Un proveedor envió una orden de compra a dos empleados. Uno ve el PDF; el otro ve únicamente texto. El mensaje llegó a ambos buzones.

### Evidencia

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

### Consignas originales

1. Distinguí el papel de SMTP, MIME, IMAP y POP3 en este caso.
2. ¿El código 250 demuestra que el empleado vio el PDF?
3. Señalá la causa probable y dos comprobaciones.

### Resolución explicada

**SMTP** transportó y entregó el mensaje al servidor de correo; `250` indica aceptación por el componente que respondió, no visualización final. **MIME** describe las partes del mensaje y el PDF codificado en base64; no es un protocolo de transporte ni seguridad. **IMAP** sincroniza contenido y estado del buzón; **POP3** recupera correo, a menudo con lógica de almacenamiento local. La regla del cliente B que elimina adjuntos grandes es la causa probable. Compararía el mensaje original en el servidor (estructura MIME y tamaño) con la copia local del cliente B; verificaría filtros del cliente y pasarelas de correo. La corrección es revisar la política de tamaño, nunca desactivar controles de contenido indiscriminadamente. Un adjunto MIME puede contener contenido malicioso, por lo que corresponde mantener el análisis de archivos.

---

<a id="solucion-03"></a>

## Caso 03 — FTP autentica, pero no lista el directorio

**Nivel:** Intermedio  
**Temas de origen:** 01 · FTP, FTPS, SFTP, NAT

### Situación

Un socio usa un servidor FTP legado publicado detrás de un firewall. Puede iniciar sesión, pero LIST queda esperando. SSH/SFTP funciona hacia otro servidor.

### Evidencia

```text
Control TCP: cliente -> 203.0.113.20:21  OK
USER socio   331 Password required
PASS ******  230 Login successful
PASV         227 Entering Passive Mode (10,10,5,20,195,80)
LIST         [timeout]

Firewall: NAT 203.0.113.20 -> 10.10.5.20
Regla: permitir TCP/21; negar resto entrante
```

### Consignas originales

1. Calculá el puerto pasivo anunciado: p1 × 256 + p2.
2. Identificá dos problemas independientes en el material.
3. Explicá por qué SFTP no es “FTP con otro puerto”.
4. Proponé solución de servicio y alternativa preferible.

### Resolución explicada

El puerto anunciado es `195 × 256 + 80 = 50000`. El servidor comunica **una IP privada (`10.10.5.20`)** que un cliente externo no puede alcanzar y, además, el firewall **solo permite TCP/21**, no el rango de datos pasivos. FTP usa conexión de control y otra de datos: iniciar sesión no prueba que LIST o RETR funcionen. Infraestructura debería definir un rango pasivo limitado (por ejemplo, 50000–50049), anunciar la IP pública en la configuración apropiada y abrir ese rango solo entre los extremos requeridos, verificando registros y NAT. Si el intercambio necesita confidencialidad, preferir **SFTP sobre SSH** o **FTPS correctamente configurado**. SFTP es un protocolo distinto sobre SSH; no comparte el esquema de comandos/canales de FTP. La prueba final debe incluir listado, carga, descarga e integridad de un archivo de test.

---

<a id="solucion-04"></a>

## Caso 04 — Una cuenta consulta pedidos ajenos

**Nivel:** Intermedio  
**Temas de origen:** 01 · validación, autorización, OWASP, base de datos

### Situación

Una API de facturación recibe un identificador de pedido en la URL. La validación comprueba que sea un número positivo. Un usuario autenticado consulta dos pedidos.

### Evidencia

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

### Consignas originales

1. ¿Qué control sí se aplicó y cuál falta?
2. ¿Parametrizar la consulta evita este problema?
3. Redactá una corrección a nivel aplicación y base de datos.
4. Detallá qué evidencia conservarías sin exponer el token.

### Resolución explicada

La validación de tipo y rango está presente; falta la **autorización a nivel de objeto**. Parametrizar evita riesgos de inyección derivados de concatenar entradas, pero **no impide leer recursos de otro cliente**. La corrección es verificar identidad y tenant/propietario en cada acceso, y acotar la consulta: `WHERE id = :id AND tenant_id = :tenant_autorizado`, con controles de servidor que no confíen en un tenant enviado por el cliente. Puede complementarse con row-level security si corresponde. La prueba debe confirmar 200 para recursos propios y 403 o 404 (según diseño) para ajenos, sin filtrar información. Conservar hora, ID de solicitud, usuario pseudonimizado, recurso y decisión de autorización; **no registrar bearer tokens completos**. Es un escenario compatible con OWASP Broken Access Control.

---

<a id="solucion-05"></a>

## Caso 05 — El archivo coincide, pero la fuente no es confiable

**Nivel:** Intermedio  
**Temas de origen:** 01 · hash, checksum, HMAC, firmas, backups

### Situación

Una empresa recibió un instalador por un enlace externo. El SHA-256 calculado coincide con el hash indicado en una página que no está autenticada. Un administrador afirma que el archivo es seguro.

### Evidencia

```text
archivo.zip   SHA-256: 5ec...9b2
pagina.html   SHA-256 publicado: 5ec...9b2
No se verificó firma digital.
La URL del distribuidor se recibió por mensaje no solicitado.
```

### Consignas originales

1. ¿Qué demuestra la coincidencia de hashes y qué no?
2. Compará checksum, SHA-256, HMAC y firma digital.
3. ¿Qué pasos permitirían confiar más en el origen?

### Resolución explicada

La coincidencia muestra que el archivo y el valor publicado son consistentes **respecto de esa huella**, pero si un atacante controla tanto archivo como página, puede publicar el hash de su propio archivo. No prueba legitimidad ni ausencia de malware. Un **checksum/CRC** detecta principalmente errores accidentales; **SHA-256** aporta huella criptográfica; **HMAC** autentica integridad si la clave compartida está protegida; una **firma digital** verifica integridad y vinculación con una clave privada cuya identidad debe validarse mediante una cadena de confianza. Conviene obtener el archivo desde un canal oficial validado, verificar firmas y certificados, cotejar versiones y reputación, y probarlo según procedimiento. El backup no reemplaza ningún control de autenticidad de descarga.

---

<a id="solucion-06"></a>

## Caso 06 — De LAN plana a tres VLAN

**Nivel:** Inicial  
**Temas de origen:** 02 · segmentación, VLAN, DMZ, ACL

### Situación

Una oficina de 75 equipos comparte un mismo segmento con PCs, cámaras y un servidor de administración. Se propone separar por funciones.

### Evidencia

```text
VLAN 10 Usuarios     10.10.10.0/24
VLAN 20 Cámaras      10.10.20.0/24
VLAN 30 Gestión      10.10.30.0/24
Servidor de gestión  10.10.30.10:443
Grabador de cámaras  10.10.30.20:554
```
Objetivo: cámaras solo hacia grabador; usuarios hacia portal de gestión autorizado;
solo equipo TI administra switches y cámaras.

### Consignas originales

1. Diseñá una matriz mínima de acceso entre VLAN.
2. Explicá por qué una VLAN sin filtrado inter-VLAN no basta.
3. Señalá un control de capa 2 adicional.

### Resolución explicada

Una política de **denegación por defecto** podría permitir `VLAN20 -> 10.10.30.20:554` si el grabador realmente escucha ese servicio; `VLAN10 -> 10.10.30.10:443` solo para usuarios autorizados; administración de equipos desde subred/jump host TI identificado; bloquear cámara -> PCs y acceso lateral no requerido. Todo acceso permitido se valida con aplicación, identidad y firewall, no solo por IP. Las VLAN separan dominios de broadcast de capa 2, pero un router o switch L3 con rutas permisivas puede volver a conectar las zonas. Complementar con ACL/firewall, DHCP snooping, DAI, seguridad de puertos y registro de cambios según compatibilidad. Antes de aplicar, documentar flujos legítimos (DNS/NTP/actualizaciones) para no romper servicios.

---

<a id="solucion-07"></a>

## Caso 07 — La DMZ publica una API, pero expone la base

**Nivel:** Intermedio  
**Temas de origen:** 02 · DMZ, Zero Trust, zonas de riesgo; Complementos · firewalls

### Situación

La aplicación pública tiene frontend en DMZ y base de datos interna. Se detecta una regla temporal convertida en permanente.

### Evidencia

```text
Internet -> DMZ frontend 172.16.10.10 TCP/443 : PERMITIR
DMZ      -> DB interna 10.2.0.15 TCP/5432   : PERMITIR
Internet -> DB interna 10.2.0.15 CUALQUIERA: PERMITIR (regla #417)
Usuarios -> gestión DMZ TCP/22              : PERMITIR desde cualquier IP
```

### Consignas originales

1. Identificá las reglas inseguras y proponé sustituciones específicas.
2. ¿Qué aporta Zero Trust además de las zonas?
3. ¿Cómo verificarías que el cambio no rompe la aplicación?

### Resolución explicada

La regla #417 expone la base directamente desde Internet y debería retirarse mediante cambio autorizado, con revisión previa de dependencias. La gestión SSH desde cualquier IP de usuarios también es excesiva: restringir a bastión/VPN de administración, MFA, identidades privilegiadas y registros de sesión. El flujo frontend -> DB debe limitarse por origen, destino y puerto, y preferiblemente por identidad de servicio y autenticación fuerte; la DB no debe aceptar cuentas genéricas sin rotación. Una DMZ no implica confianza automática: **Zero Trust evalúa cada solicitud, identidad, dispositivo y contexto**. Para verificar: pruebas funcionales del frontend, conexiones previstas a DB, confirmación explícita de que Internet -> DB está bloqueado, registro de denegaciones y plan de reversión.

---

<a id="solucion-08"></a>

## Caso 08 — Wi-Fi: dos SSID, un control mal entendido

**Nivel:** Intermedio  
**Temas de origen:** 02 · WPA2/WPA3, WPS, seguridad WLAN

### Situación

Un comercio tiene SSID personal WPA2-Personal y red de invitados WPA3-Personal. El router conserva WPS activado y ambas redes alcanzan el NAS.

### Evidencia

```text
SSID Personal   WPA2-Personal (AES-CCMP)
SSID Invitados  WPA3-Personal (SAE)
WPS            Activado, PIN habilitado
Invitados -> 192.168.1.60:445 (NAS) : permitido
```

### Consignas originales

1. Diferenciá WPA2-Personal, WPA3-Personal y WPS.
2. ¿Qué riesgo no resuelve cambiar el SSID a WPA3?
3. Proponé tres medidas, incluyendo prueba de aislamiento.

### Resolución explicada

WPA2-Personal usa una clave compartida y un intercambio para derivar claves de sesión; WPA3-Personal introduce **SAE** para mejorar la resistencia frente a ataques offline a la contraseña, entre otros cambios. **WPS es un mecanismo de incorporación**, no WPA4 ni un modo equivalente a WPA3. Dejar WPS PIN activo añade una superficie de ataque innecesaria cuando no se necesita. La exposición principal acá es la **falta de aislamiento de invitados**: aunque el enlace inalámbrico tenga buen cifrado, un invitado puede llegar por SMB al NAS. Deshabilitar WPS, aislar invitados con VLAN/firewall y permitirles solo los servicios necesarios, y auditar acceso al NAS. Probar con cliente invitado que Internet funciona pero `192.168.1.60:445` está bloqueado; validar también IPv6 y rutas alternativas.

---

<a id="solucion-09"></a>

## Caso 09 — EAP-TLS falla el lunes para toda una planta

**Nivel:** Intermedio  
**Temas de origen:** 02 · EAP-TLS, 802.1X, RADIUS, autenticación mutua

### Situación

Decenas de notebooks corporativas no logran entrar al Wi-Fi. Los equipos personales de visitantes sí acceden a su SSID. Hubo mantenimiento de certificados el domingo.

### Evidencia

```text
AP: EAP exchange started
RADIUS: Access-Reject
TLS: certificate verify failed: certificate has expired
Certificado de servidor RADIUS: NotAfter = domingo 23:59 UTC
NTP AP / RADIUS: sincronizados
```

### Consignas originales

1. Describí la cadena supplicant -> AP -> RADIUS.
2. Explicá por qué no conviene desactivar la validación del certificado.
3. Indicá restauración y prevención.

### Resolución explicada

El **supplicant** es el equipo cliente, el AP/switch actúa como **authenticator** y transporta EAP dentro de 802.1X; el servidor RADIUS toma decisiones AAA. EAP-TLS usa certificados y permite autenticación mutua cuando los extremos validan correctamente identidades y cadenas de confianza. El certificado del RADIUS está vencido: esa es la causa evidenciada de la falla de negociación TLS; con relojes sincronizados, no parece un desfase horario. No se debe “solucionar” deshabilitando validación porque permitiría aceptar servidores falsos y facilitar robo de credenciales en métodos inapropiados. Renovar certificado con SAN/nombre correcto, cadena de CA, revocación y perfiles confiables; realizar piloto y despliegue controlado, monitorizar vencimientos, probar reconexión y revisar alertas de autenticación.

---

<a id="solucion-10"></a>

## Caso 10 — N+1 que no resistió un corte eléctrico

**Nivel:** Intermedio  
**Temas de origen:** 02 · alta disponibilidad, cinco nueves, N+1, UPS, HVAC

### Situación

Una sala de equipos tiene dos servidores de aplicación activos, dos switches y dos fuentes por servidor. Sin embargo, una falla de energía provocó 48 minutos de caída.

### Evidencia

```text
Servidor A -> PSU1 y PSU2 -> PDU A -> UPS 1
Servidor B -> PSU1 y PSU2 -> PDU A -> UPS 1
Switch 1  -> PDU A -> UPS 1
Switch 2  -> PDU A -> UPS 1
```
SLA objetivo: 99,999 % por año de 365 días.

### Consignas originales

1. Identificá el punto único de falla.
2. Calculá el presupuesto anual de caída para cinco nueves.
3. ¿La caída de 48 minutos entra en ese presupuesto?
4. Proponé un rediseño y una prueba.

### Resolución explicada

La **UPS 1 / PDU A** es un punto único de falla que afecta ambas rutas supuestamente redundantes. Dos servidores y dos fuentes no dan alta disponibilidad si todas dependen de la misma alimentación. El presupuesto anual para 99,999 % es `365 × 24 × 60 × (1 − 0,99999) = 5,256 minutos`, aproximadamente 5 min 15 s. Una caída de **48 minutos excede** ese presupuesto por ~42,74 minutos, incluso sin otras interrupciones. Se requiere analizar doble alimentación independiente, PDUs y UPS separadas, rutas de red y almacenamiento sin dependencias compartidas, capacidad N+1 efectiva y procedimiento de conmutación. Probar failover bajo cambio autorizado, monitorear RTO medido y documentar qué componentes quedaron realmente fuera de servicio.

---

<a id="solucion-11"></a>

## Caso 11 — RAID sano, recuperación imposible

**Nivel:** Inicial  
**Temas de origen:** 02 · RAID, backups, RPO/RTO; Complementos · resiliencia

### Situación

Un servidor tiene RAID 1 y el operador afirma que nunca hace falta backup. Un usuario borra una carpeta compartida; la desaparición se refleja instantáneamente en ambos discos.

### Evidencia

```text
Estado RAID: espejo sincronizado, discos saludables
Última copia fuera del servidor: hace 21 días
RPO requerido por negocio: 4 horas
RTO requerido: 2 horas
```

### Consignas originales

1. ¿Por qué el RAID no recupera la carpeta?
2. Diferenciá RAID, réplica, snapshot y backup.
3. Proponé una estrategia verificable para RPO/RTO.

### Resolución explicada

RAID 1 mantiene disponibilidad ante ciertos fallos de disco, pero **replica el borrado lógico**. Una réplica también puede copiar corrupciones o ransomware; un snapshot es un punto temporal que depende de tecnología, retención y protección, y puede no sobrevivir a pérdida completa del sistema. Un backup separado, protegido y restaurable ofrece recuperación histórica. Con RPO de 4 h, una copia de hace 21 días es inaceptable. Diseñar respaldos con frecuencia adecuada, versiones inmutables u offline según riesgo, almacenamiento separado, cifrado y controles de acceso. Realizar **pruebas de restauración** de archivo y servicio, medir el tiempo real para cumplir RTO 2 h y comprobar que los datos recuperados respeten RPO. El estado verde del RAID no es prueba de recuperabilidad.

---

<a id="solucion-12"></a>

## Caso 12 — Una cámara IoT alcanza la consola administrativa

**Nivel:** Avanzado  
**Temas de origen:** Complementos · ACL, IDS/NDR, NAC, capa 2; 02 · VLAN

### Situación

El NDR alerta conexiones TCP entre la VLAN de cámaras y la consola de administración. La consola responde en un puerto de gestión que no debería estar accesible desde IoT.

### Evidencia

```text
10:14:01  10.50.20.8 -> 10.50.30.5:8443  SYN
10:14:01  10.50.30.5 -> 10.50.20.8      SYN/ACK
10:14:02  10.50.20.8 -> 10.50.30.5      ACK
10:14:03  10.50.20.8 -> 10.50.30.5      TLS ClientHello
Inventario: 10.50.20.8 = cámara de acceso; 10.50.30.5 = consola TI.
```

### Consignas originales

1. ¿Qué prueba el handshake y qué no prueba?
2. Identificá falla de segmentación y controles relevantes.
3. ¿Qué revisarías para decidir entre error de configuración y compromiso de cámara?

### Resolución explicada

El TCP handshake demuestra que **existe conectividad bidireccional** hasta el puerto; ClientHello muestra intento de negociación TLS, no que se haya autenticado ni ejecutado una acción administrativa. Existe una ruta y política permisiva contraria al diseño esperado. Revisar reglas inter-VLAN, excepciones, cambios recientes y logs del firewall, junto con DHCP/MAC/puerto para confirmar identidad del equipo. En la cámara: inventario, versión de firmware, cuenta administrativa, conexiones externas y registros disponibles. En consola: autenticaciones y acciones a esa hora. Contener el acceso IoT -> gestión mediante cambio autorizado, sin asumir que el dispositivo está comprometido. Fortalecer ACL de mínimo privilegio, NAC y telemetría; verificar denegación con pruebas controladas.

---

<a id="solucion-13"></a>

## Caso 13 — IPv4 está aislado, IPv6 no

**Nivel:** Avanzado  
**Temas de origen:** Complementos · IPv6, NDP/RA, RA Guard; 02 · segmentación

### Situación

Una red de invitados tiene bloqueo IPv4 hacia administración. Un investigador autorizado observa que puede alcanzar por IPv6 el servidor de gestión.

### Evidencia

```text
ACL IPv4: 192.0.2.0/24 -> 10.0.30.0/24 DENY
Cliente invitado: 2001:db8:20::44/64
Servidor gestión: 2001:db8:30::10/64
Firewall IPv6: política por defecto ALLOW
Router advertisements: activos
```

### Consignas originales

1. Explicá la causa, separando direccionamiento y política.
2. ¿Qué funciones cumplen NDP, RA y SLAAC?
3. Diseñá una corrección y una verificación de doble pila.

### Resolución explicada

La segmentación no fue consistente entre familias: **el filtrado IPv4 no protege automáticamente IPv6**. RA anuncia información de red; SLAAC puede permitir al host crear su dirección; NDP resuelve vecinos y detecta routers, entre otras funciones. Ninguno sustituye un firewall IPv6. La medida es establecer reglas **equivalentes de mínimo privilegio** en IPv6, segmentación L3 coherente y RA Guard donde corresponda para reducir anuncios falsos en puertos no confiables. Probar acceso permitido y denegado tanto por IPv4 como IPv6, incluyendo DNS con registros AAAA, y revisar logs de firewall IPv6. No conviene deshabilitar IPv6 de manera indiscriminada como sustituto de una política correcta.

---

<a id="solucion-14"></a>

## Caso 14 — La VPN conecta, la aplicación no responde

**Nivel:** Intermedio  
**Temas de origen:** Complementos · VPN, rutas, split tunneling; 01 · DNS, TLS

### Situación

Un empleado inicia una VPN y recibe IP privada. Puede resolver el nombre de la aplicación, pero la conexión HTTPS falla. La aplicación funciona desde la oficina.

### Evidencia

```text
VPN asignada: 10.70.10.25/24
DNS app.interna.test -> 10.30.5.8
Ruta en cliente: 10.70.10.0/24 por tun0
                  0.0.0.0/0 por Wi-Fi doméstico
Firewall central: 10.70.10.0/24 -> 10.30.5.8:443 DENY
```

### Consignas originales

1. Separá autenticación VPN, resolución DNS, enrutamiento y autorización de red.
2. Señalá los dos controles que parecen faltar.
3. Proponé corrección y prueba sin abrir toda la red.

### Resolución explicada

La VPN autentica/establece túnel y asigna IP: **eso no garantiza acceso a todas las subredes**. DNS resuelve correctamente la IP. El cliente no muestra ruta específica a `10.30.5.8` por el túnel, así que con split tunneling podría enviar tráfico por la salida doméstica; además, la política del firewall central **deniega explícitamente** origen VPN -> aplicación. Son dos problemas potenciales independientes. Infraestructura debe publicar rutas específicas por VPN y autorizar únicamente el segmento/identidad correspondiente a TCP/443, idealmente con controles de aplicación. Verificar ruta efectiva (`ip route get` / `route print`), conectividad de puerto y logs del firewall, luego TLS/certificado y autenticación de app. No habilitar acceso indiscriminado a `10.30.0.0/16`.

---

<a id="solucion-15"></a>

## Caso 15 — El switch parece caído, pero falla SNMP

**Nivel:** Intermedio  
**Temas de origen:** 01 · SNMP; Complementos · telemetría

### Situación

El monitoreo declara 14 switches offline, pero el personal informa que los usuarios navegan. Todos los dispositivos respondían ayer.

### Evidencia

```text
Ping equipos: OK (14/14)
SSH administración: OK (2 equipos muestreados)
Monitor: SNMP timeout
Cambios de ayer: SNMPv2c retirado, SNMPv3 habilitado
Monitor: community public, UDP/161
```

### Consignas originales

1. ¿Qué significa “offline” en este monitor?
2. Contrastá SNMPv2c y SNMPv3.
3. Proponé la corrección con cuidado de credenciales y continuidad.

### Resolución explicada

“Offline” significa que **la sonda SNMP no obtiene respuesta**, no que los switches estén apagados. Ping y SSH respaldan que hay conectividad y gestión disponibles en la muestra. La migración a SNMPv3 sin actualizar la consola explicaría el fallo. SNMPv2c usa community strings sin seguridad criptográfica robusta; SNMPv3 admite autenticación y privacidad (`authPriv`) cuando está bien configurado. Configurar usuario y parámetros SNMPv3 en monitor mediante secretos protegidos, restringir origen a servidores de gestión, comprobar UDP/161, OID y permisos de vistas; validar contra un equipo piloto y extender. Mantener alertas de disponibilidad desde otras fuentes para distinguir fallas de telemetría de fallas de servicio.

---

<a id="solucion-16"></a>

## Caso 16 — Alerta DDoS o pico legítimo

**Nivel:** Avanzado  
**Temas de origen:** Complementos · DDoS, NetFlow/IPFIX, NDR; 01 · HTTP

### Situación

El portal de inscripción escolar recibe un pico de conexiones a las 09:00; alguien propone bloquear inmediatamente todas las IP de un proveedor móvil.

### Evidencia

```text
08:50  req/min=280    HTTP 5xx=0,5%   p95=220 ms
09:05  req/min=9200   HTTP 5xx=1,1%   p95=680 ms
09:10  req/min=9800   HTTP 5xx=0,8%   p95=640 ms
Evento: apertura oficial de inscripciones 09:00
CDN: hit ratio 91%, tráfico principalmente GET /inscripcion
```

### Consignas originales

1. ¿Es suficiente para clasificar DDoS?
2. Qué datos faltan para confirmar abuso o saturación?
3. Definí medidas proporcionadas y efecto esperado.

### Resolución explicada

El incremento coincide con una apertura prevista y la tasa de errores sigue relativamente baja. No es suficiente para afirmar DDoS. Revisaría logs de aplicación y WAF, latencia de backend y base de datos, distribución por IP/ASN, sesiones válidas, tasa de respuestas 429/403, captchas si existen, ancho de banda y estado de CDN. Bloquear un operador móvil puede perjudicar a usuarios legítimos detrás de CGNAT. La decisión provisional es **pico legítimo con degradación moderada**, sujeto a verificación; habilitar escalado y caché ajustada, límites por comportamiento en vez de IP compartida y monitoreo reforzado. Escalar a mitigación DDoS si aparecen señales de ataque y caída de disponibilidad.

---

<a id="solucion-17"></a>

## Caso 17 — Rutas inestables tras mantenimiento

**Nivel:** Avanzado  
**Temas de origen:** 01 · RIP/OSPF/BGP; Complementos · seguridad del enrutamiento

### Situación

Una sucursal dejó de acceder a la sede después de incorporar un router. Los hosts mantienen sus direcciones IP y DNS. El equipo de red detecta cambios de ruta.

### Evidencia

```text
Destino 10.80.0.0/16
09:55 next hop 10.1.1.1  (principal)
10:01 next hop 10.1.1.9  (nuevo router)
10:03 next hop 10.1.1.1
10:04 next hop 10.1.1.9
Nuevo vecino OSPF autorizado? pendiente de revisión
```

### Consignas originales

1. ¿Por qué no alcanza con diagnosticar DNS?
2. Definí hipótesis de control-plane y datos a reunir.
3. Planteá contención del cambio, validaciones y prevención.

### Resolución explicada

Los cambios sucesivos de next hop son un indicio de **inestabilidad de enrutamiento**, aunque no explican por sí solos la causa. DNS puede resolver perfectamente mientras fallan las rutas. Revisar vecinos/adyacencias OSPF, métricas/costos, interfaces, logs de flapping, rutas anunciadas, filtros, autenticación entre vecinos y cronología del mantenimiento. Comparar estado anterior/posterior y configurar enrutamiento solo según diseño aprobado. Bajo gestión de cambios, retirar o corregir el anuncio del equipo nuevo si se confirma que origina la oscilación; luego comprobar estabilidad de ruta, accesos entre sedes y tiempos de convergencia. Prevención: control de vecinos permitidos, autenticación donde proceda, filtrado, revisión de cambios y monitoreo de cambios de tabla de rutas.

---

<a id="solucion-18"></a>

## Caso 18 — Un script de ofuscación oculta un error de acceso

**Nivel:** Intermedio  
**Temas de origen:** 01 · ofuscación, SDK, stored procedures, OWASP

### Situación

Una aplicación móvil ofusca nombres de funciones y cifra cadenas. El equipo afirma que ya no es posible descubrir su API. Un auditor autorizado detecta que la API acepta `role=admin` enviado por la app.

### Evidencia

```http
POST /api/reportes/exportar
Authorization: Bearer TOKEN_USUARIO
Content-Type: application/json

{"tipo":"ventas","role":"admin"}

HTTP/1.1 200 OK
{"url":"/descargas/reporte-global.csv"}
```

### Consignas originales

1. ¿Qué protege y qué no protege la ofuscación?
2. Identificá la vulnerabilidad real.
3. Proponé rediseño, pruebas y criterio de registro de logs.

### Resolución explicada

La ofuscación puede dificultar el análisis del cliente, pero **no establece autorización** ni vuelve secreta una API accesible por red. El problema real es que el backend confía en un `role` controlado por el solicitante y permite exportación privilegiada. Debe derivar rol y permisos de una identidad validada del lado servidor, verificar autorización por acción y recurso, limitar ámbito de datos y responder 403 a quien carezca de permiso. El SDK no debe almacenar secretos de largo plazo en el cliente ni suponer que oscurecer endpoints equivale a control de acceso. Validar con usuarios de diferentes roles, accesos directos a API sin app, y pruebas de permisos cruzados; registrar actor, petición, decisión y volumen sin incluir tokens completos ni datos personales del reporte. La ofuscación es defensa adicional, nunca sustituto.

---

<a id="solucion-19"></a>

## Caso 19 — El backup cambió y los relojes también

**Nivel:** Avanzado  
**Temas de origen:** 01 · NTP, hashes, backups; 02 · alta disponibilidad

### Situación

Una copia nocturna tiene hash distinto del archivo que se esperaba guardar. Además, la fecha del respaldo parece anterior al inicio del proceso. Un operador atribuye todo a malware.

### Evidencia

```text
Servidor DB hora local: 01:15:00 -03:00
Servidor backup hora UTC: 04:13:25 +00:00
Inicio export: 04:14:10 UTC
Hash export original: SHA-256 AAA...111
Hash archivo destino: SHA-256 BBB...222
Transfer log: 18.3 GB enviados / 17.1 GB recibidos
```

### Consignas originales

1. Normalizá las horas y explicá si hay discrepancia temporal real.
2. ¿Qué demuestra el hash distinto?
3. Relacioná tamaño transferido y recibido con hipótesis posibles.
4. Definí plan de investigación y recuperación.

### Resolución explicada

`01:15 -03:00` corresponde a **04:15 UTC**. El reloj de backup marca 04:13:25 UTC; hay ~1 min 35 s de diferencia entre relojes observados, aunque las mediciones no se tomaron necesariamente de forma simultánea. No conviene reconstruir la secuencia sin sincronización y timestamps precisos. Los hashes distintos indican que los contenidos **no coinciden** con fuerza criptográfica, pero no señalan por sí solos el motivo. Las cantidades diferentes enviadas/recibidas pueden deberse a compresión/cifrado/overhead o a truncamiento según cómo mida el sistema; se requiere documentación y logs de la herramienta. Investigar job completo, errores de escritura, estado de almacenamiento, política de NTP y metadatos; conservar archivos, logs y hashes de forma segura. Validar mediante restauración aislada y pruebas de consistencia de DB; si falla, volver a una copia anterior confiable según RPO. No atribuir malware sin otras evidencias.

---

<a id="solucion-20"></a>

## Caso 20 — Informe final: fallo de autenticación y pérdida de visibilidad

**Nivel:** Avanzado  
**Temas de origen:** 01+02+Complementos · SOC integrador, certificados, NAC, telemetría

### Situación

Una planta pierde Wi-Fi corporativo a las 08:10. A la vez el SIEM deja de recibir Syslog de dos switches. El NOC informa que la red de invitados sigue activa. Se debe redactar una conclusión ejecutiva y definir prioridades.

### Evidencia

```text
08:09 Cert RADIUS vence a las 08:00 UTC
08:10 AP1-AP8: EAP failure (TLS certificate expired)
08:11 switch SW1, SW2: Syslog exporter config changed
08:12 SIEM: no events from SW1/SW2
08:13 SSID Invitados (PSK): OK
08:16 Syslog collector: puerto 6514/TCP disponible
Registro de cambios: renovación RADIUS programada, export de syslog NO programado
```

### Consignas originales

1. Separá hechos, hipótesis e incertidumbres.
2. Priorizá recuperación de acceso y pérdida de telemetría.
3. Indicá fuentes y controles para investigar el cambio Syslog.
4. Redactá un resumen ejecutivo de hasta 110 palabras y tres acciones preventivas.

### Resolución explicada

**Hechos:** AP corporativos fallan por error TLS de certificado vencido; la red de invitados basada en PSK funciona; hay cambio no programado en exportación Syslog de dos switches y el colector está disponible. **Hipótesis:** falla de renovación de certificado como causa del corte corporativo; cambio de configuración como causa de pérdida de logs. No se puede concluir sabotaje ni compromiso sin revisar actor, origen y contexto del cambio. **Prioridad:** restaurar autenticación corporativa mediante renovación controlada del certificado y verificación de cadena/SAN/perfiles; en paralelo, escalar la pérdida de visibilidad y restaurar Syslog seguro tras conservar configuraciones y auditoría. Revisar AAA/TACACS/RADIUS de administración, diferencias de configuración, inventario y tickets.

**Resumen ejecutivo modelo:** “Desde las 08:10 se observa interrupción del Wi-Fi corporativo por rechazo TLS asociado a vencimiento del certificado RADIUS. La WLAN de invitados continúa operativa. En paralelo, dos switches dejaron de enviar Syslog después de un cambio no registrado. No hay evidencia suficiente para vincular ambos eventos ni para atribuirlos a una acción maliciosa. Se prioriza recuperar la autenticación y restablecer la telemetría, preservando auditorías y configuraciones para identificar la causa del cambio”. **Prevención:** alertas de vencimiento y renovación ensayada; control de cambios de configuración con revisión y rollback; alertas de ausencia de logs y prueba periódica de recepción.

---

## Cómo reconocer una buena respuesta Blue Team

No confundas la capacidad técnica de una herramienta con un diagnóstico confirmado. Un `200` HTTP no implica que el usuario estaba autorizado; un hash coincidente no prueba el origen de un archivo; una IP compartida no identifica a una persona; y un switch sin métricas SNMP no está necesariamente desconectado.

Las mejores resoluciones separan **hechos, hipótesis, evidencia faltante, acción autorizada y comprobación de recuperación**. Si un cambio corrige un síntoma pero deja abierta una política demasiado permisiva, el problema de fondo sigue existiendo.

### Referencias para profundizar

Volvé a los apartados de los tres README originales según los temas indicados en cada caso. Para confirmar sintaxis específica de fabricantes o productos, consultá la documentación de la versión instalada; los ejercicios buscan desarrollar criterio y no reproducir una topología particular.
