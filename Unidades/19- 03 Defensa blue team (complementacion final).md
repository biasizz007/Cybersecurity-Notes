# Defensa de Red — Complementos para las unidades 01 y 02

> **Guía de ampliación para Blue Team, SOC y administración defensiva.**  
> Diciembre de 2026 · Documento independiente preparado para copiar sus capítulos dentro de los dos README originales.

Las unidades 01 y 02 explican el funcionamiento de los servicios, los controles de aplicaciones, la segmentación, el acceso inalámbrico y la disponibilidad. Este documento se concentra en algo distinto: **cómo proteger, operar, probar y observar una red una vez que esos componentes ya existen**.

Los ejemplos usan direcciones reservadas para documentación (`192.0.2.0/24`, `198.51.100.0/24` y `203.0.113.0/24`) o redes privadas de laboratorio. No representan un despliegue real y nunca deben aplicarse automáticamente a producción. Los fragmentos de configuración muestran principios y requieren adaptación a fabricante, versión y política interna.

## Índice y dónde copiar cada sección

| Capítulo de este complemento | Ubicación recomendada | Razón |
|---|---|---|
| 1. Políticas de firewall y ACL | **Defensa de Red 02**, después de VLAN y DMZ | Hace cumplir las fronteras entre segmentos. |
| 2. IDS, IPS, NDR y visibilidad | **Defensa de Red 02**, después de gestión de amenazas LAN | Permite detectar actividad aun cuando las reglas de acceso no bastan. |
| 3. VPN y acceso remoto | **Defensa de Red 02**, después de Zero Trust | Conecta usuarios y sedes sin asumir que un túnel da confianza automática. |
| 4. IPv6 y doble pila | **Defensa de Red 01**, después de NDP/RA | Completa la operación de los protocolos modernos. |
| 5. DNS seguro, TLS y PKI | **Defensa de Red 01**, después de DNS/HTTP/TLS | Añade confianza criptográfica y control del ciclo de certificados. |
| 6. NAC y postura de dispositivos | **Defensa de Red 02**, después de 802.1X y EAP | Conecta identidad, salud del equipo y permisos de red. |
| 7. Inventario, vulnerabilidades y configuraciones | **Defensa de Red 01**, después de gestión de amenazas | Pasa de una arquitectura ideal a un entorno que cambia. |
| 8. Telemetría y diagnóstico de red | **Defensa de Red 01**, antes de los informes Blue Team | Enseña qué puede probar cada fuente. |
| 9. DDoS, capacidad y degradación | **Defensa de Red 02**, antes de alta disponibilidad | Distingue ataque, saturación y fallas de diseño. |
| 10. Resiliencia, continuidad y pruebas | **Defensa de Red 02**, después de los cinco nueves | Demuestra que la redundancia funciona. |
| 11. Gestión de cambios y automatización | **Defensa de Red 01**, antes del trabajo diario | Conecta seguridad con operación sostenible. |
| 12. Cuatro investigaciones integradoras | **Defensa de Red 02**, después de informes | Reúne controles técnicos, decisiones y comunicación. |
| 13. Protección de capa 2 | **Defensa de Red 02**, después de VLAN y Spanning Tree | Reduce suplantaciones y alteraciones en la LAN. |
| 14. Seguridad del enrutamiento | **Defensa de Red 01**, después de OSPF/BGP | Protege rutas, sesiones y anuncios. |
| 15. Matriz final de controles y mapas | En cualquiera de las dos, como cierre | Sirve de referencia rápida. |

> **Criterio de redacción:** estos capítulos evitan repetir definiciones extensas de DHCP, DNS, FTP, WPA, VLAN y autenticación. Cuando uno de esos servicios aparece, lo usamos para explicar una decisión nueva.

---

# 1. Políticas de firewall, ACL y control del tráfico

**Para incorporar en Defensa de Red 02**, a continuación del diseño de VLAN/DMZ.

Una VLAN separa dominios de difusión de capa 2. Pero, si un router o switch de capa 3 comunica dos VLAN sin restricciones, la separación puede quedar reducida a una cuestión organizativa. Para que se convierta en un control de seguridad, hace falta definir **qué tráfico se permite cruzar, quién puede iniciarlo y dónde se registra la decisión**.

## Cómo trabaja un firewall

Un firewall evalúa paquetes o sesiones contra una política. Dependiendo de su tipo y configuración, puede considerar IP de origen y destino, protocolo, puerto, estado de conexión, aplicación, identidad y otros atributos. No todos los equipos tienen la misma visibilidad: un filtro de capa 3 no puede interpretar por sí solo el contenido cifrado de una sesión HTTPS.

```mermaid
flowchart TD
    A[Paquete o flujo llega al control] --> B{Existe una sesión establecida válida?}
    B -->|Sí| C[Aplicar política de estado y controles asociados]
    B -->|No| D[Identificar zona, origen, destino, puerto y servicio]
    D --> E{Hay una regla que lo permite?}
    E -->|Sí| F[Permitir y registrar según criticidad]
    E -->|No| G[Bloquear y generar evidencia útil]
    C --> H[Continuar seguimiento y expiración de la sesión]
    F --> H
```

La política se diseña alrededor de **flujos de negocio**, no de la necesidad de “abrir todo para que ande”. Una aplicación puede precisar HTTPS desde usuarios a un proxy, pero no acceso directo desde usuarios a la base de datos. La API puede necesitar conexión a la base de datos, pero no el servidor web público.

## Tipos y diferencias

| Control | Qué decide | Qué ventaja ofrece | Límite importante |
|---|---|---|---|
| ACL de switch/router | IP, protocolo, puerto; a veces otros campos | Rápida, cerca del tráfico, útil entre segmentos | Puede no ser stateful ni conocer identidades |
| Firewall stateful | Sesiones y estados de conexión | Reduce reglas de retorno manuales | El estado no significa que la aplicación sea legítima |
| NGFW | Aplicaciones, inspección y otros atributos | Más contexto y políticas granulares | Depende del descifrado, firmas y calidad de configuración |
| WAF | Solicitudes HTTP a una aplicación | Puede filtrar patrones de ataques web | No reemplaza la autorización correcta en la aplicación |
| Firewall de host | Tráfico entrante/saliente de un equipo | Reduce movimiento lateral incluso dentro de una VLAN | Debe mantenerse y monitorearse en cada host |
| Security Group / ACL cloud | Tráfico de recursos virtuales | Control cercano a cargas en la nube | Semántica y estado cambian según plataforma |

## Ejemplo resuelto: tres segmentos y una aplicación

Supongamos que la organización tiene estas redes:

- VLAN 10, usuarios: `10.20.10.0/24`.
- VLAN 20, aplicación: `10.20.20.0/24`.
- VLAN 30, base de datos: `10.20.30.0/24`.
- VLAN 90, administración: `10.20.90.0/24`.

La app publica `10.20.20.10:443`; la base escucha en `10.20.30.20:5432`. La política mínima podría ser:

| Origen | Destino | Servicio | Acción | Por qué |
|---|---|---|---|---|
| Usuarios | Aplicación | TCP/443 | Permitir | Consumo de la app |
| Usuarios | Base de datos | TCP/5432 | Denegar | El usuario no debe conectarse a la base |
| Aplicación `10.20.20.10` | Base `10.20.30.20` | TCP/5432 | Permitir | Dependencia explícita |
| VLAN de administración, por bastión | Equipos autorizados | SSH/HTTPS administrativo | Permitir restringido | Operación controlada |
| Cualquier otra comunicación entre zonas | Según política | No definida | Denegar | Modelo de mínimo privilegio |

**Conclusión:** el acceso normal a la aplicación sigue funcionando, pero un equipo de usuario que intenta consultar directamente la base debería ser bloqueado. El registro de bloqueo es un dato útil para el SOC; no prueba por sí solo intención maliciosa.

## Ejemplo orientativo de filtrado con nftables

El siguiente ejemplo es **solo ilustrativo** y no debe ejecutarse en una máquina remota sin acceso de consola y un plan de recuperación. Una política de denegación mal aplicada puede cortar la conectividad administrativa.

```nft
# Fragmento de política de ejemplo, NO configuración completa.
# Ajustar interfaces, direcciones, política existente y reglas de retorno.
table inet filtro_ejemplo {
  chain forward {
    type filter hook forward priority 0; policy drop;
    ct state established,related accept
    ip saddr 10.20.10.0/24 ip daddr 10.20.20.10 tcp dport 443 accept
    ip saddr 10.20.20.10 ip daddr 10.20.30.20 tcp dport 5432 accept
    # Registrar con límites y política de privacidad antes de bloquear.
    limit rate 5/second log prefix "POLICY_DENY "
  }
}
```

No hay que copiarlo a producción: faltan reglas específicas de infraestructura, IPv6, monitoreo, control y continuidad. Su valor es mostrar la relación entre **una política explícita y su implementación**.

## Cómo verificar sin confundir un resultado

1. Desde la red de usuarios, comprobar que el portal responde en 443.
2. Desde esa misma red, comprobar que el puerto de la base está bloqueado.
3. Desde la aplicación, comprobar que su dependencia autorizada sí funciona.
4. Revisar que el log del firewall registre la regla esperada y el origen correcto.
5. Repetir desde una conexión IPv6, si existe: las políticas de IPv4 no protegen automáticamente el tráfico IPv6.
6. Revisar si hay NAT, rutas alternativas, VPN o un firewall del host que expliquen el resultado.

`Test-NetConnection`, `curl` o una conexión TCP controlada pueden ayudar, pero **un puerto que no responde no demuestra por sí solo que una ACL lo bloqueó**: podría estar caído el servicio o existir una falla de ruta.

### Recomendación de operación

Al modificar un firewall, registrar solicitud, dueño del servicio, propósito, vencimiento de excepción, prueba esperada y plan de reversión. Una excepción “temporal” sin fecha de revisión suele convertirse en un permiso permanente y difícil de justificar.

---

# 2. IDS, IPS, NDR y detección dentro de la red

**Para incorporar en Defensa de Red 02**, después de la gestión de amenazas de la LAN.

Una política de red puede funcionar y, aun así, permitir una comunicación peligrosa que se parece a tráfico legítimo. Para esos casos hacen falta sensores y análisis de comportamiento.

## Tres maneras distintas de mirar el tráfico

- **IDS (Intrusion Detection System):** analiza y alerta. Su objetivo principal es observar patrones compatibles con actividad sospechosa.
- **IPS (Intrusion Prevention System):** inspecciona y puede bloquear. Es útil cuando la confianza en la detección y la tolerancia a falsos positivos justifican una acción en línea.
- **NDR (Network Detection and Response):** utiliza telemetría de red, contexto y analítica para investigar comportamientos y apoyar respuestas. No es un protocolo único ni una garantía de cobertura total.

```mermaid
flowchart LR
    A[Equipos y servicios] --> B[Switch / TAP / SPAN / exportador de flujos]
    B --> C[Sensor IDS o NDR]
    B --> D[Firewall IPS en línea]
    C --> E[Alertas, metadatos, DNS, conexiones]
    D --> F[Permitir, alertar o bloquear según política]
    E --> G[SIEM y analista SOC]
    F --> G
```

| Tecnología | ¿Bloquea en el camino? | Qué puede analizar | Riesgo operativo |
|---|---|---|---|
| IDS pasivo | Normalmente no | Paquetes o metadatos que recibe | Punto ciego por mala ubicación del sensor |
| IPS en línea | Sí, según política | Tráfico que realmente atraviesa el dispositivo | Corte de servicio por falsa detección o falla del sensor |
| NDR | Depende de integraciones | Flujos, patrones, conexiones, identidades cuando están disponibles | Sobreinterpretar anomalías estadísticas |
| SIEM | Normalmente no por sí solo | Logs reunidos de múltiples fuentes | Correlaciones erróneas si faltan campos o tiempo fiable |
| EDR | Puede actuar sobre endpoint | Procesos, archivos, red y acciones en el host | No cubre dispositivos sin agente |

## Sensor bien ubicado contra sensor “ciego”

Imaginemos un IDS instalado únicamente sobre el enlace a Internet. Puede detectar conexiones de una workstation hacia un dominio sospechoso. Pero si esa misma workstation intenta acceder a un servidor interno por otra VLAN y el tráfico no pasa por el enlace observado, el IDS no va a ver esa actividad.

La consecuencia no es que “el IDS falló”; **la arquitectura de recolección no cubría ese trayecto**. Por eso se diseña primero una matriz de flujos importantes y recién después se decide dónde colocar sensores.

## Caso resuelto: posible beaconing

Un exportador IPFIX muestra un equipo `10.20.10.18` que abre conexiones cada cinco minutos a `198.51.100.22:443` durante seis horas. La periodicidad es llamativa, pero una aplicación de monitoreo también podría trabajar así.

- El firewall confirma las conexiones.
- DNS muestra un dominio de actualizaciones corporativas.
- El inventario del endpoint indica un agente autorizado.
- La ejecución del proceso coincide con la ventana de actualizaciones.

**Resultado:** el patrón no confirma C2. Se documenta como actividad esperada y, si hace falta, se ajusta la detección usando más contexto que la periodicidad. Si el destino o el proceso no coincidieran con el software instalado, la evaluación sería diferente.

## Qué registrar en una alerta de red

Un registro útil debería conservar, según disponibilidad: origen/destino, puertos, protocolo, timestamp con zona horaria, identificador del sensor, regla o firma, severidad, acción efectuada, bytes, duración y contexto del activo. La ausencia de uno de esos campos se documenta; no se rellena con suposiciones.

### Nota de criterio profesional

Antes de poner un IPS a bloquear automáticamente, probarlo en modo detección, medir falsos positivos, evaluar impacto en aplicaciones sensibles y preparar recuperación. No todas las reglas merecen la misma respuesta automática.

---

# 3. VPN, túneles y acceso remoto seguro

**Para incorporar en Defensa de Red 02**, detrás de Zero Trust.

Una VPN establece un canal entre dos extremos a través de una red que no controlamos completamente. Puede proteger confidencialidad e integridad del tráfico del túnel, pero **no verifica por sí sola si el usuario está autorizado a consultar cada recurso interno**.

## Diferencias entre tecnologías

| Tecnología | Uso habitual | Fundamento técnico | Control a verificar |
|---|---|---|---|
| IPsec/IKEv2 | Sedes y acceso remoto | Seguridad a nivel IP y negociación IKE | Algoritmos, autenticación, rutas y selector de tráfico |
| WireGuard | Túneles simples entre pares | Criptografía moderna con claves por peer | Gestión de claves, `AllowedIPs`, rutas, revocación |
| TLS VPN | Acceso remoto de aplicaciones o redes | Canal basado en TLS, según producto | MFA, identidad, perfil de dispositivo, exposición |
| ZTNA | Acceso granular a aplicaciones | Evaluación por identidad, dispositivo y política | Qué recursos exactos habilita, postura y caducidad |
| Bastión / jump host | Administración remota | Punto controlado para sesiones administrativas | MFA, grabación según política, privilegios y auditoría |

La arquitectura IPsec se define en **RFC 4301**. No se debe confundir IPsec (arquitectura y protección del tráfico) con IKEv2 (negociación de asociaciones de seguridad).

## Flujo conceptual de una VPN de acceso remoto

```mermaid
sequenceDiagram
    participant U as Usuario remoto
    participant G as Gateway VPN
    participant I as Identidad y MFA
    participant P as Política y postura
    participant A as Aplicación interna
    U->>G: Solicita conexión
    G->>I: Solicita autenticación
    I-->>G: Identidad verificada o rechazada
    G->>P: Consulta autorización y estado del equipo
    P-->>G: Política aplicable
    G-->>U: Establece túnel con alcance permitido
    U->>A: Solicita acceso al recurso
    A-->>U: Autoriza o rechaza según controles de aplicación
```

El túnel puede estar activo y la aplicación rechazar el acceso. Eso **no es una contradicción**, porque autenticación del túnel y autorización sobre el recurso son decisiones distintas.

## Split tunneling: una decisión de seguridad y operación

En **túnel completo**, gran parte o todo el tráfico definido por la política pasa por la infraestructura corporativa. En **split tunneling**, determinadas rutas viajan directamente a Internet y otras por la VPN. Ninguna opción es universalmente correcta: la decisión depende de inspección, privacidad, capacidad, SaaS, latencia y riesgos.

Un ejemplo: si una videollamada pasa innecesariamente por la VPN central, puede aumentar latencia y consumir ancho de banda. Pero si el tráfico hacia una herramienta corporativa sensible sale directamente sin controles, podrían perderse registros o políticas. Lo importante es documentar qué rutas se desvían y dónde se aplican los controles.

## Caso resuelto: usuario conectado, aplicación inaccesible

- El cliente informa “VPN conectada”.
- El servicio de identidad muestra MFA exitoso.
- El cliente recibió una ruta hacia `10.20.40.0/24`.
- El firewall registra denegación hacia `10.20.40.15:8443` por política de grupo.

**Diagnóstico:** el canal remoto funciona y el usuario se autenticó; el problema está en la autorización de tráfico hacia ese servicio, no necesariamente en la VPN. La corrección no consiste en abrir toda la subred, sino revisar pertenencia al grupo, necesidad de negocio y regla específica.

### Implementación profesional

Documentar: identidad, MFA resistente al phishing cuando corresponda, estado del equipo, rotación de claves/certificados, procedimiento de revocación, rutas anunciadas, DNS interno, registros, política de desconexión, responsable del servicio y prueba de contingencia.

---

# 4. IPv6 y seguridad de redes de doble pila

**Para incorporar en Defensa de Red 01**, después del apartado NDP/RA.

IPv6 no es simplemente “IPv4 con direcciones más largas”. Cambia el descubrimiento de vecinos y routers, la configuración de direcciones y ciertas prácticas operativas. Una organización puede proteger muy bien IPv4 mientras deja tráfico IPv6 sin las mismas restricciones.

## Lo esencial del funcionamiento

En una LAN IPv6, un host puede recibir un **Router Advertisement (RA)** para conocer prefijos y parámetros de red. Puede construir direcciones mediante **SLAAC** y obtener información adicional mediante DHCPv6, dependiendo de las políticas y los anuncios. **Neighbor Discovery (NDP)** cumple funciones que en IPv4 se asociaban, en parte, a ARP.

```mermaid
flowchart TD
    A[Equipo se conecta a la LAN] --> B[Dirección link-local IPv6]
    B --> C[Recibe o solicita Router Advertisement]
    C --> D{Qué indica la red?}
    D -->|SLAAC| E[Configura dirección según prefijo]
    D -->|DHCPv6 u opciones complementarias| F[Solicita parámetros previstos]
    E --> G[Neighbor Discovery y comprobación de vecinos]
    F --> G
    G --> H[Aplicar firewall, DNS y rutas IPv6]
```

| Control | Qué protege | Qué no garantiza |
|---|---|---|
| RA Guard | Filtra anuncios de router en puertos donde no deberían existir | No reemplaza evaluación de toda la infraestructura IPv6 |
| DHCPv6 Guard | Restringe anuncios/servidores DHCPv6 según plataforma | No controla todos los mecanismos de SLAAC |
| IPv6 ACL/firewall | Aplica restricciones a tráfico IPv6 | No queda configurado automáticamente por tener reglas IPv4 |
| NDP inspection / controles de vecino | Reduce ciertas suplantaciones en redes compatibles | Depende de equipo, topología y soporte |
| Monitoreo dual-stack | Detecta flujos y cambios IPv4 e IPv6 | Necesita exportadores, campos y alertas adecuados |

## Caso resuelto: segmentación que falla solo por IPv6

Una VLAN de invitados tiene bloqueado el acceso IPv4 a servidores internos. En la auditoría autorizada se observa que una notebook obtiene dirección IPv6 y alcanza una aplicación interna por una ruta IPv6 que no pasa por la ACL IPv4 prevista.

**Qué pasó:** la política se pensó para una sola pila. La mejora consiste en aplicar las mismas reglas de confianza, comprobar anuncios RA, inventariar prefijos y validar rutas en ambos protocolos.

No conviene “apagar IPv6 en todo” por reflejo: algunos servicios lo usan y una desactivación improvisada puede romper conectividad. Hay que conocer la arquitectura y corregir el control.

## Comandos de lectura útiles

```bash
# Linux: solo consulta
ip -6 address show
ip -6 route show
ip -6 neigh show

# DNS IPv6
getent ahostsv6 ejemplo.invalid
```

```powershell
# Windows: solo lectura
Get-NetIPAddress -AddressFamily IPv6
Get-NetRoute -AddressFamily IPv6
Get-NetNeighbor -AddressFamily IPv6
```

**Interpretación:** ver una dirección IPv6 no significa que exista conectividad global; una dirección `fe80::/10` es link-local y tiene un alcance distinto a una dirección global.

---

# 5. DNS seguro, TLS y gestión de certificados

**Para incorporar en Defensa de Red 01**, después de las secciones de DNS, HTTPS y TLS.

Resolver un nombre y confiar en el servicio que respondió son dos problemas distintos. Un cliente puede obtener la IP correcta y, aun así, recibir un certificado inválido. También puede establecer TLS correctamente con un dominio de phishing: el cifrado confirma ciertas propiedades del canal, no la honestidad del contenido.

## DNSSEC, DoT y DoH: no hacen lo mismo

| Mecanismo | Objetivo | Qué protege | Qué no cubre |
|---|---|---|---|
| DNSSEC | Autenticidad/origen e integridad de datos DNS firmados | Validación criptográfica de respuestas compatibles | Confidencialidad de las consultas DNS |
| DNS over TLS (DoT) | Transporte cifrado hacia un resolver | Consulta entre cliente y resolver en tránsito | No certifica por sí solo el origen de los datos autoritativos |
| DNS over HTTPS (DoH) | DNS sobre HTTPS | Privacidad del transporte hacia el resolver | Puede dificultar políticas corporativas sin gobernanza |
| DNS filtering | Aplicar una política de dominios | Bloqueo/alerta por categorías o reputación | No impide conexiones directas por IP o abuso de dominios permitidos |
| DNS logging | Registrar consultas/respuestas | Visibilidad de patrones y correlación | No necesariamente muestra toda la actividad del dispositivo |

La base de DNSSEC se encuentra en los RFC 4033, 4034 y 4035. Su propósito principal no es cifrar consultas.

## Qué ocurre cuando el navegador abre HTTPS

```mermaid
sequenceDiagram
    participant N as Navegador
    participant R as Resolver DNS
    participant S as Servidor HTTPS
    N->>R: Consulta A/AAAA
    R-->>N: Direcciones y resultado de validación según diseño
    N->>S: Inicia conexión TCP o QUIC
    N->>S: Handshake TLS y parámetros
    S-->>N: Certificado y prueba criptográfica
    N->>N: Verifica nombre, cadena, vigencia y política
    N->>S: Solicitud HTTP protegida
    S-->>N: Respuesta HTTP protegida
```

Los detalles cambian entre HTTPS sobre TCP/TLS y HTTP/3 sobre QUIC; no hay que asumir que todo HTTPS viaja por TCP/443. A diciembre de 2026 la revisión de TLS 1.3 está publicada como **RFC 9846**, que reemplaza RFC 8446.

## Certificados: una parte operativa que suele olvidarse

Un certificado tiene un nombre o conjunto de nombres, un período de validez, claves y una cadena de confianza. Además de verificarlo al instalarlo, hay que controlar:

- Quién lo solicitó y quién puede renovarlo.
- Dónde se almacena la clave privada y qué privilegios la protegen.
- Cuándo vence y con cuánto margen se renueva.
- Cómo se distribuye a balanceadores, proxies y servidores.
- Qué ocurre si se revoca, se filtra la clave o falla la renovación.
- Cómo se prueba el servicio desde el punto de vista del cliente real.

```bash
# Solo inspección de un servicio autorizado
openssl s_client -connect ejemplo.com:443 -servername ejemplo.com </dev/null
```

Este comando permite observar parte de la negociación y los certificados presentados, pero una inspección manual no reemplaza una validación completa del nombre, cadena y política del cliente.

## Caso resuelto: caída simultánea de tres aplicaciones

Tres portales dejan de ser accesibles después del mismo minuto. El SIEM muestra errores TLS, pero los servidores responden por red. Todos los portales usan un proxy TLS común y su certificado acaba de vencer.

**Conclusión:** no son tres fallas de aplicación independientes; existe una dependencia compartida. El equipo debe renovar mediante su procedimiento, verificar cadena y nombres y registrar por qué falló el aviso previo. Este caso se relaciona directamente con los puntos únicos de falla de la Unidad 02.

### Nota profesional

No desactivar la validación de certificados para “resolver” el problema. Esa salida hace que el cliente deje de comprobar con quién está hablando y puede esconder una falla mucho más grave.

---

# 6. NAC, postura del dispositivo y acceso a la red

**Para incorporar en Defensa de Red 02**, después de 802.1X, EAP y autenticación mutua.

**Network Access Control (NAC)** reúne mecanismos que deciden qué dispositivos pueden conectarse y con qué alcance. Una identidad válida no asegura que el dispositivo esté actualizado, administrado o protegido. Al mismo tiempo, un dispositivo sano puede estar siendo usado por una identidad sin permiso sobre un recurso.

## Los cuatro estados que importan

1. **Identidad:** ¿quién o qué es el dispositivo/usuario? Puede involucrar EAP-TLS, certificados y directorios.
2. **Postura:** ¿cumple requisitos como cifrado de disco, EDR, versión admitida y configuración? La comprobación depende de herramientas y privilegios disponibles.
3. **Autorización:** ¿en qué VLAN, rol, grupo o política debe quedar?
4. **Reevaluación:** ¿cambió la sesión, identidad, postura o nivel de riesgo?

```mermaid
flowchart TD
    A[Equipo se conecta a switch o AP] --> B[Autenticación 802.1X y EAP]
    B --> C{Identidad válida?}
    C -->|No| D[Rechazar o asignar acceso de registro según política]
    C -->|Sí| E[Verificar postura y clasificación]
    E --> F{Cumple controles?}
    F -->|Sí| G[Rol o segmento autorizado]
    F -->|No| H[Acceso limitado o remediación]
    G --> I[Monitoreo y reevaluación]
    H --> I
```

## Certificado, MAB y portal cautivo

| Mecanismo | Uso | Riesgo si se toma como confianza plena |
|---|---|---|
| 802.1X con EAP-TLS | Equipos y usuarios administrados | Credenciales o certificados mal gestionados siguen siendo un problema |
| MAB (MAC Authentication Bypass) | Dispositivos sin 802.1X, como ciertos IoT | La MAC puede falsificarse; no equivale a autenticación criptográfica |
| Portal cautivo | Invitados y acceso limitado | Aceptar términos no equivale a seguridad del endpoint |
| Segmentación dinámica | Asignar rol/red según identidad | Puede dejar privilegios excesivos si los grupos están mal diseñados |

## Ejemplo resuelto: una impresora que deja de funcionar

Una impresora antigua no soporta 802.1X. Después de activar NAC en el switch, cae su conectividad. El log muestra fallo de autenticación; no hay indicadores de malware.

La solución no consiste en desactivar 802.1X para todo el edificio. Puede registrarse el equipo, asignar un perfil IoT restringido y permitir únicamente los flujos estrictamente necesarios hacia su servidor de impresión. La excepción debe ser visible, inventariada y revisada.

### Recomendación

Antes de aplicar NAC masivamente, hacer una fase de descubrimiento: switches, teléfonos IP, cámaras, lectores, impresoras, sistemas industriales y dispositivos que no admiten autenticación moderna. Una regla correcta aplicada sin conocer los activos puede generar una interrupción importante.

---

# 7. Inventario, vulnerabilidades y configuración segura

**Para incorporar en Defensa de Red 01**, detrás de la gestión de amenazas.

Una red no se mantiene segura con una configuración inicial impecable si después cambian los equipos, aparecen servicios nuevos o queda un firmware vulnerable. La defensa necesita una **línea base viva**.

## Del inventario a la reducción del riesgo

```mermaid
flowchart LR
    A[Descubrir activos autorizados] --> B[Identificar dueño, función y criticidad]
    B --> C[Registrar versión y configuración base]
    C --> D[Detectar CVE, errores y cambios]
    D --> E[Priorizar por exposición e impacto]
    E --> F[Corregir o mitigar]
    F --> G[Verificar y actualizar inventario]
    G --> D
```

La información básica de un switch debería incluir: fabricante, modelo, serie o identificador interno, versión de sistema, fecha de soporte, ubicación, dueño, VLAN de administración, interfaz de gestión, fecha de último respaldo de configuración, responsables del cambio y restricciones para su acceso.

## Priorización real: no basta con ordenar CVSS

La severidad técnica importa, pero no es lo único. Un equipo accesible desde Internet con una vulnerabilidad explotada activamente puede ser más urgente que un equipo aislado con una puntuación técnica mayor. Conviene considerar:

- Evidencia de explotación conocida o activa.
- Exposición real del servicio vulnerable.
- Privilegios que permitiría obtener.
- Importancia del activo para el negocio.
- Controles compensatorios y facilidad de mitigación.
- Ventana disponible de cambio y riesgo de interrumpir el servicio.

El catálogo **CISA Known Exploited Vulnerabilities (KEV)** es una fuente útil para priorización, junto con los avisos de fabricantes. No reemplaza el análisis del entorno propio.

## Caso resuelto: firmware antiguo en un switch de acceso

El inventario identifica un switch con firmware fuera de soporte. No está expuesto a Internet, pero su interfaz administrativa es accesible desde una red de usuarios. No hay evidencia de compromiso.

**Prioridad:** restringir primero su administración al segmento autorizado, preservar la configuración y planificar actualización o reemplazo. No debe describirse como incidente confirmado por el solo hecho de estar desactualizado.

## Configuración base y desviaciones

Una configuración base (baseline) puede exigir SSH moderno, cuentas nominadas, MFA donde esté soportada la solución, SNMPv3, NTP confiable, syslog centralizado, servicios de gestión solo por red administrativa y desactivación de protocolos inseguros que no se necesiten.

La comparación entre la configuración aprobada y la real permite detectar **configuration drift**: cambios que se fueron acumulando por mantenimiento o urgencias y que ya no coinciden con la política.

### Recomendación profesional

Guardar respaldos de configuración de manera cifrada y con controles de acceso. Un archivo de configuración puede contener secretos, comunidades SNMP, claves o detalles internos muy sensibles.

---

# 8. NetFlow, IPFIX, PCAP, Zeek y telemetría

**Para incorporar en Defensa de Red 01**, antes de los informes Blue Team.

Una de las mejores preguntas que puede hacer un analista es: **¿qué fuente necesito para demostrar esto?**. Ninguna fuente sirve para todo.

## Comparación de fuentes

| Fuente | Qué suele mostrar | Qué no demuestra sola |
|---|---|---|
| Syslog de switch/firewall | Cambios, errores, decisiones, estado | Contenido completo de todas las conversaciones |
| NetFlow/IPFIX | Quién habló con quién, puertos, tiempos, volúmenes | Contenido de la aplicación o intención del usuario |
| PCAP | Paquetes observados en el punto de captura | Tráfico fuera de ese punto o datos cifrados sin claves |
| Zeek | Metadatos de protocolos y conexiones según sensores | Todo el contenido de cada sesión o seguridad del endpoint |
| DNS logs | Nombres consultados y respuestas registradas | Todas las conexiones efectivamente realizadas |
| EDR | Procesos, usuarios, archivos y red del host | Dispositivos sin agente y tráfico ajeno al host |
| RADIUS/NAC | Identidad y resultado de acceso de red | Qué hizo después el usuario dentro de cada app |
| Monitoreo SNMP | Estado y métricas de dispositivos | Identidad completa detrás de cada conexión |

El estándar **IPFIX (RFC 7011)** describe cómo exportar información de flujos; no debe confundirse con capturar cada paquete.

## Un ejemplo que aclara la diferencia

Se observa una transferencia de 2 GB desde `10.20.10.33` a un servidor externo de almacenamiento autorizado.

- IPFIX confirma volumen y destino.
- El proxy relaciona la petición con una cuenta corporativa.
- El EDR muestra qué proceso estableció la conexión.
- Los logs de la aplicación indican un job programado de copia.

**Resultado:** el volumen elevado no basta para llamar a esto exfiltración. Hay evidencia más compatible con un respaldo autorizado. Si el proceso o la cuenta no fueran esperados, se abriría otra línea de investigación.

## Ventana temporal, NAT y pérdida de datos

Al juntar fuentes hay que convertir horarios a una referencia común y conservar el valor original. Si existe NAT, una IP pública no identifica por sí sola a un equipo: puede ser necesario correlacionar puertos, timestamps y registros del traductor. Y si la captura es por muestreo, las ausencias de tráfico no equivalen a prueba de que nunca circuló.

### Preguntas operativas que sí agregan valor

- ¿Dónde estaba físicamente o lógicamente el sensor?
- ¿La ruta del tráfico realmente pasaba por él?
- ¿El exportador usa muestreo y con qué frecuencia?
- ¿La telemetría estaba llegando durante el incidente?
- ¿Los relojes estaban sincronizados?
- ¿Se puede atribuir el host a una identidad usando DHCP, NAC o VPN?

---

# 9. Protección contra DDoS y degradación de servicios

**Para incorporar en Defensa de Red 02**, antes de los cinco nueves.

Una caída no siempre es un ataque. Puede haber congestión, DNS defectuoso, falta de recursos, una falla del proveedor o una subida real del tráfico legítimo. El análisis debe distinguir **síntoma, causa y evidencia**.

## Diferentes formas de saturación

| Tipo | Recurso que puede agotarse | Evidencia útil | Defensa habitual |
|---|---|---|---|
| Volumétrico | Enlace o capacidad de red | Bps, PPS, distribución por origen | Proveedor, scrubbing, CDN, capacidad |
| Protocolo/estado | Tablas de conexión, recursos de red | SYN/estado, tasas, logs de gateway | Protección de red, límites y ajustes de estado |
| Aplicación | CPU, workers, DB, endpoints caros | RPS, latencia, rutas, sesiones, errores | Rate limiting, cache, WAF, escalado y optimización |
| Amplificación/reflexión | Tráfico provocado por terceros | Respuestas inesperadas, proporción y puertos | Filtrado anti-spoofing, cooperación con proveedor |

```mermaid
flowchart TD
    A[Usuarios reportan lentitud o caída] --> B[Medir disponibilidad real y alcance]
    B --> C{Hay saturación de enlace?}
    C -->|Sí| D[Comparar PPS, BPS y señales del proveedor]
    C -->|No| E[Revisar servidores, LB, DNS y aplicación]
    D --> F[Activar mitigación aprobada según contrato]
    E --> G[Separar carga legítima de error o abuso]
    F --> H[Validar continuidad y registrar evidencias]
    G --> H
```

## Caso resuelto: un portal lento sin DDoS

El portal tarda 20 segundos en responder. Los equipos de red muestran tráfico dentro de los niveles normales; el balanceador acepta conexiones sin pérdidas importantes. En cambio, la base de datos registra bloqueos por una consulta nueva desplegada esa mañana.

**Diagnóstico:** degradación de aplicación, no DDoS demostrado. La corrección se dirige al despliegue y al rendimiento de la consulta. Activar una mitigación anti-DDoS no resolvería el problema.

## Cuándo puede ayudar un proveedor

Si un enlace de Internet ya está saturado, bloquear tráfico en el firewall local puede llegar demasiado tarde: los paquetes consumieron capacidad antes de alcanzar la defensa. La mitigación upstream, CDN o un servicio de limpieza de tráfico pueden ser necesarios. Esto exige planes y contactos preparados antes de una emergencia.

### Nota de operación

Una mitigación no se evalúa solo por “bajó el tráfico”. También hay que verificar que los usuarios legítimos sigan accediendo, que no se bloqueen regiones o servicios críticos por error y que la restauración de reglas se documente.

---

# 10. Resiliencia, continuidad y pruebas de recuperación

**Para incorporar en Defensa de Red 02**, después de los capítulos de disponibilidad, N+1, RAID y energía.

Los cinco nueves describen un **objetivo de disponibilidad**, no una propiedad que se compra instalando dos servidores. Hay que medirla, acordar qué cuenta como indisponibilidad y comprobar todas las dependencias.

## Cuatro medidas que conviene distinguir

| Medida | Pregunta que responde | Ejemplo |
|---|---|---|
| Disponibilidad | ¿Qué proporción del tiempo estuvo utilizable el servicio? | 99,95 % de un período definido |
| RTO | ¿En cuánto tiempo debe restaurarse el servicio? | Recuperar en menos de 2 h |
| RPO | ¿Cuánta pérdida temporal de datos se tolera? | Máximo 15 min de transacciones |
| MTTR | ¿Cuánto se tarda en restaurar en promedio? | Promedio observado de incidentes, según definición operativa |

Un servicio puede volver rápido (RTO cumplido) y perder demasiados datos (RPO incumplido). También puede tener una alta disponibilidad mensual y aun así fallar en un momento crítico para el negocio.

## Redundancia aparente frente a redundancia real

```mermaid
flowchart LR
    A[Aplicación crítica] --> B[Balanceador A]
    A --> C[Balanceador B]
    B --> D[Switch A]
    C --> E[Switch B]
    D --> F{Dependencia compartida?}
    E --> F
    F -->|Sí: misma energía o almacenamiento| G[Punto único de falla]
    F -->|No: independencia verificada| H[Resiliencia mejorada]
```

El diseño se prueba retirando o simulando la pérdida de componentes en un ambiente controlado, siguiendo un plan de cambios aprobado. No es necesario provocar fallas en producción para “demostrar” disponibilidad.

## Ejemplo: RAID, réplica y backup no son sinónimos

- RAID puede tolerar determinados fallos de discos, según nivel y configuración.
- Replicación mantiene copias sincronizadas o casi sincronizadas, y también puede replicar borrados indebidos.
- Backup permite recuperar versiones o estados anteriores, si se conservó una copia válida y recuperable.
- Una copia inmutable o aislada puede reducir el riesgo de que un atacante la modifique, pero también debe probarse su restauración.

**Conclusión:** RAID 1 no evita que alguien elimine datos por error; los dos discos reflejarían ese borrado. Una réplica inmediata tampoco reemplaza un backup histórico.

## Qué probar en una restauración

1. Seleccionar un respaldo autorizado y documentar fecha, alcance y custodia.
2. Restaurar en un entorno aislado y seguro.
3. Verificar que aplicación y base de datos sean coherentes.
4. Comprobar que usuarios de prueba puedan leer los datos esperados.
5. Medir tiempo total y cantidad de información recuperada.
6. Registrar diferencias con RTO/RPO y ajustar el plan.

La prueba de recuperación genera evidencia útil; “el backup terminó OK” solo prueba que un proceso reportó éxito, no que los datos puedan restaurarse.

---

# 11. Gestión de cambios, automatización y trazabilidad

**Para incorporar en Defensa de Red 01**, antes de la operación diaria.

En redes, muchos incidentes nacen de decisiones legítimas mal coordinadas: un trunk modificado, una ruta anunciada de más, una regla de firewall de emergencia que queda abierta o un certificado que vence. Gestionar cambios no significa burocracia por sí misma; significa **hacerlos comprensibles, repetibles y reversibles**.

## Un cambio seguro tiene un antes, un durante y un después

```mermaid
flowchart TD
    A[Motivo y dueño del cambio] --> B[Configuración actual respaldada]
    B --> C[Análisis de impacto y dependencias]
    C --> D[Revisión y aprobación]
    D --> E[Prueba previa o simulación]
    E --> F[Aplicación en ventana acordada]
    F --> G{Se verificaron los resultados?}
    G -->|Sí| H[Registrar versión y cerrar]
    G -->|No| I[Reversión según plan]
    I --> J[Investigar causa y documentar]
```

## Versionado de configuraciones

Usar un repositorio privado con controles de acceso y revisión permite comparar versiones. Eso no significa subir credenciales o secretos al control de versiones. Lo recomendable es utilizar variables seguras, gestores de secretos y respaldos cifrados según la tecnología.

| Práctica | Beneficio | Qué cuidar |
|---|---|---|
| Backup antes del cambio | Recuperación de estado previo | Que el archivo sea restaurable y esté protegido |
| Revisión por pares | Detectar reglas excesivas o errores | Que quien revisa entienda el impacto |
| Pruebas de conectividad | Confirmar flujos permitidos | Probar también los flujos prohibidos |
| Ventana de mantenimiento | Reducir interrupciones | Tener contacto con el dueño del servicio |
| Rollback preparado | Limitar impacto | Que exista acceso fuera de banda si se pierde gestión |
| Telemetría posterior | Detectar efectos secundarios | Revisar errores, drops y uso de recursos |

## Caso resuelto: acceso intermitente después de un cambio OSPF

Durante una actualización se modifica el costo de una interfaz. El tráfico empieza a tomar una ruta de respaldo con menor capacidad. Los dispositivos permanecen activos, pero sube la latencia en una aplicación.

El diagnóstico se apoya en cambios de tabla de enrutamiento, métricas de enlace y hora de implementación. La solución validada es revertir el ajuste y revisar por qué la ruta alternativa no estaba dimensionada para esa carga.

**Lección:** alta disponibilidad no significa que cualquier ruta de respaldo soporte automáticamente el mismo volumen y calidad de servicio.

### Automatización: útil, pero con límites

Automatizar auditorías de configuración y comparación de políticas reduce errores manuales. La misma automatización puede causar un problema masivo si aplica una regla equivocada a cientos de switches. Usar canarios, simulación, límites de alcance, aprobación y posibilidad de reversión.

---

# 12. Investigaciones integradoras Blue Team

**Para incorporar en Defensa de Red 02**, después de los informes profesionales. Son escenarios **sintéticos** resueltos, no incidentes históricos ni experiencias laborales.

## Caso A — Una cámara IoT alcanza un servidor administrativo

**Situación.** Una cámara en VLAN 60 inicia conexiones TCP a `10.20.90.12:22`, servidor de administración. El firewall marca `DENY` y el sensor de red reporta intentos repetidos.

**Datos disponibles:**

| Hora UTC | Fuente | Evidencia |
|---|---|---|
| 11:02:10 | DHCP | La MAC de cámara obtuvo `10.20.60.44` |
| 11:04:01 | Firewall | `10.20.60.44 → 10.20.90.12:22 DENY` |
| 11:04:07 | Firewall | Segundo intento denegado |
| 11:05:12 | Inventario | Cámara autorizada; firmware pendiente de revisión |

**Interpretación.** Existe un intento no esperado de comunicación entre la zona IoT y la de administración. La política de segmentación lo bloqueó. No hay prueba de que la sesión SSH se haya establecido ni de que el equipo esté comprometido.

**Decisión.** Preservar logs, validar la identidad del dispositivo y consultar su operación normal. Si no existe función que justifique ese tráfico, escalar a infraestructura/seguridad para revisar configuración, firmware y posible compromiso sin aislar de forma improvisada un dispositivo crítico.

**Aprendizaje.** Una defensa que bloqueó exitosamente el tráfico todavía deja una pregunta investigable: por qué se intentó ese flujo.

## Caso B — Empleados sin correo por fallas de DNS y TLS

**Situación.** Varios usuarios pueden navegar, pero el cliente de correo no conecta. Los primeros reportes hablan de “caída de Internet”.

Los logs muestran que el resolver interno devuelve la dirección esperada; la conexión TCP al servidor de correo se establece; luego falla el handshake TLS por un certificado cuyo nombre no coincide con el servicio configurado. Un despliegue cambió el hostname del servicio, pero no actualizó el certificado.

**Conclusión.** El problema no está en DHCP ni en el enlace; ocurre en la validación de identidad criptográfica del servidor. El arreglo consiste en alinear certificado, nombre de servicio y despliegue, no en desactivar TLS.

**Lección.** Resolver un nombre, alcanzar un puerto y confiar en el servicio son tres estados separados.

## Caso C — La VPN funciona, pero la base no responde

**Situación.** Un desarrollador remoto accede al repositorio y al portal corporativo por VPN, pero no llega a la base de datos. Solicita abrir todos los puertos.

La política autoriza solo el acceso al entorno de desarrollo a través de un bastión, no la conexión directa a producción. Los registros de identidad y VPN son correctos; el firewall bloquea el intento directo.

**Resolución.** No se abre acceso general. Se explica el flujo aprobado, se comprueba el bastión y se verifica con el dueño de la base si existe necesidad de un permiso adicional acotado.

**Lección.** Una denegación puede ser el resultado correcto de un control de seguridad, no una falla.

## Caso D — Dos switches, una sola UPS

**Situación.** La red posee dos switches core en alta disponibilidad. Una falla eléctrica interrumpe ambos, aunque sus puertos y enlaces eran redundantes.

La investigación de infraestructura muestra que ambos equipos, y también el módulo de gestión del sistema de enfriamiento, dependían de la misma UPS. La redundancia del plano de red no eliminó el punto único de falla eléctrica.

**Acción propuesta.** Rediseñar dependencias de energía, revisar capacidad y autonomía, establecer monitoreo preventivo y programar una prueba de conmutación aprobada. Actualizar el diagrama de dependencias y el plan de recuperación.

**Lección.** La disponibilidad es una propiedad de todo el servicio, no solo de sus routers o switches.

---

# 13. Protección de capa 2: DHCP snooping, ARP y Spanning Tree

**Para incorporar en Defensa de Red 02**, detrás de VLAN y Spanning Tree.

La seguridad entre subredes es importante, pero dentro de una misma VLAN hay amenazas que ocurren **antes de que el tráfico llegue al router o al firewall**. Para reducir estos riesgos se usan controles del switch, políticas de puertos e inventario.

## Tres situaciones distintas

Un **servidor DHCP no autorizado** puede ofrecer como gateway o DNS una dirección incorrecta. Una **suplantación ARP** puede intentar engañar a otros dispositivos sobre qué MAC corresponde a una IP IPv4. Y un **switch o dispositivo que envía BPDUs inesperadas** puede alterar la topología de Spanning Tree si la red no está diseñada para tolerarlo.

| Protección | Problema principal | Qué conviene comprobar |
|---|---|---|
| DHCP snooping | Respuestas DHCP desde puertos no confiables | Cuáles son los puertos trusted y si existen enlaces troncales legítimos |
| Dynamic ARP Inspection (DAI) | Respuestas ARP incompatibles con enlaces conocidos | Si las asociaciones IP–MAC son confiables y de dónde salen |
| IP Source Guard | Suplantación de origen IP en un puerto | Asociación IP, MAC, interfaz y política disponible |
| BPDU Guard | Recepción inesperada de BPDUs en puertos de borde | Que el puerto sea realmente de borde y no un enlace entre switches |
| Root Guard | Elección indebida de un root bridge en enlaces designados | Diseño del árbol y prioridad de switches |
| Port security | Conexión de equipos o MAC no esperadas | Límites y excepciones para teléfonos, AP y virtualización |
| Storm control | Exceso de broadcast, multicast o tráfico de ciertos tipos | Umbrales acordes al servicio, no números arbitrarios |

Estos mecanismos dependen del fabricante y del modo de operación. Activar controles de forma indiscriminada puede bloquear infraestructura legítima. Por ejemplo, si se configura BPDU Guard sobre un enlace que realmente comunica dos switches, el puerto podría quedar deshabilitado.

## Caso resuelto: DHCP rogue en una oficina

Tres laptops reciben un gateway inesperado tras conectarse en una sala. Los logs del switch muestran ofertas DHCP provenientes de un puerto de usuario; el servidor corporativo sigue funcionando correctamente.

**Evidencia:** la anomalía no es una falla general del DHCP institucional, sino la presencia de un emisor no autorizado dentro de ese dominio de capa 2. La contención acordada consiste en localizar el puerto responsable, preservar evidencia y aplicar DHCP snooping según el diseño de la red.

**Lo que no puede concluirse automáticamente:** que hubo un ataque intencional. Puede tratarse de un router doméstico conectado por error. El riesgo para los datos existe aunque el origen haya sido accidental.

## Lectura de un diagrama L2

```mermaid
flowchart TD
    S[Switch de acceso] -->|Puerto trusted hacia infraestructura| D[Servidor DHCP legítimo]
    S -->|Puerto de usuario untrusted| C[Cliente]
    X[Router doméstico no autorizado] -->|Ofertas DHCP| S
    S --> F{DHCP snooping habilitado?}
    F -->|Sí| B[Bloquea ofertas desde puerto untrusted]
    F -->|No| R[Cliente puede recibir configuración incorrecta]
```

### Recomendación profesional

Antes de habilitar controles L2, documentar conexiones de AP, teléfonos IP, máquinas virtuales y equipos de red. Después evaluar si el switch está registrando los bloqueos y si las alertas llegan al equipo responsable. Un control que interrumpe un puerto sin generar contexto puede complicar un diagnóstico de producción.

---

# 14. Seguridad del enrutamiento: confiar en las rutas correctas

**Para incorporar en Defensa de Red 01**, después de RIP, OSPF y BGP.

Un router no solo mueve paquetes: decide **por dónde viajan**. Si una ruta cambia de forma inesperada, el tráfico puede desviarse, perderse o llegar a un sistema que no debería participar de la comunicación. Las medidas de seguridad no son idénticas en RIP, OSPF y BGP; dependen del protocolo, del entorno y de la relación entre vecinos.

## Cuadro de controles por escenario

| Entorno | Riesgo que se busca reducir | Control relevante |
|---|---|---|
| Enrutamiento interno OSPF | Vecinos inesperados o configuración alterada | Autenticación admitida, filtrado de interfaces, control de vecinos y configuración |
| RIP legado | Actualizaciones falsas o rutas inestables | Restringir participantes, autenticación donde corresponda y migración planificada |
| BGP entre redes | Anuncios erróneos o prefijos no autorizados | Filtros de prefijos, límites de rutas, validación RPKI/ROV cuando aplique y coordinación con pares |
| Rutas estáticas | Entrada incorrecta o persistente | Inventario, revisión por pares y prueba de rutas de retorno |
| Gateways redundantes | Cambio de puerta de enlace | Autenticación/controles según protocolo, monitoreo y prueba de failover |

**RPKI** permite asociar autorizaciones de origen a determinados prefijos BGP mediante objetos firmados. La validación de origen (ROV) puede detectar anuncios de origen no autorizado respecto de esas autorizaciones. No protege automáticamente contra todos los desvíos de rutas ni garantiza la corrección de cada trayectoria.

## Caso resuelto: una sucursal pierde acceso después de un mantenimiento

La sucursal A conserva enlace físico activo y responde a ping hacia su router local. Después de una modificación de enrutamiento, la tabla de rutas contiene un next hop hacia un circuito de respaldo cuya ACL no permite el tráfico de la aplicación.

Los logs de monitoreo y los cambios registrados indican que el problema comienza con una actualización de costos/selección de ruta, no con la caída del servidor. Se revierte el cambio por el procedimiento aprobado y se documenta la dependencia que faltó considerar.

**Qué enseña:** “la red está levantada” no significa que el servicio de extremo a extremo esté disponible. Una ruta correcta debe ser alcanzable, autorizada y compatible con las necesidades de la aplicación.

## Mapa de verificación del enrutamiento

```mermaid
flowchart TD
    A[Servicio remoto deja de responder] --> B[Comprobar enlace y gateways]
    B --> C[Consultar rutas de ida y vuelta]
    C --> D{Ruta cambió?}
    D -->|Sí| E[Comparar vecinos, anuncios y cambios aprobados]
    D -->|No| F[Revisar ACL, NAT, MTU y servicio]
    E --> G[Validar origen del anuncio o configuración]
    G --> H[Corregir por cambio autorizado y medir recuperación]
    F --> H
```

### Recomendación profesional

Proteger el plano de control y la administración del router: interfaces de gestión accesibles solo desde redes autorizadas, cuentas nominadas, respaldos, AAA cuando corresponda, logs de cambio y monitoreo de vecinos. Una defensa centrada solo en puertos de usuarios deja sin atender el componente que decide el recorrido de todo el tráfico.

---

# 15. Matrices finales y mapas de consulta

## Qué control corresponde a qué problema

| Problema observado | Primer control para revisar | Fuentes que ayudan a probarlo | Error común |
|---|---|---|---|
| Acceso entre VLAN no esperado | ACL/firewall intersegmento | Logs, rutas, dirección/puerto, IPv6 | Pensar que VLAN aislada = acceso imposible |
| Equipo desconocido conectado | NAC/802.1X e inventario | RADIUS, switch, DHCP | Tomar la MAC como identidad infalsificable |
| Dominio resuelve raro | DNS, DNSSEC, resolver usado | DNS logs, registros autoritativos | Confundir DoH con DNSSEC |
| Aplicación HTTPS falla | DNS, rutas, TLS y app | Certificado, proxy, servidor | Desactivar verificación del certificado |
| Sesiones remotas sospechosas | VPN, MFA, postura y autorización | IdP, VPN, EDR, app | Asumir que MFA exitoso = actividad legítima |
| Movimiento lateral posible | Firewall host, microsegmentación | EDR, NDR, DNS, identidades | Afirmar compromiso solo por conexión |
| Tráfico de salida alto | Proxy, flujos, procesos | IPFIX, firewall, EDR | Llamar exfiltración a todo pico de bytes |
| Servicio caído | Dependencias y salud | LB, DNS, TLS, red, energía | Atribuirlo sin evidencia a un DDoS |
| Backups reportan éxito | Restauración y consistencia | Logs de backup, validación de datos | Confundir copia exitosa con recuperación probada |
| Configuración cambió | Gestión de cambios y baseline | Diff, auditoría, ticket | Tomar todo cambio como ataque |

## Diagrama: cómo se relacionan los complementos

```mermaid
flowchart TD
    A[Activos e inventario] --> B[Identidad y NAC]
    A --> C[Configuración segura]
    B --> D[Segmentación y firewall]
    C --> D
    D --> E[VPN / DNS / TLS / servicios]
    E --> F[Telemetría: Syslog, IPFIX, PCAP, EDR]
    F --> G[IDS, IPS, NDR y SIEM]
    G --> H[Investigación Blue Team]
    H --> I[Cambios y correcciones]
    I --> C
    E --> J[Resiliencia y backups]
    J --> K[Pruebas de disponibilidad y recuperación]
```

## Ruta de estudio sugerida sin repetir las unidades anteriores

**Primera vuelta:** capítulos 1, 3, 5 y 6. El objetivo es reconocer políticas, identidades y confianza.

**Segunda vuelta:** capítulos 2, 7 y 8. El objetivo es saber qué señales revisar y cómo sostener una conclusión.

**Tercera vuelta:** capítulos 4, 9, 10 y 11. El objetivo es operar una red de forma sostenible y responder cuando algo falla.

**Cierre:** leer los cuatro casos integradores y explicar en voz alta qué hecho demuestra cada registro y qué queda fuera de alcance.

---

# Referencias técnicas para consulta posterior

Se recomienda consultar directamente la documentación original cuando se deba implementar una política en producción; el detalle depende de fabricante, versión y topología.

- [NIST SP 800-41 Rev. 1 — Guidelines on Firewalls and Firewall Policy](https://csrc.nist.gov/pubs/sp/800/41/r1/final).
- [NIST SP 800-207 — Zero Trust Architecture](https://csrc.nist.gov/pubs/sp/800/207/final).
- [NIST SP 800-53 Rev. 5 — Security and Privacy Controls](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final).
- [NIST SP 800-61 Rev. 3 — Incident Response](https://csrc.nist.gov/pubs/sp/800/61/r3/final).
- [CIS Controls v8.1 — Control 12: Network Infrastructure Management](https://www.cisecurity.org/controls/cis-controls-navigator).
- [CISA — Cross-Sector Cybersecurity Performance Goals](https://www.cisa.gov/cross-sector-cybersecurity-performance-goals).
- [CISA — Known Exploited Vulnerabilities Catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog).
- [RFC 4301 — IPsec Architecture](https://datatracker.ietf.org/doc/rfc4301/).
- [RFC 7011 — IPFIX](https://datatracker.ietf.org/doc/rfc7011/).
- [RFC 4033, RFC 4034 y RFC 4035 — DNSSEC](https://www.rfc-editor.org/rfc/rfc4033).
- [RFC 9846 — TLS 1.3, revisión de 2026](https://datatracker.ietf.org/doc/rfc9846/).
- [RFC 8915 — Network Time Security](https://datatracker.ietf.org/doc/rfc8915/).

**Alcance final:** las dos unidades originales explican las tecnologías y su diseño. Este complemento muestra cómo conectarlas, operarlas y comprobarlas. El objetivo no es sumar otro catálogo de siglas, sino mejorar el criterio de investigación y las decisiones de seguridad.
