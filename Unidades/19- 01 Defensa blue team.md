# Defensa de Red 01 — Desarrollo seguro, integridad de datos y servicios de red

> **Manual de referencia para Blue Team, operaciones de red y seguridad de aplicaciones**  
> Edición: diciembre de 2026. Los ejemplos se desarrollan con equipos, direcciones y organizaciones ficticias.  
> Este documento está pensado para estudiar desde cero y después consultar durante una investigación o una implementación.

## Alcance y forma de lectura

La defensa de red no se limita a configurar un firewall. Una aplicación puede tener una conexión cifrada y aun así aceptar datos incorrectos; una base de datos puede mantener sus tablas disponibles y sin embargo almacenar movimientos inconsistentes; un router puede funcionar perfectamente mientras un servicio sin autenticación expone información sensible. Por eso esta unidad cruza tres planos: **desarrollo seguro**, **integridad y continuidad operativa**, y **protocolos que hacen funcionar la red**.

Los capítulos tienen explicaciones propias, tablas técnicas, ejemplos ya resueltos, diagramas Mermaid y recomendaciones operativas. Los tres reportes Blue Team son **informes de simulaciones**, no incidentes reales. Las configuraciones deben adaptarse a productos, sistemas, legislación y políticas concretas antes de implementarlas en producción.

### Índice

1. [Marco de defensa de red](#1-marco-de-defensa-de-red)
2. [Codificación segura: normalización, procedimientos almacenados, ofuscación, reutilización y SDK](#2-codificación-segura)
3. [Validación de entrada y control de integridad de datos](#3-validación-de-entrada-y-control-de-integridad)
4. [Checksums, hashes, versiones, backups y autorización](#4-integridad-criptográfica-versiones-y-respaldo)
5. [Amenazas a aplicaciones y a la infraestructura](#5-gestión-de-amenazas-a-aplicaciones-e-infraestructura)
6. [OWASP: proyectos, metodologías y Top 10:2025](#6-owasp-y-seguridad-de-aplicaciones)
7. [Servicios de red, capas y enrutamiento](#7-servicios-de-red-y-enrutamiento)
8. [DHCP, DNS, ICMP, RIP y NTP](#8-protocolos-de-infraestructura-y-control)
9. [Telnet, SSH, SCP y SFTP](#9-administración-remota-y-transferencia-segura)
10. [SNMP, HTTP, FTP, correo: SMTP, POP3, IMAP y MIME](#10-monitoreo-web-transferencia-y-correo)
11. [Otros protocolos que conviene conocer](#11-protocolos-complementarios)
12. [Operación defensiva cotidiana](#12-implementación-operativa-y-rutina-blue-team)
13. [Tres informes Blue Team completos](#13-informes-profesionales-blue-team)
14. [Mapas conceptuales finales](#14-mapas-conceptuales)
15. [Glosario y referencias](#15-glosario-y-referencias)

---


### Navegación de la ampliación técnica

La guía se puede leer de corrido o usar como referencia. Los capítulos 1 a 15 mantienen los fundamentos y los tres informes Blue Team. Los capítulos siguientes profundizan protocolos, combinaciones y operaciones:

- [16. Atlas de protocolos: flujos e implementación](#16-atlas-de-protocolos-lectura-implementación-y-diagnóstico-de-extremo-a-extremo)
- [17. Protocolos que trabajan juntos](#17-escenarios-donde-los-protocolos-trabajan-juntos)
- [18. Codificación segura aplicada](#18-cuadros-de-implementación-segura-validación-integridad-ofuscación-y-camuflaje)
- [19. Cuadros comparativos globales](#19-cuadros-comparativos-globales-de-protocolos-y-controles)
- [20. Glosario extendido](#20-glosario-extendido-de-consulta-rápida)
- [21. Cuaderno de operaciones](#21-cuaderno-de-operaciones-del-protocolo-a-la-evidencia-comprobable)
- [22. Taller de diagnóstico](#22-taller-de-razonamiento-90-señales-y-decisiones-de-diagnóstico)
- [23. Implementaciones comentadas](#23-implementaciones-comentadas-de-servicios-y-codificación-segura)
- [24. Campos de evidencia por protocolo](#24-atlas-de-campos-de-diagnóstico-por-protocolo)

Los comandos se orientan a revisión, pruebas controladas o cambios en sistemas administrados con autorización. Las salidas y escenarios de ejemplo son simulados, salvo cuando se citan explícitamente hechos o documentos históricos.

# 1. Marco de defensa de red

La expresión *defensa de red* suele traer a la cabeza switches, routers, firewalls y listas de control de acceso. Es una parte importante, pero el trabajo real es más amplio: hay que proteger los **activos**, los **servicios**, las **identidades**, la **información** y la capacidad de seguir operando ante errores o incidentes. Una red que responde al ping no es necesariamente una red segura.

La tríada de confidencialidad, integridad y disponibilidad (CIA) ayuda a ordenar el problema. La **confidencialidad** evita lecturas no autorizadas; la **integridad** impide cambios indebidos o detecta alteraciones; la **disponibilidad** garantiza que un servicio pueda usarse cuando hace falta. Se suman autenticidad, trazabilidad, resiliencia y capacidad de recuperación.

| Pregunta de gestión | Riesgo típico | Control preventivo | Evidencia operativa |
|---|---|---|---|
| ¿Quién puede acceder? | Robo de credenciales o permisos excesivos | MFA, mínimo privilegio, revisión IAM | Eventos de autenticación y cambios de rol |
| ¿Qué datos se aceptan? | Datos falsos, inyección, inconsistencias | Validación server-side, esquema, constraints | Rechazos controlados y errores de integridad |
| ¿Se puede alterar algo sin detectarlo? | Manipulación de archivos o tráfico | Hash, HMAC, firma, TLS, auditoría | Verificación de firma, hash y logs |
| ¿Qué pasa si falla un equipo? | Caída de aplicación | HA, backups, redundancia, pruebas | Disponibilidad, RTO/RPO y restauraciones |
| ¿Cómo sabemos qué ocurrió? | Puntos ciegos durante incidente | Logging centralizado, tiempos sincronizados | Línea temporal, alertas, inventario |

## Defensa en profundidad: por qué varias capas importan

Imaginemos una API de pagos. El usuario llega a través de HTTPS, la aplicación comprueba su identidad, valida que el importe sea positivo, verifica que la operación le pertenece y ejecuta una transacción que respeta las restricciones de la base. Después registra un identificador de auditoría. Si una sola capa falla, las otras pueden reducir el impacto. Pero una capa no sustituye a la otra: HTTPS no corrige una autorización rota y un CHECK de base no demuestra que el usuario tenía permiso.

```mermaid
flowchart LR
    A[Cliente] --> B[TLS / proxy]
    B --> C[Autenticación]
    C --> D[Autorización por objeto]
    D --> E[Validación de datos]
    E --> F[Reglas de negocio]
    F --> G[Transacción y constraints]
    G --> H[(Base de datos)]
    C -. eventos .-> L[Logs / SOC]
    G -. auditoría .-> L
```

**Criterio profesional:** antes de comprar una herramienta o aplicar una configuración, identifico el activo, el posible fallo y qué evidencia concreta demostraría que el control funciona. Si no puedo explicar qué riesgo reduce, probablemente todavía no terminé de diseñarlo.

## Historia de la defensa de redes y aplicaciones

Las redes académicas y empresariales tempranas priorizaban interoperabilidad y disponibilidad. Muchos protocolos nacieron para ambientes más confiables que Internet actual: Telnet y FTP transmitían datos sensibles sin protección nativa; las primeras versiones de SNMP empleaban comunidades como mecanismo de acceso; DNS y los protocolos de enrutamiento históricos no fueron diseñados con las amenazas contemporáneas en primer plano. La evolución hacia SSH, TLS, DNSSEC, SNMPv3, segmentación y autenticación fuerte responde a esa realidad. En software, la expansión de aplicaciones web convirtió la validación de entrada, la autorización y la gestión de dependencias en parte del perímetro.

La enseñanza es que **un estándar puede ser correcto para su época y no ser la opción adecuada para una instalación nueva**. Más adelante distinguimos el RFC que describe un protocolo de la recomendación actual para operarlo.

# 2. Codificación segura

Este capítulo reúne cinco conceptos que suelen presentarse juntos, pero que cumplen funciones bastante distintas: normalización, procedimientos almacenados, ofuscación/camuflaje, reutilización de código y SDK. Ninguno es por sí mismo una metodología completa de seguridad. La protección aparece cuando se usan con criterios de arquitectura, revisión y pruebas.

## 2.1 Normalización: primero hay que aclarar qué se está normalizando

En seguridad se usa la misma palabra para procesos diferentes. **Normalizar entradas** significa llevar datos a una representación canónica y consistente antes de aplicar reglas. **Normalizar una base de datos** significa organizar entidades y dependencias para reducir anomalías de actualización. **Normalizar logs** significa mapear nombres de campos para analizarlos en conjunto. Confundir estos usos lleva a explicaciones incorrectas.

### Canonicalización de entradas

Un identificador puede aparecer con espacios, codificaciones o representaciones Unicode distintas. Antes de decidir si es válido hay que definir qué forma se permite. Un error habitual es validar la versión de un dato y luego decodificarlo otra vez: lo que finalmente llega al componente peligroso puede no ser lo que se controló.

Secuencia recomendable: identificar formato esperado → decodificar una vez de forma consistente → aplicar normalización únicamente cuando el dominio lo permita → validar con lista positiva → procesar → codificar la salida según contexto.

No conviene normalizar todo indiscriminadamente. En una contraseña, por ejemplo, modificar caracteres sin un diseño explícito puede hacer que la autenticación cambie entre sistemas. En un nombre de archivo, eliminar partes del path sin entender el sistema operativo puede habilitar rutas inesperadas. En un email, tampoco corresponde transformar automáticamente todos sus componentes sin considerar las reglas del servicio.

```python
# Ejemplo educativo: normalizar un identificador de producto definido como ASCII.
import re

def normalizar_sku(valor: str) -> str:
    sku = valor.strip().upper()
    if not re.fullmatch(r"[A-Z0-9-]{4,24}", sku):
        raise ValueError("SKU fuera del formato permitido")
    return sku

assert normalizar_sku(" ab-125 ") == "AB-125"
```

El código sirve para **SKU con una regla contractual concreta**, no para nombres personales o contraseñas. Si la organización permite caracteres Unicode, esa expresión regular tiene que cambiar.

### Normalización de bases relacionales

Considerá una tabla que mezcla `pedido_id`, `cliente_nombre`, `cliente_direccion`, `producto_nombre`, `precio` y `cantidad` por cada línea del pedido. Si la dirección aparece repetida, una modificación parcial puede dejar dos versiones del mismo cliente. Separar `clientes`, `pedidos`, `productos` y `lineas_pedido` mejora consistencia y mantenimiento.

| Forma normal | Idea principal | Ejemplo de anomalía que reduce |
|---|---|---|
| 1NF | Valores atómicos y filas identificables | Lista de teléfonos guardada como texto indivisible |
| 2NF | Atributos no clave dependen de toda la clave compuesta | Descripción de producto repetida por línea de pedido |
| 3NF | Evitar dependencias transitivas no deseadas | Ciudad derivada de código postal duplicada en muchas filas |
| BCNF | Cada determinante relevante es clave candidata | Dependencias especiales que 3NF no elimina |

La normalización relacional **no cifra datos, no impide SQL Injection y no sustituye constraints**. Es una mejora de estructura y consistencia. Hay escenarios analíticos que justifican desnormalización controlada, con riesgos y mantenimiento documentados.

## 2.2 Procedimientos almacenados (stored procedures)

Un procedimiento almacenado es código que se ejecuta del lado del motor de base de datos para llevar a cabo una operación definida. Puede agrupar reglas, mejorar control de privilegios y reducir lógica duplicada. Pero no es un escudo automático contra ataques: si adentro concatena entrada no confiable para armar SQL dinámico, la inyección sigue siendo posible.

```sql
-- Ejemplo PostgreSQL: operación controlada con parámetros tipados.
CREATE OR REPLACE FUNCTION registrar_movimiento(
    p_cuenta BIGINT, p_importe NUMERIC(12,2)
) RETURNS VOID AS $$
BEGIN
    IF p_importe <= 0 THEN
        RAISE EXCEPTION 'El importe debe ser positivo';
    END IF;
    INSERT INTO movimientos(cuenta_id, importe)
    VALUES (p_cuenta, p_importe);
END;
$$ LANGUAGE plpgsql;
```

El ejemplo controla un importe, pero una aplicación real necesita además: comprobar identidad y autorización de la cuenta, transacción, límites de negocio, idempotencia cuando corresponda, constraints, manejo de excepciones y control de permisos `EXECUTE`. No conviene conceder al rol de aplicación acceso directo a todas las tablas si puede operar mediante interfaces más limitadas.

### Comparación: consultas parametrizadas, ORM y stored procedures

| Técnica | Qué aporta | Riesgo que permanece |
|---|---|---|
| Consulta parametrizada | Separa valores de la estructura SQL | Autorización rota o elección insegura de identificadores dinámicos |
| ORM | Modelo de datos y abstracción; a menudo usa parámetros | Consultas raw inseguras y errores de lógica |
| Procedimiento almacenado | Centraliza operación y puede limitar permisos | SQL dinámico mal construido y privilegios elevados |
| Constraint en base | Impide estados inválidos incluso fuera de la app | No conoce por sí solo la identidad del usuario final |

**Nota de implementación:** cuando sea imprescindible elegir nombres de tabla o columna dinámicos, esos identificadores no se parametrizan como valores. Usá una allowlist fija de opciones y no un string recibido directamente de la solicitud.

## 2.3 Ofuscación y camuflaje

La **ofuscación** busca hacer menos evidente el significado del código o de ciertos datos. Renombrar símbolos, transformar el flujo y dificultar inspección son técnicas habituales en software comercial, pero también en malware. El **camuflaje** puede referirse a ocultar una capacidad, disfrazar un componente o imitar patrones esperados; el término es amplio y no designa un control de seguridad estandarizado.

La conclusión importante es simple: **el código ofuscado puede ser desofuscado y analizado**. No almacenes secretos permanentes en una app cliente suponiendo que nadie podrá recuperarlos. Tampoco uses la ofuscación como reemplazo de cifrado, control de acceso, firmas o gestión segura de claves.

| Objetivo | Solución principal | Rol de la ofuscación |
|---|---|---|
| Proteger datos en tránsito | TLS validado | No reemplaza TLS |
| Proteger secretos de backend | Secret manager, IAM, rotación | No debería almacenar secretos en cliente |
| Proteger integridad de binario | Firma y verificación de actualizaciones | Puede dificultar manipulación casual, sin garantizar integridad |
| Limitar ingeniería inversa | Diseño de API y controles de servidor | Barrera adicional, nunca única defensa |

**Situación profesional:** un equipo presenta una aplicación móvil 'protegida' porque las claves API están ofuscadas. El riesgo sigue abierto si esas claves conceden privilegios desde Internet. El cambio correcto es mover operaciones privilegiadas al servidor, emitir credenciales limitadas y rotables y monitorear abuso.

## 2.4 Reutilización de código: ventaja y riesgo compartido

Reutilizar bibliotecas evita implementar criptografía, parsers o autenticación desde cero. El beneficio es grande cuando las dependencias son maduras, activamente mantenidas y están configuradas correctamente. Pero el mismo paquete vulnerable puede extender un defecto a muchas aplicaciones.

El control profesional incluye inventario de dependencias, fijación de versiones, actualización planificada, revisión de licencias, análisis de componentes (SCA), SBOM, firma o procedencia de artefactos, evaluación de dependencias transitivas y capacidad de retirar una versión comprometida. No alcanza con 'actualizar todo' sin pruebas: las actualizaciones también pueden introducir incompatibilidades.

```text
Necesidad funcional
   -> evaluar biblioteca y mantenimiento
   -> revisar licencia/procedencia
   -> fijar versión y checksum
   -> pruebas y SCA en CI
   -> desplegar con rollback
   -> monitorear CVE y nuevas versiones
```

**Caso resuelto:** dos aplicaciones comparten una librería de subida de archivos. Aparece una vulnerabilidad en una versión antigua. El inventario/SBOM revela ambas dependencias; la corrección incluye actualizar, ejecutar pruebas de carga y seguridad, revisar logs de explotación anteriores y desplegar por etapas. Corregir solo una de las aplicaciones deja exposición residual.

## 2.5 SDK: qué es y cómo se usa con seguridad

Un **Software Development Kit** es un conjunto de herramientas para desarrollar contra una plataforma o servicio: puede incluir bibliotecas, interfaces, documentación, ejemplos, CLI, utilidades de compilación y entornos de prueba. No es un protocolo de red. Un SDK de almacenamiento cloud, por ejemplo, simplifica llamadas a una API; los controles de acceso siguen dependiendo de las credenciales, las políticas y los recursos.

Antes de incorporar uno, revisaría quién lo mantiene, qué permisos solicita, cómo valida TLS y certificados, cómo trata errores y reintentos, si registra datos sensibles, si respeta límites de tiempo y si permite auditar versiones. Usaría credenciales temporales de mínimo privilegio y configuración por ambiente; nunca claves de producción incrustadas en el código.

### Cuadro conceptual: cinco técnicas en su lugar correcto

```mermaid
flowchart TD
    S[Desarrollo seguro] --> N[Normalización: entradas y datos consistentes]
    S --> P[Stored procedures: operaciones controladas en BD]
    S --> O[Ofuscación: dificulta comprensión, NO autentica]
    S --> R[Reutilización: calidad + dependencias controladas]
    S --> K[SDK: acceso consistente a plataforma/API]
    S --> A[Controles transversales]
    A --> T[Autorización, validación, pruebas, logs, actualización]
```

### Rutina de implementación para un equipo de desarrollo

En el diseño se definen las reglas de datos y quién puede hacer qué. En el pull request se revisan límites de confianza, consultas y secretos. El pipeline verifica tests, dependencias y firmas. El despliegue tiene controles de acceso y rollback. En producción se vigilan errores anómalos, permisos, cambios de configuración y uso de API. Esa continuidad es más útil que tratar cada técnica como una receta aislada.

# 3. Validación de entrada y control de integridad

La validación de entrada consiste en comprobar si los datos recibidos cumplen con el tipo, el formato, el rango, las relaciones y las reglas de negocio que el sistema espera. No se limita a bloquear caracteres raros. Una fecha bien formada puede estar fuera del período autorizado; un importe numérico puede ser negativo; un identificador válido puede pertenecer a otra persona. Por eso la validación y la autorización son controles diferentes.

## 3.1 Por dónde ingresan los datos

Un formulario web es solo una posibilidad. También hay JSON de APIs, archivos CSV, mensajería entre servicios, importaciones, tareas programadas, SDK, sensores, integraciones de terceros y acciones de administradores. Todos los límites entre sistemas merecen una validación explícita. Incluso la información que proviene de otro servicio interno puede estar malformada o desactualizada.

La validación del navegador mejora la experiencia, pero **no es una barrera de seguridad suficiente**. Un cliente puede modificar una solicitud o consumir la API sin pasar por esa interfaz; por eso los controles importantes viven en servidor y, cuando corresponde, en el motor de base de datos.

## 3.2 Familias de reglas

| Regla | Ejemplo de dato | Comportamiento correcto |
|---|---|---|
| Tipo | `cantidad` entero | Rechazar texto no convertible, no asumir que `"3.5"` es 3 |
| Longitud | Nombre hasta 100 caracteres | Establecer límite según requisitos y contar caracteres correctamente |
| Rango | Cantidad entre 1 y 50 | Rechazar 0, negativos y excesos |
| Formato | SKU `AB-1234` | Validar según especificación interna, no solo una regex genérica |
| Relacional | `cliente_id` existente | Clave foránea y verificación de estado permitido |
| Unicidad | Número de factura por emisor | Constraint UNIQUE y manejo de conflictos |
| Lógica de negocio | Transferencia no supera saldo disponible | Comprobación transaccional y concurrencia |
| Autorización | Usuario puede editar pedido X | Validar sobre identidad y objeto específico |
| Integridad referencial | Pedido tiene cliente válido | FOREIGN KEY con política de borrado explícita |
| Integridad temporal | Fecha no anterior a cierre fiscal | Validación coordinada con reglas operativas |
| MIME / contenido | Archivo declarado como PDF | Comprobar tipo real, límites y almacenamiento seguro |

## 3.3 Flujo expositivo: desde la entrada hasta «integridad superada»

```mermaid
flowchart TD
    A[Entrada: formulario, API, CSV, servicio] --> B[Autenticación y contexto]
    B --> C[Decodificación consistente + normalización permitida]
    C --> D{Esquema: tipo, longitud, formato}
    D -- No --> X[Rechazo controlado + registro sin secretos]
    D -- Sí --> E{Reglas de negocio y autorización}
    E -- No --> X
    E -- Sí --> F[Consulta parametrizada / operación validada]
    F --> G[Transacción en BD]
    G --> H{Constraints: FK, UNIQUE, CHECK, NOT NULL}
    H -- Fallo --> I[Rollback + respuesta de error controlada]
    H -- Correcto --> J[Commit]
    J --> K[Lectura de confirmación / identificador de operación]
    K --> L{Coincide con el resultado esperado?}
    L -- No --> M[Investigar inconsistencia / compensación autorizada]
    L -- Sí --> N[Integridad lógica superada para esa operación]
```

La última caja **no significa que toda la base sea íntegra para siempre**. Significa que, para esa operación y bajo las comprobaciones definidas, el resultado fue coherente. Un respaldo corrupto, una transacción posterior o un administrador con demasiados permisos podrían cambiar esa evaluación.

## 3.4 Constraints y transacciones: integridad incluso si falla la app

```sql
-- Esquema mínimo para demostrar restricciones en PostgreSQL.
CREATE TABLE clientes (
    id BIGINT PRIMARY KEY,
    email TEXT NOT NULL UNIQUE
);
CREATE TABLE pedidos (
    id BIGINT PRIMARY KEY,
    cliente_id BIGINT NOT NULL REFERENCES clientes(id),
    estado TEXT NOT NULL CHECK (estado IN ('nuevo', 'pagado', 'cancelado')),
    total NUMERIC(12,2) NOT NULL CHECK (total >= 0)
);
```

Los constraints no deben depender de que un programador recuerde ejecutar todas las validaciones. Si una importación se saltea la interfaz, el motor sigue rechazando un pedido sin cliente o con estado desconocido. **CHECK**, **UNIQUE**, **NOT NULL**, **PRIMARY KEY** y **FOREIGN KEY** son controles distintos y complementarios.

Las transacciones aportan propiedades ACID: atomicidad, consistencia en relación con las reglas declaradas, aislamiento y durabilidad, con matices según motor y nivel de aislamiento. Una transferencia exige cambiar dos saldos de manera coordinada. Si una actualización tiene éxito y la otra falla, no puede quedar aplicado solo medio movimiento.

### Concurrencia: el caso de los dos compradores

Quedan una sola unidad de stock y dos clientes confirman al mismo tiempo. Si ambos leen `stock=1` y luego descuentan sin control de concurrencia, pueden vender dos unidades. La solución puede involucrar un UPDATE condicional atómico (`stock >= 1`), locks, control de versiones optimista o una transacción con aislamiento adecuado. **Validar antes de escribir no alcanza si el estado cambia entre ambas acciones**.

```sql
-- Patrón atómico simplificado: el resultado se comprueba con RETURNING.
UPDATE inventario
SET stock = stock - 1
WHERE producto_id = 42 AND stock >= 1
RETURNING stock;
```

Si no retorna filas, no se confirmó disponibilidad. El flujo de compra real también necesita reservar, pagar, manejar reintentos e idempotencia; no basta este único comando.

## 3.5 Control del proceso de introducción de datos

Un procedimiento operativo confiable define propietario del dato, fuente autorizada, formato y validaciones; quién puede registrar, aprobar o corregir; cuáles son los límites temporales; cómo se identifica cada transacción; cómo se corrigen errores sin borrar evidencia histórica; y cómo se auditan importaciones masivas.

En una importación CSV, por ejemplo, conviene validar cabeceras y encoding, tamaño de archivo, tipos, duplicados dentro del lote y relaciones contra la base. Se procesa primero en una zona de staging, se generan errores por fila y solo después se aplica el cambio aprobado. Para datos financieros puede existir separación de funciones entre carga y aprobación.

**Ejemplo resuelto:** un archivo contiene 80 filas, tres con `cliente_id` inexistente y dos con identificador de operación duplicado. El sistema **no** informa '80 registros guardados'; conserva el lote, marca cinco rechazos con motivo, evita transacciones parciales indebidas y confirma exactamente cuántos registros válidos se aplicaron. Si se usa una política todo-o-nada, todo el lote se rechaza hasta corregirse. La elección depende de requisitos de negocio y debe estar documentada.

## 3.6 Cuatro confusiones frecuentes

**Validación no es sanitización.** Validar responde '¿se permite este dato?'; sanitizar/escapar modifica o representa texto para un contexto específico. Por ejemplo, HTML y SQL tienen reglas de salida distintas. **Validación no es autorización.** Un ID 500 bien formado puede apuntar a un recurso ajeno. **Hash no es validez.** Un archivo con hash calculado correctamente puede contener datos falsos. **Integridad no es disponibilidad.** Una base de datos puede conservar relaciones perfectas y estar inaccesible por falla del servidor.

## 3.7 Pruebas que demostrarían que el control funciona

Además de enviar un valor correcto, probaría límites exactos, tipos inesperados, valores ausentes, objetos ajenos, duplicados concurrentes, reintentos, importaciones interrumpidas y cambios posteriores del estado. Registraría evidencia de rechazo controlado sin almacenar contraseñas, tokens o información personal innecesaria.

# 4. Integridad criptográfica, versiones y respaldo

En la práctica se usa 'integridad' para asuntos distintos: integridad de datos en una tabla, integridad del contenido de un archivo, autenticidad de una actualización e integridad histórica de una operación. Para elegir el control hay que saber cuál se necesita.

## 4.1 Checksum: detección de errores accidentales

Un **checksum** es un valor calculado a partir de datos para detectar si cambiaron durante almacenamiento o transmisión. Puede ser una suma sencilla, una suma de comprobación de cabecera o un algoritmo como CRC. Lo habitual es que sea barato de calcular y bueno para detectar errores accidentales; eso **no lo convierte en protección contra manipulación intencional**.

Por ejemplo, una trama Ethernet incluye un FCS basado en CRC-32: un error de bits puede producir un valor distinto y la trama se descarta. El mecanismo ayuda a la confiabilidad de la transmisión, pero un adversario capaz de modificar datos puede recalcular ciertos checksums. No se usa CRC como prueba de autenticidad.

### Mini ejemplo de checksum aditivo

Supongamos tres bytes: 10, 20 y 30. El checksum aditivo módulo 256 da `60`. Si el segundo byte se altera a 21, el nuevo valor es `61`, y se detecta diferencia. Pero si uno aumenta y otro disminuye, algunas sumas simples podrían permanecer iguales. Esa es una de las razones para usar algoritmos más robustos según el problema.

## 4.2 Funciones hash: huella de longitud fija

Una función hash criptográfica toma datos de longitud variable y produce una salida de longitud fija. Para SHA-256, la salida tiene 256 bits. Entre las propiedades deseables se encuentran resistencia a preimagen, segunda preimagen y colisiones. No existe una garantía matemática de que dos entradas distintas nunca compartan hash: como hay más entradas posibles que salidas, colisiones deben existir, aunque encontrar una colisión práctica para SHA-256 continúa siendo computacionalmente inviable con los métodos públicos conocidos.

```python
from hashlib import sha256
archivo = b"reporte-v1
"
print(sha256(archivo).hexdigest())
```

Si un archivo vuelve a calcularse con un hash distinto, hay diferencia de contenido. Si coincide con el hash de referencia obtenido por una fuente confiable, es evidencia fuerte de integridad del contenido con respecto a esa referencia. No demuestra por sí solo **autoría**, **legitimidad** ni **cuándo** se hizo el cambio.

| Mecanismo | Error accidental | Alteración maliciosa | Autenticidad de origen | Uso recomendado |
|---|---|---|---|---|
| Checksum simple / CRC | Sí, con límites | No brinda autenticidad | No | Integridad de transmisión y almacenamiento |
| SHA-256 sin clave | Muy bien | Detecta cambios si referencia es confiable | No | Comparación de artefactos, evidencias, descargas |
| HMAC-SHA-256 | Sí | Protege contra alteraciones sin clave | Autenticidad de quien posee la clave | APIs, mensajes autenticados |
| Firma digital | Sí | Detecta cambios en contenido firmado | Vincula a clave privada y cadena de confianza | Software, documentos, actualizaciones |
| Cifrado simétrico | No necesariamente por sí solo | Depende del modo | Depende del esquema | Confidencialidad; usar AEAD para integridad autenticada |

**Cuidado:** `hash(contraseña)` tampoco es una política segura de almacenamiento de contraseñas. Para credenciales se usan algoritmos de derivación resistentes a ataques offline, como Argon2id, con salt único y parámetros adecuados. SHA-256 simple no es un reemplazo.

## 4.3 Versionado y auditoría

El **control de versiones** registra cambios entre estados de código, configuración, esquemas o documentos. Git permite comparar commits, revisar modificaciones y revertir con criterios. Pero un repositorio con escritura no controlada también puede alterarse; los controles relevantes incluyen protección de ramas, revisiones, firmas cuando corresponda, pipelines y retención de auditoría.

Para bases de datos, las migraciones versionadas de esquema y las tablas de auditoría tienen propósitos diferentes. Una migración documenta qué estructura cambió; un log de auditoría registra qué actor modificó determinado dato. Ninguno sustituye un backup. En sistemas con concurrencia, una columna `version` puede detectar conflictos de actualización optimista.

```sql
-- Optimistic locking simplificado: solo actualiza la versión esperada.
UPDATE documentos
SET contenido = 'nuevo', version = version + 1
WHERE id = 9 AND version = 12;
```

Si se actualizan cero filas, otro proceso probablemente cambió el documento o el ID no existe. La aplicación debe manejar el conflicto de forma explícita, sin sobrescribir silenciosamente.

## 4.4 Copias de respaldo: disponibilidad y recuperación verificables

La regla **3-2-1** se usa como punto de partida: tres copias de los datos, en dos tipos de medio y una fuera del entorno principal. Entornos modernos suelen agregar copias inmutables u offline, separación de credenciales y pruebas periódicas de restauración. La regla es una guía operativa, no una garantía automática.

- **Full** copia todo el conjunto elegido; **incremental** copia cambios desde el último backup relevante; **diferencial** copia cambios desde el último completo.
- **RPO** es cuánto dato se tolera perder, medido en tiempo. **RTO** es cuánto tiempo se tolera tardar en recuperar el servicio.
- Un snapshot es útil para un estado puntual, pero puede compartir el mismo almacenamiento, privilegios o falla que el entorno original. Por eso no equivale a un backup aislado.
- Un backup cifrado que nunca fue restaurado en prueba es una promesa, no una evidencia de recuperabilidad.

**Caso:** el área comercial exige RPO de 15 minutos y RTO de 2 horas. Una copia completa nocturna no cumple el RPO por sí sola. Podría requerirse respaldo de logs transaccionales o replicación con procedimientos de recuperación probados. Incluso con réplica, un borrado lógico puede propagarse; por eso hacen falta puntos de recuperación separados.

## 4.5 Autorización: quién puede cambiar qué

La autenticación confirma identidad; la autorización decide permisos sobre una acción y un recurso. El principio de mínimo privilegio se aplica a usuarios, servicios y procesos. Un equipo de backup necesita permisos distintos de los de un analista de seguridad; el personal que aprueba transferencias no tiene por qué poder alterar logs de auditoría. Las políticas se aplican en cada solicitud sensible, no solo al iniciar sesión.

| Modelo | Idea | Dónde puede ser útil |
|---|---|---|
| RBAC | Permisos por roles | Operador, auditor, administrador |
| ABAC | Decisión por atributos y contexto | Tipo de recurso, ubicación, horario, criticidad |
| ACL | Lista de permisos asociada a objeto | Recursos de archivos o red |
| ReBAC | Permisos basados en relaciones | Propiedad de un documento o pertenencia a proyecto |

**Recomendación profesional:** separar quien opera, quien aprueba y quien audita reduce tanto fraude como errores. Las cuentas de servicio deben ser identificables, limitadas y rotables; no se trata de dar acceso de administrador para 'que funcione'.

### Mapa conceptual de integridad

```mermaid
flowchart TD
    I[Integridad] --> L[Lógica: constraints, transacciones, reglas]
    I --> C[Contenido: hash, checksum, HMAC, firma]
    I --> H[Histórica: versiones, auditoría]
    I --> R[Recuperable: backups y pruebas]
    I --> A[Acceso: autorización y segregación]
    C --> Z{¿Se necesita autenticidad?}
    Z -- Sí --> F[HMAC o firma]
    Z -- No --> G[Checksum/hash según riesgo]
```

# 5. Gestión de amenazas a aplicaciones e infraestructura

La seguridad de una aplicación depende de algo más que el código: necesita centros de datos, redes, energía, cuentas, servicios de almacenamiento, copias de respaldo y un equipo que pueda administrar incidentes. El análisis de amenazas comienza por inventariar activos, identificar dependencias, evaluar probabilidad e impacto y asignar un responsable para cada tratamiento.

## 5.1 Acceso físico no autorizado

Los centros de datos, las salas de computadoras y los armarios de cableado son espacios diferentes, con riesgos relacionados. En el centro de datos suele concentrarse cómputo y almacenamiento crítico; una sala de equipos puede alojar servidores de una sede; un armario de comunicaciones puede tener switches, patch panels y uplinks cuya manipulación afecta a toda una planta.

**Amenazas:** ingreso de visitantes sin supervisión, uso de credenciales compartidas, manipulación de puertos de switch, sustracción de hardware, instalación de dispositivos, daño intencional o accidente por obra. No todo acceso indebido es un hackeo remoto.

**Controles preventivos:** zonas restringidas, cerraduras y registros de ingreso, tarjetas individuales, cámaras ajustadas a la legislación, control de proveedores, inventario de cables/puertos, sellos cuando correspondan, monitoreo ambiental, seguridad contra incendios y controles de visitantes. **Detección:** alertas de puertas, inventario de equipos, cambios en uplinks y nuevos dispositivos conectados. **Respuesta:** preservar evidencia física y lógica, revocar accesos y evaluar impacto antes de tocar equipos.

**Caso resuelto:** aparece una conexión nueva en un switch de distribución a las 02:15, al mismo tiempo que se registra apertura del armario. Hay coincidencia temporal, pero no prueba de intención maliciosa. Se revisan autorización de mantenimiento, puerto, MAC, inventario y cambios de configuración. Si no existe cambio aprobado y aparece un equipo desconocido, se escala a seguridad física e infraestructura para contención coordinada.

## 5.2 Tiempo de inactividad de servidor y sistema

La indisponibilidad puede venir de fallas eléctricas, errores de actualización, saturación de recursos, problemas de DNS, dependencia de un proveedor, ransomware o ataques de denegación de servicio. Conviene distinguir **servicio caído**, **servicio lento** y **servicio accesible pero funcionalmente roto**: un HTTP 200 no siempre significa que se puede completar una compra.

Los controles incluyen SLI/SLO, pruebas sintéticas, redundancia real sin punto único de falla, balanceo, monitoreo de capacidad, mantenimiento planificado, rollback y planes de continuidad. La alta disponibilidad reduce fallas de ciertos componentes; no reemplaza backups ni recuperación ante corrupción lógica.

**Caso:** el dashboard muestra CPU normal pero los clientes no pueden iniciar sesión. El backend depende de un servicio de identidad externo con errores. Reiniciar servidores sin investigar empeoraría el tiempo de recuperación. El incidente se gestiona por dependencia y degradación funcional, no solo por métricas de CPU.

## 5.3 Vulnerabilidades del software de sistema y SO de red

Firewalls, routers, switches, hipervisores, sistemas operativos, controladores Wi-Fi y appliances pueden tener defectos explotables. El proceso debe incluir inventario por versión, exposición externa, criticidad, CVE, información de explotación activa, ventanas de parcheo, configuración y mitigaciones temporales. Una CVSS alta no cuenta toda la historia: el contexto del activo y la exposición importan.

Si un equipo no puede actualizarse, se documenta el riesgo residual, se reduce superficie de administración, se segmenta y se refuerza monitoreo. Un 'parche aplicado' debe comprobarse en el equipo correcto y con la versión realmente operativa.

## 5.4 Acceso no autorizado a los sistemas

Las causas pueden ser credenciales robadas, MFA debilitado, sesiones persistentes, abuso de cuentas de servicio, autorización por objeto rota, contraseñas por defecto o un administrador de un proveedor con acceso permanente. Las defensas principales son identidad fuerte, mínimo privilegio, segmentación, acceso administrativo por canales dedicados, revisiones periódicas y registros confiables.

**Señal SOC:** éxito de autenticación desde una ubicación inesperada más cambio de privilegios. La investigación contrasta sesiones previas, riesgo de identidad, ticket de cambio y actividad posterior. El evento de login por sí solo no demuestra compromiso.

## 5.5 Pérdida de datos

Hay pérdida por borrado accidental, corrupción, falla de disco, error de sincronización, cifrado por ransomware, eliminación deliberada o fallo de respaldo. También hay **exposición** sin pérdida y **exfiltración** sin indisponibilidad. No conviene agruparlo todo como 'robo de datos'.

Para cada repositorio crítico se documentan propietario, clasificación, retención, backup, prueba de restauración, cifrado, acceso, auditoría y plan de respuesta. En incidentes se determina qué se perdió, qué pudo copiarse, desde cuándo, qué evidencia existe y qué obligaciones de notificación aplican.

## 5.6 Vulnerabilidades de desarrollo de software

Los errores típicos abarcan autorización por objeto, inyección, deserialización insegura, configuraciones por defecto, dependencias no mantenidas, validaciones superficiales, falta de manejo de errores y gestión deficiente de secretos. Se reducen desde el diseño con revisión de amenazas, estándares de codificación, pruebas automatizadas, análisis de dependencias, revisión manual y observabilidad de producción.

### Matriz de gestión de amenazas

| Amenaza | Principal impacto | Controles recomendados | Indicador a vigilar | Responsable típico |
|---|---|---|---|---|
| Puerta de sala técnica sin autorización | Acceso a equipos | Control físico, registros y acompañamiento | Apertura y nuevo dispositivo | Seguridad física + redes |
| Caída de DNS interno | Indisponibilidad extendida | Redundancia, monitoreo, cambios probados | Timeouts y SERVFAIL | Infraestructura |
| Vulnerabilidad en firmware de router | Compromiso de plano de control | Gestión de exposición, parches, ACL de administración | Cambio config, login admin | Redes + vulnerabilidades |
| Roles excesivos en API | Lectura/cambio indebido | Autorización en servidor y tests | Acceso cruzado a objetos | Desarrollo + AppSec |
| Corrupción de datos | Integridad y disponibilidad | Constraints, backup, verificación y auditoría | Rechazos, divergencias, restore fallido | DBA + aplicación |
| Dependencia comprometida | Ejecución no deseada | SBOM, SCA, procedencia y CI seguro | Cambios inesperados de artefacto | Desarrollo + DevSecOps |

## 5.7 Gestión del riesgo aplicada

1. Identificar servicio y dependencias (sin olvidar personas y terceros).
2. Definir escenarios concretos, no solo categorías abstractas.
3. Evaluar consecuencias operativas, legales y técnicas.
4. Elegir tratamiento: mitigar, transferir, evitar o aceptar con aprobación formal.
5. Asignar dueño, fecha y evidencia de implementación.
6. Revisar si el riesgo cambió después de incidentes, nuevas vulnerabilidades o cambios del negocio.

La función del SOC es aportar evidencia de exposición, abuso y eficacia de detecciones; no necesariamente aprobar por su cuenta presupuestos ni cambios de infraestructura.

# 6. OWASP y seguridad de aplicaciones

**OWASP** significa *Open Worldwide Application Security Project*. Es una comunidad abierta que publica proyectos, documentación, herramientas y prácticas para mejorar la seguridad del software. No es una empresa que venda un único antivirus, ni el Top 10 es una certificación de que una aplicación es segura.

## 6.1 Historia de OWASP y sus proyectos

OWASP surgió en 2001 y con el tiempo desarrolló iniciativas conocidas: **Top 10**, **ASVS (Application Security Verification Standard)**, **Web Security Testing Guide**, **Cheat Sheet Series**, **SAMM (Software Assurance Maturity Model)**, **API Security Top 10**, **ZAP**, **Dependency-Check**, entre otras. Los proyectos persiguen fines distintos: concientizar, especificar controles verificables, guiar pruebas, mejorar programas organizacionales o dar herramientas de inspección.

| Recurso OWASP | Para qué sirve | Qué NO significa |
|---|---|---|
| Top 10:2025 | Visibilizar grandes categorías de riesgo web | No es una lista exhaustiva de todos los controles |
| ASVS 5.0 | Definir requisitos verificables de seguridad de aplicaciones | No corrige automáticamente una app |
| Web Security Testing Guide | Orientar metodología de pruebas | No autoriza pruebas contra terceros |
| Cheat Sheet Series | Guías por tema (validación, contraseñas, TLS, etc.) | No reemplaza diseño contextual |
| SAMM | Evaluar y mejorar madurez de seguridad de software | No es un escáner de vulnerabilidades |
| ZAP | Ayudar a analizar tráfico y seguridad web en entornos autorizados | Un hallazgo automático no equivale a incidente confirmado |
| Dependency-Check | Detectar dependencias potencialmente vulnerables | No garantiza ausencia de defectos de lógica |

### Metodología de trabajo recomendada

Para una aplicación crítica, primero modelo amenazas y límites de confianza; después establezco requisitos verificables (ASVS), reviso arquitectura y código, pruebo funciones y controles (WSTG y tests propios), verifico dependencias, paso a despliegue controlado y observo errores y alertas en producción. El Top 10 ayuda a priorizar conversaciones, pero no reemplaza un programa de seguridad.

## 6.2 Las diez categorías OWASP Top 10:2025

La edición **2025** es la versión publicada más reciente a diciembre de 2026. No debe confundirse con la clasificación de 2021: se amplió la cadena de suministro, se destacó el manejo de errores excepcionales y cambiaron algunas posiciones. Fuente: https://top10.owasp.org/2025/es/

### A01:2025 — Pérdida de control de acceso

**Qué significa:** Un usuario puede ver, modificar o ejecutar recursos fuera de sus permisos. Incluye problemas de autorización por objeto y fallos en límites de confianza.

**Ejemplo resuelto:** Un cliente cambia el identificador de una factura en una URL y la API entrega la factura de otro cliente. El hallazgo se trata como un defecto potencial de seguridad y se documenta con alcance, entorno, condiciones y efecto. La corrección se valida en un ambiente autorizado antes de desplegarse.

**Implementación defensiva:** Autorizar cada operación y objeto en servidor; mínimo privilegio; pruebas de acceso cruzado; denegar por defecto.

**Qué observaría Blue Team:** Aumento de accesos a IDs de distintos propietarios, 403 anómalos y cambios de permisos. El monitoreo puede ayudar a descubrir abuso o fallos, pero nunca sustituye corregir la causa raíz.

### A02:2025 — Configuración de seguridad incorrecta

**Qué significa:** Servicios o componentes expuestos por valores por defecto, políticas incompletas, cabeceras, permisos o errores de despliegue.

**Ejemplo resuelto:** Un entorno de pruebas termina disponible desde Internet con consola administrativa activa. El hallazgo se trata como un defecto potencial de seguridad y se documenta con alcance, entorno, condiciones y efecto. La corrección se valida en un ambiente autorizado antes de desplegarse.

**Implementación defensiva:** Baseline de configuración, IaC revisada, desactivar servicios innecesarios, revisión continua y segregación de entornos.

**Qué observaría Blue Team:** Nuevos puertos externos, cambios de configuración y endpoints de administración. El monitoreo puede ayudar a descubrir abuso o fallos, pero nunca sustituye corregir la causa raíz.

### A03:2025 — Fallas en la cadena de suministro de software

**Qué significa:** Riesgos en dependencias, herramientas de build, artefactos, repositorios y distribución.

**Ejemplo resuelto:** Un paquete de terceros incorporado en CI fue comprometido y su versión publicada incluye comportamiento inesperado. El hallazgo se trata como un defecto potencial de seguridad y se documenta con alcance, entorno, condiciones y efecto. La corrección se valida en un ambiente autorizado antes de desplegarse.

**Implementación defensiva:** SBOM, pinning, revisión de procedencia, controles de CI/CD, firma y respuesta rápida a avisos.

**Qué observaría Blue Team:** Publicaciones inesperadas, hash de artefacto alterado, nuevos dominios en pipeline. El monitoreo puede ayudar a descubrir abuso o fallos, pero nunca sustituye corregir la causa raíz.

### A04:2025 — Fallas criptográficas

**Qué significa:** Uso incorrecto de cifrado, algoritmos, claves, certificados o protección de datos.

**Ejemplo resuelto:** Una copia de base de datos con información sensible queda accesible y se almacenó sin cifrado efectivo. El hallazgo se trata como un defecto potencial de seguridad y se documenta con alcance, entorno, condiciones y efecto. La corrección se valida en un ambiente autorizado antes de desplegarse.

**Implementación defensiva:** TLS, cifrado de datos en reposo donde corresponde, KMS, rotación de claves y protocolos modernos.

**Qué observaría Blue Team:** Certificados vencidos, uso de algoritmos obsoletos, acceso irregular a claves. El monitoreo puede ayudar a descubrir abuso o fallos, pero nunca sustituye corregir la causa raíz.

### A05:2025 — Inyección

**Qué significa:** Los datos se interpretan como parte de comandos o consultas que deberían tener estructura independiente.

**Ejemplo resuelto:** Una API concatena un parámetro no confiable en una consulta SQL. El hallazgo se trata como un defecto potencial de seguridad y se documenta con alcance, entorno, condiciones y efecto. La corrección se valida en un ambiente autorizado antes de desplegarse.

**Implementación defensiva:** Consultas parametrizadas, APIs seguras, validación y encoding según contexto, permisos restringidos.

**Qué observaría Blue Team:** Errores de sintaxis inesperados, patrones de exploración y consultas anómalas. El monitoreo puede ayudar a descubrir abuso o fallos, pero nunca sustituye corregir la causa raíz.

### A06:2025 — Diseño inseguro

**Qué significa:** La aplicación carece de controles adecuados por cómo se diseñó el flujo de negocio, aunque el código esté bien implementado.

**Ejemplo resuelto:** Una recuperación de cuenta permite demasiados intentos sin límites ni controles de identidad. El hallazgo se trata como un defecto potencial de seguridad y se documenta con alcance, entorno, condiciones y efecto. La corrección se valida en un ambiente autorizado antes de desplegarse.

**Implementación defensiva:** Modelado de amenazas, casos de abuso, invariantes de negocio, límites y arquitectura revisada.

**Qué observaría Blue Team:** Abuso repetido de flujos legítimos, tasas o secuencias improbables. El monitoreo puede ayudar a descubrir abuso o fallos, pero nunca sustituye corregir la causa raíz.

### A07:2025 — Fallas de autenticación

**Qué significa:** Debilidades al demostrar identidad, gestionar sesiones o recuperar credenciales.

**Ejemplo resuelto:** La app conserva sesiones después de una revocación y permite accesos con tokens antiguos. El hallazgo se trata como un defecto potencial de seguridad y se documenta con alcance, entorno, condiciones y efecto. La corrección se valida en un ambiente autorizado antes de desplegarse.

**Implementación defensiva:** MFA adaptado a riesgo, gestión robusta de sesiones, revocación, protección de credenciales.

**Qué observaría Blue Team:** Logins irregulares, cambios de MFA, sesiones concurrentes extrañas. El monitoreo puede ayudar a descubrir abuso o fallos, pero nunca sustituye corregir la causa raíz.

### A08:2025 — Fallas en integridad de software o datos

**Qué significa:** Un sistema consume artefactos, actualizaciones o datos sin comprobar suficientemente su integridad y confianza.

**Ejemplo resuelto:** Un actualizador instala un paquete de origen no verificado como si fuera una versión oficial. El hallazgo se trata como un defecto potencial de seguridad y se documenta con alcance, entorno, condiciones y efecto. La corrección se valida en un ambiente autorizado antes de desplegarse.

**Implementación defensiva:** Firmas, verificación de integridad y procedencia, pipelines confiables, separación de roles.

**Qué observaría Blue Team:** Checksum no esperado, firma ausente o cambio sin aprobación. El monitoreo puede ayudar a descubrir abuso o fallos, pero nunca sustituye corregir la causa raíz.

### A09:2025 — Fallas en el registro, alerta y monitoreo de seguridad

**Qué significa:** Eventos críticos no se registran o no generan reacción adecuada, dejando la organización sin visibilidad.

**Ejemplo resuelto:** Una cuenta de administrador cambia permisos pero la acción no llega al SIEM. El hallazgo se trata como un defecto potencial de seguridad y se documenta con alcance, entorno, condiciones y efecto. La corrección se valida en un ambiente autorizado antes de desplegarse.

**Implementación defensiva:** Telemetría crítica, alertas accionables, tiempos sincronizados, retención, pruebas de detección.

**Qué observaría Blue Team:** Caída de ingesta, ausencia de eventos esperados, exceso de ruido. El monitoreo puede ayudar a descubrir abuso o fallos, pero nunca sustituye corregir la causa raíz.

### A10:2025 — Manejo inadecuado de condiciones excepcionales

**Qué significa:** Errores, fallas y estados inesperados provocan exposición, lógica insegura o un sistema que falla de modo abierto.

**Ejemplo resuelto:** Al no poder contactar el servicio de permisos, la API decide permitir la operación para mantener disponibilidad. El hallazgo se trata como un defecto potencial de seguridad y se documenta con alcance, entorno, condiciones y efecto. La corrección se valida en un ambiente autorizado antes de desplegarse.

**Implementación defensiva:** Fallar cerrado en controles sensibles, timeouts apropiados, errores controlados, pruebas de condiciones excepcionales.

**Qué observaría Blue Team:** Errores 5xx correlacionados con operaciones sensibles y comportamientos inconsistentes. El monitoreo puede ayudar a descubrir abuso o fallos, pero nunca sustituye corregir la causa raíz.

## 6.3 Comparación entre 2021 y 2025

La lista de 2025 no es un simple reordenamiento: **Software Supply Chain Failures** amplía el foco más allá de componentes vulnerables, y **Mishandling of Exceptional Conditions** entra como categoría nueva. La visibilidad en logs incorpora expresamente la dimensión de alertas. Para el material profesional es importante citar versión y fecha del Top 10, porque numeraciones de 2021 no son equivalentes a las de 2025.

## 6.4 Cómo convertir OWASP en tareas concretas

Un equipo revisa un endpoint `GET /pedidos/{id}`. Primero identifica propietario del objeto; comprueba autorización server-side; revisa parámetros y consulta; valida respuestas y errores; agrega pruebas automáticas para acceso a pedidos ajenos; verifica que los rechazos se registren sin filtrar datos. Esa secuencia junta A01, A05, A09 y A10 sin caer en la idea de 'pasar un escáner y dar por segura la aplicación'.

### Mapa OWASP a ciclo de desarrollo

```mermaid
flowchart LR
    A[Diseño: amenazas y abusos] --> B[ASVS: requisitos]
    B --> C[Codificación: controles]
    C --> D[Pruebas: WSTG, SAST, DAST, revisión]
    D --> E[Entrega: dependencias y firma]
    E --> F[Operación: logs y respuesta]
    F --> A
    G[OWASP Top 10: prioridades] -. orienta .-> A
```

# 7. Servicios de red y enrutamiento

Los **servicios** son funciones que una red ofrece (asignar direcciones, resolver nombres, transportar correo, gestionar equipos); los **protocolos** definen reglas de intercambio entre componentes; los **estándares** documentan cómo interoperar. El enrutamiento elige caminos entre redes; no hay que confundirlo con DNS, que traduce nombres, o DHCP, que entrega configuración.

## 7.1 Capas y dependencias

| Función | Protocolos típicos | Pregunta que responde |
|---|---|---|
| Enlace local | Ethernet, 802.1Q, ARP para IPv4 en LAN | ¿Cómo llego al siguiente salto local? |
| Red | IPv4/IPv6, ICMP/ICMPv6 | ¿A qué dirección de red y por qué camino? |
| Transporte | TCP, UDP, QUIC sobre UDP | ¿Cómo entrego flujos o datagramas a un servicio? |
| Infraestructura | DHCP, DNS, NTP | ¿Qué IP uso, cómo resuelvo un nombre, qué hora es? |
| Enrutamiento | RIP, OSPF, BGP | ¿Qué redes alcanzan qué vecinos y rutas? |
| Aplicación | HTTP, SSH, FTP, SMTP, POP3, IMAP, SNMP | ¿Qué acción o información intercambiamos? |

Un puerto conocido es una convención, no una prueba del protocolo real. HTTP puede correr en un puerto distinto a 80; una inspección SOC debe cruzar puertos, contexto, procesos y, cuando sea viable y lícito, metadatos de protocolo.

## 7.2 Enrutamiento estático y dinámico

En una red pequeña puede alcanzarse una subred con una ruta fija. Cuando la topología cambia a menudo, protocolos como RIP u OSPF difunden información para que routers calculen caminos. Las rutas reales se seleccionan según prefijos, métricas, preferencias administrativas y políticas del fabricante. **Un protocolo de enrutamiento no cifra por sí mismo el tráfico de los usuarios.**

| Alternativa | Ventaja | Límite |
|---|---|---|
| Ruta estática | Simple, predecible | Gestión manual y fallas ante cambios no previstos |
| RIP | Fácil de explicar e implementar en entornos acotados | Saltos limitados, convergencia y escala deficientes |
| OSPF | Estado de enlace, buena convergencia en redes empresariales | Diseño y operación más complejos |
| BGP | Políticas y escalabilidad entre sistemas autónomos | Alta criticidad de configuración y seguridad de rutas |

## 7.3 Ejemplo general: una PC abre una web

La estación obtiene su configuración por DHCP (si corresponde), consulta DNS para conocer la dirección del destino, selecciona gateway según su tabla de rutas, resuelve el próximo salto en la LAN, establece conectividad hacia el servidor y negocia TLS/HTTP. Si la hora está incorrecta, pueden fallar certificados y la correlación forense; si DNS está caído, el nombre puede no resolverse aunque exista conectividad IP.

```mermaid
sequenceDiagram
    participant PC as Equipo
    participant DHCP as DHCP
    participant DNS as Resolutor DNS
    participant GW as Router
    participant WEB as Servicio HTTPS
    PC->>DHCP: Configuración de red
    DHCP-->>PC: IP / máscara / gateway / DNS
    PC->>DNS: Consulta A/AAAA de ejemplo.test
    DNS-->>PC: Respuesta
    PC->>GW: Paquetes hacia destino
    GW->>WEB: Reenvío según rutas
    PC->>WEB: TCP/TLS o QUIC/TLS según servicio
    WEB-->>PC: Respuesta HTTP
```

# 8. Protocolos de infraestructura y control

## 8.1 DHCP — Dynamic Host Configuration Protocol

**Objetivo:** entregar parámetros de configuración IPv4 a clientes de forma automatizada y administrable: dirección IP, máscara, gateway, DNS, duración de concesión y otras opciones. **Documento base:** RFC 2131 y opciones en RFC 2132; DHCPv6 usa una familia distinta (RFC 8415). **Transporte habitual DHCPv4:** UDP 67 (servidor) y 68 (cliente).

### Cómo ocurre una concesión IPv4 (DORA)

1. **Discover:** un cliente sin configuración busca servidores DHCP, normalmente usando broadcast local.
2. **Offer:** uno o varios servidores proponen una dirección y parámetros de lease.
3. **Request:** el cliente solicita una oferta concreta; otros servidores pueden observar que no fueron elegidos.
4. **Acknowledgment:** el servidor confirma la concesión; el cliente aplica configuración y mantiene los tiempos de renovación.

No todos los intercambios son DORA completo: renovación y reconexión tienen variaciones. En redes de múltiples segmentos, un *DHCP relay* reenvía mensajes hacia un servidor ubicado en otra subred; no hace falta poner un servidor en cada VLAN.

```mermaid
sequenceDiagram
    participant C as Cliente
    participant S as Servidor DHCP
    C->>S: DHCPDISCOVER
    S-->>C: DHCPOFFER
    C->>S: DHCPREQUEST
    S-->>C: DHCPACK
```

**Qué lo distingue:** DHCP no resuelve nombres y no calcula rutas; **entrega configuración** que puede incluir direcciones DNS y gateway. En IPv6, la configuración puede usar SLAAC, DHCPv6 o una combinación, según diseño.

**Riesgos:** DHCP rogue que entrega gateway o DNS incorrectos, agotamiento de leases, pools superpuestos y conflictos de direccionamiento. **Defensa:** DHCP snooping en switches compatibles, puertos confiables bien elegidos, segmentación, inventario de reservas y alertas ante respuestas de servidores no autorizados. Una denegación general de broadcast puede romper el servicio legítimo.

**Caso:** una VLAN obtiene IP, pero el DNS configurado pertenece a un servidor desconocido. El equipo SOC comprueba leases, captura DHCP y topología; el hallazgo apunta a servidor DHCP no autorizado o cambio de configuración. Primero se identifica el origen y su impacto, luego redes bloquea el puerto o corrige confianza según procedimiento.

**Comandos de lectura:** Windows `ipconfig /all`; Linux `ip addr`, `ip route`, `resolvectl status` si está disponible. El campo gateway es tan importante como la IP asignada.

## 8.2 DNS — Domain Name System

**Objetivo:** traducir nombres y otros datos de servicios en registros distribuidos. **Bases:** RFC 1034 y RFC 1035, con ampliaciones posteriores. **Transporte:** UDP/TCP 53 tradicionalmente; DNS-over-TLS usa 853 y DNS-over-HTTPS encapsula consultas mediante HTTPS cuando está habilitado. Resolver un nombre no autentica automáticamente a su propietario.

### Componentes

- **Stub resolver:** cliente del sistema que pregunta a un servidor recursivo.
- **Resolver recursivo:** obtiene o recupera de caché la respuesta para el cliente.
- **Servidor autoritativo:** responde según la zona que administra.
- **Zona y delegación:** parte de un espacio jerárquico delegada a servidores responsables.
- **TTL:** tiempo de caché orientativo para registros, no garantía de actualización inmediata.

### Consulta paso a paso

1. Una aplicación necesita la IP de `www.ejemplo.test`.
2. El sistema consulta su caché y su configuración de resolución.
3. Si necesita preguntar, el recursivo sigue delegaciones y obtiene respuesta autoritativa o un error.
4. Entrega A (IPv4) o AAAA (IPv6), o un CNAME que requiere seguir el alias según reglas.
5. El cliente usa esa información para intentar conectarse; DNS por sí solo no abre HTTP ni garantiza que el sitio responda.

| Registro | Finalidad | Ejemplo conceptual |
|---|---|---|
| A / AAAA | Nombre a IPv4 / IPv6 | `app` → dirección |
| CNAME | Alias de un nombre | `www` → `sitio` |
| MX | Servidores de recepción de correo | prioridad y host |
| NS | Delegación / servidores de nombres | servidores de zona |
| TXT | Texto usado por múltiples servicios | políticas SPF, verificaciones |
| PTR | Resolución inversa | IP → nombre |
| SOA | Datos de autoridad de zona | serial y temporizadores |
| CAA | Política de autoridades de certificación | emisores permitidos |

**DNSSEC** agrega autenticación de origen e integridad a datos DNS firmados y validados; no oculta consultas ni cifra tráfico. DoH y DoT protegen el transporte entre ciertos componentes, pero tampoco sustituyen DNSSEC ni la seguridad del endpoint.

**Diagnóstico práctico:** `dig nombre A`, `dig +trace nombre`, `nslookup nombre`, `resolvectl query nombre`. Cuando una aplicación 'no tiene Internet', probar por nombre y por IP ayuda a separar resolución DNS de conectividad IP.

**Riesgos:** cambios de zona no autorizados, secuestro de dominios, respuestas falsas en ciertas condiciones, errores de caché, DNS tunneling y exfiltración. **Blue Team:** analizar consultas NXDOMAIN, dominios nuevos, tamaños, ritmos, hosts y proceso origen. Una consulta inusual no demuestra por sí sola malware.

## 8.3 ICMP — Internet Control Message Protocol

**Objetivo:** comunicar errores y condiciones de operación en IP. **ICMPv4:** RFC 792 con extensiones; **ICMPv6:** RFC 4443 y funciones fundamentales de IPv6. No usa puertos TCP/UDP porque es un protocolo de control de la capa de red.

**Echo Request/Reply** sustentan `ping`, pero ICMP también informa *Destination Unreachable*, *Time Exceeded* y otros mensajes. `traceroute` o `tracert` aprovechan respuestas TTL/hop limit agotado según implementación. Un equipo que no responde ping puede tener el servicio real disponible; puede filtrar ICMP selectivamente.

| Tipo de mensaje | Qué indica | Interpretación operativa |
|---|---|---|
| Echo Request / Reply | Prueba de conectividad | No confirma que DNS, HTTP o la app estén sanos |
| Destination Unreachable | Ruta, destino o condición no alcanzable | Revisar redes, firewalls y tipo/código específico |
| Time Exceeded | Límite de saltos agotado | Ayuda a diagnosticar rutas y bucles |
| Packet Too Big (ICMPv6) | Necesidad de ajustar tamaño | Clave para Path MTU Discovery en IPv6 |
| Redirect | Sugerencia de mejor ruta local | Tratar con precaución por seguridad |

Bloquear absolutamente todo ICMP puede complicar PMTUD y diagnóstico, especialmente en IPv6. La recomendación es filtrar según riesgo y función, no eliminarlo indiscriminadamente.

**Caso:** una VPN conecta, pero descargas grandes se congelan y las pequeñas funcionan. Se investiga Path MTU Discovery y mensajes ICMP necesarios, antes de culpar a la aplicación.

## 8.4 RIP — Routing Information Protocol

**Objetivo:** distribuir rutas entre routers mediante un protocolo de vector distancia. **RIPv2:** RFC 2453, usa UDP 520; RIPng para IPv6: RFC 2080, UDP 521. Su métrica principal es cantidad de saltos: **16 se considera inalcanzable**, por lo que no escala bien a redes grandes.

### Funcionamiento

1. Cada router mantiene rutas conocidas y sus distancias.
2. Comparte actualizaciones con vecinos según la versión y el diseño.
3. Los vecinos suman costo de salto y comparan alternativas.
4. Las rutas cambian cuando llegan actualizaciones o expiran temporizadores.
5. Técnicas como split horizon, route poisoning y hold-down ayudan a reducir bucles, aunque no eliminan todas las limitaciones de convergencia.

**Qué lo diferencia:** RIP calcula por saltos, mientras OSPF usa una base de datos de estado de enlace y un algoritmo de camino más corto. BGP prioriza políticas entre sistemas autónomos. RIP no es adecuado para toda red moderna por simpleza solamente; hay que evaluar convergencia, compatibilidad y seguridad.

**Caso:** dos rutas están disponibles, una de 2 saltos y otra de 3, pero la de 2 tiene enlace muy lento. RIP puede preferirla porque su métrica no incorpora ancho de banda. Ese resultado no es un error del algoritmo, sino una limitación de su criterio.

**Defensa:** restringir interfaces y vecinos, autenticar donde esté soportado y revisar rutas anunciadas. La autenticación del protocolo no sustituye segmentación ni monitoreo del plano de control.

## 8.5 NTP — Network Time Protocol

**Objetivo:** sincronizar relojes de equipos a través de una red. **NTPv4:** RFC 5905, con extensiones posteriores; suele usar UDP 123. Su diseño contempla jerarquías de referencias de tiempo y estimación de offset y retardo.

### Por qué importa en seguridad

Un log a las 11:03 de un servidor y otro a las 11:01 de un firewall podrían describir la misma secuencia si sus relojes no están sincronizados. Certificados TLS, Kerberos, expiración de tokens, correlación SIEM y análisis forense dependen de tiempo suficientemente confiable.

### Qué ocurre en una sincronización simplificada

El cliente y el servidor intercambian marcas temporales. El cliente estima retardo de red y diferencia de reloj, filtra mediciones y ajusta gradualmente su tiempo conforme a implementación y configuración. No es simplemente 'copiar la hora del servidor' sin considerar latencia.

**NTS (Network Time Security)**, definido en RFC 8915, protege aspectos del intercambio NTP usando mecanismos criptográficos. Conviene valorar soporte y arquitectura, especialmente para referencias críticas. En redes administradas se definen fuentes confiables, redundancia y monitoreo de desvíos.

**Comandos:** Windows `w32tm /query /status`; Linux `timedatectl`, `chronyc tracking` si se usa chrony. Nunca reconfiguraría el reloj de un servidor productivo durante una investigación sin coordinación, porque se altera la línea temporal.

### Comparación DHCP / DNS / ICMP / RIP / NTP

| Protocolo | Pregunta central | Puerto habitual | Mensaje o elemento clave | Riesgo destacado |
|---|---|---|---|---|
| DHCPv4 | ¿Qué configuración IP recibo? | UDP 67/68 | Discover/Offer/Request/ACK | Servidor no autorizado |
| DNS | ¿Qué significa este nombre? | UDP/TCP 53 | Consulta y RR | Respuesta o configuración alterada |
| ICMP | ¿Qué pasa con la conectividad IP? | No usa puerto | Echo, unreachable, time exceeded | Abuso o filtrado que rompe diagnóstico |
| RIPv2 | ¿Qué rutas conocen mis vecinos? | UDP 520 | Anuncios y métrica de saltos | Rutas incorrectas/insuficiente convergencia |
| NTP | ¿Qué hora debe tener el sistema? | UDP 123 | Intercambio temporal | Tiempos manipulados o desalineados |

# 9. Administración remota y transferencia segura

## 9.1 Telnet

**Telnet** es un protocolo histórico de terminal remota, estandarizado en RFC 854 y documentos relacionados. Habitualmente utiliza TCP 23. Permite interacción con un terminal virtual, pero **no protege de manera nativa la confidencialidad de credenciales ni del contenido**. Por eso no es una opción adecuada para administrar sistemas modernos sobre redes no confiables.

El modelo clásico es cliente → conexión TCP → negociación de opciones de terminal → intercambio de comandos y respuestas. El problema no reside en la terminal en sí, sino en que el tráfico no está cifrado ni autenticado con garantías modernas. Si se necesita acceso interactivo, se prefiere SSH. Algunos equipos antiguos solo exponen Telnet; en esos casos corresponde un plan de retiro, aislamiento estricto, acceso excepcional controlado y monitoreo.

**Situación Blue Team:** un firewall registra TCP 23 desde una VLAN de usuarios hacia un switch de infraestructura. Antes de concluir compromiso, se comprueba si existe un equipo legado y un cambio autorizado. Si no lo hay, se investiga quién inició la sesión, su resultado y los permisos de administración.

## 9.2 SSH — Secure Shell

**SSH** permite autenticación y comunicación cifrada para administración remota, túneles y subsistemas. SSHv2 se describe en RFC 4251 y RFC 4252/4253/4254 y ampliaciones. Su puerto convencional es TCP 22.

### Cómo comienza una sesión, paso a paso

1. Cliente y servidor establecen transporte TCP.
2. Intercambian identificación de versión SSH y capacidades.
3. Negocian algoritmos de intercambio de claves, cifrado, integridad y otros parámetros.
4. El cliente verifica la **clave de host** del servidor, paso fundamental para no confiar ciegamente en un impostor.
5. Se establece un canal cifrado y autenticado.
6. Se autentica el usuario, por ejemplo con clave pública o con otro mecanismo habilitado.
7. Se abre canal de shell, ejecución de comando o subsistema como SFTP, según autorización.

La primera conexión puede mostrar una clave de host desconocida; aceptarla sin una verificación independiente no es una buena costumbre operativa. Cambios inesperados en claves de host deben investigarse, aunque hay cambios legítimos por reinstalación o rotación.

### Administración segura de SSH

Preferir cuentas individuales, claves fuertes protegidas, autenticación adicional donde corresponda, restricciones de usuarios y origen, permisos correctos de `authorized_keys`, registros y gestión de claves revocadas. Deshabilitar login directo de root si el entorno lo permite, usar `sudo` con trazabilidad y revisar exposición a Internet. No hay un único parámetro que resuelva todos los riesgos.

```bash
# Consultas de lectura en un equipo propio/autorizado
ssh -V
ssh -G servidor.ejemplo.test | head -n 25
# Servidor Linux con systemd (si existe el servicio):
systemctl status sshd
journalctl -u sshd --since '1 hour ago'
```

**Importante:** el nombre de servicio puede ser `ssh` o `sshd`. La política real de algoritmos depende de la versión de OpenSSH o implementación, y debe revisarse contra documentación vigente antes de copiar opciones.

## 9.3 SCP — Secure Copy y sus matices

`scp` es una utilidad para copiar archivos usando SSH. En versiones modernas de OpenSSH, el cliente `scp` utiliza normalmente **SFTP como protocolo de transferencia por defecto**, aunque mantiene una interfaz de comandos familiar; opciones de compatibilidad pueden usar el protocolo SCP legado. No debe asumirse que todo `scp` ejecuta exactamente el mismo protocolo internamente.

```bash
# Copia de un informe no sensible hacia un servidor autorizado
scp reporte.txt analista@servidor.ejemplo.test:/home/analista/reportes/
```

La sesión hereda la autenticación y protección del transporte SSH, pero la seguridad final también depende de permisos del destino, protección de claves y verificación de host. Se recomienda evitar copiar evidencia original sobre archivos existentes sin preservar integridad y cadena de custodia.

## 9.4 SFTP, FTPS y SCP no son sinónimos

| Tecnología | Cómo funciona | Puerto habitual | Ventaja | Precaución |
|---|---|---|---|---|
| Telnet | Terminal sin cifrado nativo | TCP 23 | Legado y diagnóstico histórico | No usar para administración sensible moderna |
| SSH | Transporte seguro, autenticación y canales | TCP 22 | Terminal y túneles seguros | Validar clave de host y administrar llaves |
| SCP actual en OpenSSH | Cliente de copia que suele apoyarse en SFTP | TCP 22 | Interfaz simple | Revisar versión y permisos |
| SFTP | Subsistema de transferencia sobre SSH | TCP 22 | Lista, transfiere y administra archivos | No confundir con FTP |
| FTP | Control y datos separados, sin cifrado nativo | TCP 21 + datos | Compatibilidad legado | Migrar o aislar; no enviar secretos en claro |
| FTPS | FTP protegido con TLS | TCP 21 o 990 según modalidad y datos | Compatibilidad con ecosistema FTP | Configuración de certificados y canales de datos |

### Ejemplo de decisión

Un proveedor necesita entregar reportes diarios. Si ambas partes soportan SFTP, es una opción razonable con cuenta restringida, directorio limitado, rotación de claves y monitoreo de transferencias. Si solo soporta FTP en claro, la elección no debería justificarse con 'siempre funcionó': se documenta el riesgo y se propone migración o un canal compensatorio controlado.

# 10. Monitoreo, web, transferencia y correo

## 10.1 SNMP — Simple Network Management Protocol

**Objetivo:** consultar y administrar parámetros de dispositivos de red y recibir notificaciones. El marco SNMPv3 se describe en RFC 3411–3418; UDP 161 se usa tradicionalmente para consultas y UDP 162 para traps/informs. Es un protocolo de gestión de dispositivos, no un mecanismo de routing.

### Componentes internos

- **Manager / sistema de gestión:** solicita métricas y recibe avisos.
- **Agente:** software en router, switch, UPS, impresora u otro equipo que expone información administrada.
- **MIB:** modelo organizado de objetos gestionables.
- **OID:** identificador jerárquico de cada objeto.
- **GET / GETNEXT / GETBULK:** formas de consultar objetos.
- **SET:** modificación de objetos permitidos; por su impacto se limita estrictamente.
- **Trap:** notificación no solicitada y normalmente no confirmada.
- **Inform:** notificación con confirmación a nivel de aplicación.

### Ejemplo concreto

Un monitor consulta contadores de octetos de una interfaz. Para estimar tasa, lee el contador dos veces y calcula diferencia dividido por segundos transcurridos. Debe contemplar ancho del contador, reinicios y wraps. Un valor elevado puede deberse a backup legítimo o saturación; el contador no identifica por sí solo una intrusión.

SNMPv1 y v2c suelen utilizar **community strings**, que no equivalen a autenticación robusta cifrada. SNMPv3 ofrece modelos de seguridad con autenticación y privacidad (por ejemplo authPriv), sujetos a configuración y soporte. La práctica defensiva es preferir SNMPv3 con autenticación y privacidad, permitir solo managers autorizados y restringir capacidades SET.

**Ejemplo SOC:** saltan alertas de cambio de configuración en un switch y aumento de errores de interfaz. Se revisan traps, syslog, historial de cambios, usuario administrador y estado físico. Traps ayudan a detectar; para reconstruir causa se necesitan otras fuentes.

## 10.2 HTTP — Hypertext Transfer Protocol

**Objetivo:** intercambio de representaciones y operaciones entre clientes y servidores mediante un modelo solicitud/respuesta. **Estándares HTTP Semantics:** RFC 9110; HTTP/1.1 RFC 9112, HTTP/2 RFC 9113 y HTTP/3 RFC 9114. HTTP y HTTPS no son protocolos totalmente distintos: HTTPS es HTTP protegido mediante TLS (o TLS sobre QUIC en HTTP/3). Puertos habituales 80 y 443.

### Anatomía de una solicitud

```http
GET /api/productos/42 HTTP/1.1
Host: tienda.ejemplo.test
Accept: application/json
Authorization: Bearer <TOKEN_OCULTO>

```

La solicitud tiene método, URI, versión según variante, cabeceras y, cuando corresponde, cuerpo. La respuesta tiene código de estado, cabeceras y cuerpo. Un `GET` debería tener semántica de lectura; un `POST` suele solicitar procesamiento; `PUT` se asocia a reemplazo y `PATCH` a modificación parcial; `DELETE` expresa eliminación. Es importante distinguir **semántica** de implementación real.

### Códigos de respuesta

| Familia | Significado general | Ejemplos |
|---|---|---|
| 1xx | Informativo | 100 Continue |
| 2xx | Éxito | 200 OK, 201 Created, 204 No Content |
| 3xx | Redirección | 301, 302, 304 |
| 4xx | Problema del lado de la solicitud / autorización | 400, 401, 403, 404, 429 |
| 5xx | Fallo al satisfacer solicitud en servidor/intermediario | 500, 502, 503, 504 |

**401 vs 403:** 401 indica falta de credenciales válidas para el recurso y se vincula al desafío de autenticación; 403 significa que el servidor entiende la solicitud pero se niega a autorizarla. Son conceptos importantes al analizar logs.

### HTTP/1.1, HTTP/2 y HTTP/3

HTTP/1.1 tiene una representación textual característica de mensajes; HTTP/2 incorpora frames binarios y multiplexación; HTTP/3 funciona sobre QUIC, habitualmente UDP 443. Los tres mantienen la semántica HTTP fundamental, pero cambian su transporte y mecanismos de sesión. Un firewall que solo mira TCP 443 puede pasar por alto HTTP/3, según diseño y capacidad de inspección.

### Cookies, sesiones, caché y TLS

Cookies como `Secure`, `HttpOnly` y `SameSite` ayudan a reducir determinados riesgos, pero no arreglan autorización rota. `Cache-Control` resulta importante para evitar almacenamiento inapropiado de respuestas sensibles. TLS protege confidencialidad e integridad en tránsito entre extremos de la sesión, pero una app puede igualmente devolver datos no autorizados por lógica insegura.

**Ejemplo resuelto:** hay 300 respuestas `403` ante IDs de recursos consecutivos desde una misma sesión en dos minutos. El patrón es compatible con enumeración; no prueba que se haya logrado leer datos. Se revisan respuestas 2xx cercanas, controles de autorización y cuenta origen. El remediador comprueba que los IDs ajenos se rechacen siempre.

## 10.3 FTP — File Transfer Protocol

**Estándar base:** RFC 959. **Objetivo:** transferir archivos y listar contenidos mediante un canal de control y otro de datos. El canal de control suele usar TCP 21; el de datos se establece según modo activo o pasivo. Históricamente, FTP no cifra las credenciales ni el contenido.

### Activo frente a pasivo

En **modo activo**, el servidor inicia una conexión de datos hacia el cliente según información negociada. En **modo pasivo**, el servidor anuncia un endpoint y el cliente inicia también la conexión de datos, lo que suele ser más sencillo frente a NAT y firewalls modernos. Las reglas de firewall deben considerar ambos canales y puertos dinámicos.

**FTPS** añade TLS a FTP y requiere diseño de certificados y conexiones de datos. **SFTP** es otra tecnología sobre SSH, con protocolo distinto. Confundirlas causa fallas de integración y políticas incompletas.

### Caso operativo

Un proveedor afirma que el puerto 21 responde, pero las transferencias fallan. El control FTP puede funcionar mientras el canal de datos queda bloqueado por NAT/firewall. El diagnóstico correcto observa negociación PASV/EPSV o PORT/EPRT, canales y permisos, en lugar de asumir que el servidor completo está caído.

## 10.4 Correo electrónico: roles de SMTP, POP3, IMAP y MIME

La arquitectura del correo tiene varias capas: un **cliente** crea un mensaje; **SMTP** participa en envío y transferencia; **POP3/IMAP** permiten acceso a casillas; **MIME** describe cómo representar estructuras y adjuntos dentro de los mensajes. MIME no es un protocolo de transporte ni 'otro tipo de servidor de correo'.

### SMTP — envío y retransmisión

**Objetivo:** transferir mensajes entre agentes y aceptar envíos según políticas. **RFC moderno de SMTP:** RFC 5321 (y extensiones). TCP 25 es común entre servidores; TCP 587 se utiliza habitualmente para submission autenticado (RFC 6409); TCP 465 para submission sobre TLS implícito (RFC 8314). El servidor puede resolver registros MX del dominio destino mediante DNS.

```text
Cliente -> servidor de envío autenticado -> servidor remitente
     -> resolución MX -> servidor destino -> buzón
                                    -> cliente POP3/IMAP
```

**SPF, DKIM y DMARC** son mecanismos relacionados con autenticación de correo y política del dominio, pero no garantizan que un mensaje sea benigno. SPF evalúa autorización del servidor remitente; DKIM verifica firma de ciertos elementos; DMARC usa alineación e indica política de tratamiento. Una cuenta legítima comprometida puede enviar phishing con autenticación de dominio correcta.

### POP3 — descarga de mensajes

**POP3**, RFC 1939, fue diseñado para recuperar mensajes de un buzón con un modelo sencillo. Puerto 110 y 995 cuando se usa TLS implícito. En el uso clásico, un cliente consulta estado, obtiene mensajes y puede marcar eliminación según comportamiento configurado. Algunos clientes conservan copias en servidor, por lo que 'POP3 siempre borra el correo' es una simplificación falsa.

Ejemplo de flujo conceptual: conexión → autorización → consulta LIST/STAT → RETR de mensajes → posibles DELE → QUIT para finalizar según estado. Para investigar faltantes de correo, revisar configuración del cliente es importante.

### IMAP — sincronización de buzones

**IMAP4rev2**: RFC 9051 (históricamente IMAP4rev1 RFC 3501), normalmente TCP 143 con STARTTLS o TCP 993 con TLS implícito. Permite consultar carpetas, estado y banderas, sincronizar cambios y trabajar con el buzón almacenado en servidor.

A diferencia de POP3, IMAP se orienta a múltiples clientes y gestión de estado remoto. Existen comandos como SELECT, FETCH, SEARCH, STORE y UID según versión y capacidades. Deben tratarse con seguridad las credenciales, el transporte y permisos de buzones compartidos.

### MIME — estructura y contenido

**MIME (Multipurpose Internet Mail Extensions)** usa cabeceras como `MIME-Version`, `Content-Type`, `Content-Transfer-Encoding` y `Content-Disposition` para representar texto, HTML, archivos adjuntos y mensajes multiparte; documentos base RFC 2045–2049 y extensiones.

```text
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary="abc123"

--abc123
Content-Type: text/plain; charset=utf-8

Informe adjunto.
--abc123
Content-Type: application/pdf
Content-Disposition: attachment; filename="informe.pdf"
Content-Transfer-Encoding: base64

[CONTENIDO_BASE64_DE_EJEMPLO]
--abc123--
```

`base64` **no cifra**: es una codificación. Un adjunto declarado PDF puede contener bytes inesperados y debe verificarse por contenido, políticas y análisis defensivo. Las cabeceras pueden mentir; la confianza se construye con controles adicionales.

### POP3 frente a IMAP

| Aspecto | POP3 | IMAP |
|---|---|---|
| Enfoque | Recuperación de mensajes | Sincronización y gestión del buzón remoto |
| Uso con múltiples dispositivos | Menos expresivo para sincronizar estado | Especialmente adecuado |
| Carpetas y banderas remotas | Limitado | Soporte amplio |
| Puerto TLS implícito | 995 | 993 |
| Puerto habitual sin TLS implícito | 110 | 143 |
| Buenas prácticas | TLS, autenticación sólida, política de retención | TLS, autenticación sólida, acceso mínimo |

### Investigaciones de correo habituales

Un analista recibe aviso de email con adjunto sospechoso. Identifica `Message-ID`, remitente visible y envelope, cabeceras `Received`, resultados SPF/DKIM/DMARC, URLs, hashes de adjuntos, usuarios receptores y actividad posterior. Si un archivo se descargó, eso no prueba ejecución; hace falta endpoint/EDR y evidencia adicional. Si un mensaje fue autenticado por DKIM, no significa que el remitente humano sea confiable.

### Mapa de servicios relacionados

```mermaid
flowchart TD
    U[Usuario] --> A[Cliente de correo]
    A -->|SMTP Submission| S[Servidor de salida]
    S -->|DNS MX| D[DNS]
    S -->|SMTP| T[Servidor destino]
    T --> M[(Buzón)]
    M -->|IMAP o POP3| A
    X[MIME: estructura / adjuntos] -. describe contenido .-> A
    X -. describe contenido .-> S
```

# 11. Protocolos complementarios

Además de la lista principal, hay protocolos cuya función aparece continuamente durante el troubleshooting y el análisis de incidentes.

| Protocolo | Propósito | Documento/estándar de referencia | Uso y cuidado defensivo |
|---|---|---|---|
| ARP | Asociar IPv4 y MAC en un segmento local | RFC 826 | Revisar cambios ARP inusuales; DHCP snooping/DAI cuando corresponda |
| ICMPv6 + NDP | Descubrimiento de vecinos, routers y errores IPv6 | RFC 4861, 4443 | No bloquear mensajes imprescindibles para funcionamiento IPv6 |
| TCP | Transporte orientado a conexión y control de flujo | RFC 9293 | Analizar handshake, retransmisiones y estados; no asumir cifrado |
| UDP | Transporte por datagramas sin garantía de entrega propia | RFC 768 | Frecuente en DNS, DHCP, NTP, QUIC |
| TLS 1.3 | Cifrado y autenticación de canal | RFC 8446 | Validación de certificados, configuración y ciclo de claves |
| OSPFv2 | Enrutamiento interior por estado de enlace | RFC 2328 | Proteger vecindades, monitorear LSAs y cambios de topología |
| BGP-4 | Enrutamiento interdominio por políticas | RFC 4271 | Filtrado de prefijos, RPKI y monitoreo de anuncios |
| LDAP | Acceso a servicios de directorio | RFC 4511 | Preferir canales protegidos y controles de identidad |
| SMB | Acceso a archivos y servicios compartidos | Especificaciones Microsoft SMB | Revisar versiones y opciones de firma/cifrado |
| RDP | Escritorio remoto | Especificaciones Microsoft RDP | MFA por gateway, acceso restringido, monitoreo |
| Syslog | Transporte de mensajes de eventos | RFC 5424; TLS RFC 5425 | Integridad de línea temporal, transporte protegido y retención |
| Syslog sobre UDP | Entrega de registros por datagramas | RFC 5426 | Posibles pérdidas, falsificación y falta de confirmación |

## 11.1 Qué revisar cuando algo falla

Si no hay dirección IP, empezar por interfaz, VLAN, DHCP o configuración manual. Si hay IP pero no se resuelve nombre, revisar DNS, no la contraseña de aplicación. Si el nombre resuelve y la conexión falla, verificar rutas, firewall, transporte y puerto. Si TLS falla, revisar hora, certificados y nombres. Si HTTP responde 403, investigar autorización y no asumir automáticamente una falla de conectividad. Esta secuencia evita reiniciar equipos sin entender el problema.

## 11.2 Diagrama de troubleshooting

```mermaid
flowchart TD
    A[Servicio no funciona] --> B{IP y enlace correctos?}
    B -- No --> C[Interfaz / VLAN / DHCP / IP]
    B -- Sí --> D{DNS resuelve?}
    D -- No --> E[Resolver / autoridad / caché]
    D -- Sí --> F{Ruta y transporte llegan?}
    F -- No --> G[Routing / firewall / puertos / MTU]
    F -- Sí --> H{TLS y autenticación?}
    H -- No --> I[Certificado / hora / identidad]
    H -- Sí --> J[Aplicación / autorización / BD / dependencias]
```

# 12. Implementación operativa y rutina Blue Team

La teoría empieza a ser útil cuando se convierte en una rutina que otra persona puede repetir. No significa hacer todo manualmente todos los días. La mayor parte se automatiza con inventario, controles de configuración, monitoreo y tickets; el analista interviene donde aparece una desviación o hay que tomar una decisión.

## 12.1 Un turno de mañana orientado a defensa de red

**08:00 — Estado de servicios.** Revisar alertas críticas abiertas, estado de DNS/DHCP/NTP, disponibilidad de aplicaciones, caída de telemetría y cambios programados. Una alerta de 'servidor no responde' puede venir de DNS y afectar una aplicación sana.

**08:30 — Cambios de infraestructura.** Comparar modificaciones de rutas, firewall, DNS, políticas SSH, certificados, agentes y releases contra tickets autorizados. No todo cambio inesperado es malicioso, pero debe tener responsable.

**09:15 — Tráfico y accesos.** Investigar autenticaciones privilegiadas, uso de Telnet/FTP donde no debería existir, nuevos managers SNMP, consultas DNS atípicas y errores persistentes de aplicaciones.

**10:30 — Datos e integridad.** Contrastar fallos de constraints, importaciones, discrepancias de checksum, resultados de backup, jobs de restauración y versiones desplegadas. Un cambio de datos legítimo puede ser un error de negocio y aun así necesitar corrección urgente.

**12:00 — Coordinación.** Comunicación con redes, DBA, desarrollo, infraestructura y responsables del servicio. Cada equipo tiene atribuciones diferentes: SOC investiga y recomienda; el dueño técnico implementa según autorizaciones.

**15:30 — Cierre y entrega.** Dejar qué se comprobó, qué no, dónde está la evidencia, qué acciones se autorizaron y quién necesita continuar. Un ticket que dice 'se revisó' no sirve para una investigación posterior.

## 12.2 Matriz de respuesta por problema

| Síntoma | Primera comprobación | Riesgo | Acción coordinada |
|---|---|---|---|
| IPs erróneas en VLAN | Concesiones y respuestas DHCP | Rogue DHCP / misconfiguración | Redes revisa snooping y puerto |
| Errores DNS generalizados | Resolver, TTL, autoridad y cambios | Indisponibilidad / redirección | Infraestructura recupera resolución |
| Hora desplazada | NTP y offsets de hosts | Fallas Kerberos, certs y forense | Plataforma corrige tiempo con control de cambios |
| SNMP con manager nuevo | Origen, usuario y configuración | Acceso a telemetría/configuración | Redes restringe gestión |
| Nuevas sesiones Telnet | Equipos y credenciales implicadas | Exposición de administración | Plan de migración, reducción de acceso |
| Muchas respuestas HTTP 403 | IP/usuario/URI/tiempo | Enumeración / error de permisos | AppSec valida autorización |
| Restricción de BD falla | Constraint, transacción y release | Inconsistencia de datos | DBA + desarrollo corrigen y reconcilian |
| Backup exitoso pero restore falla | Integridad y pruebas | No recuperación | Infraestructura corrige plan y retención |

## 12.3 Indicadores y evidencia útil

Métricas de disponibilidad por servicio, éxito real de operaciones, desvío horario, edad de parches críticos, número de accesos privilegiados, porcentaje de activos cubiertos por logs, éxito de restauraciones, resultados de pruebas de autorización, latencia de DNS y porcentaje de respuestas DHCP desde fuentes permitidas. La buena métrica tiene dueño y método de cálculo; medir cantidad de alertas sin calidad puede incentivar ruido en vez de seguridad.

## 12.4 Qué no haría sin autorización

No cambiaría rutas en un core switch, reiniciaría un DNS crítico, deshabilitaría una cuenta ejecutiva, borraría un archivo sospechoso ni sobrescribiría una base productiva solamente por una alarma. Primero preservaría datos de diagnóstico, evaluaría impacto y conseguiría el nivel de aprobación definido. Hay emergencias que requieren actuar rápido; justamente por eso los playbooks deberían establecer de antemano qué acciones están preautorizadas y cuáles requieren escalamiento.

## 12.5 Caso integrador: portal caído, DNS erróneo y cambios recientes

**Situación sintética:** usuarios reportan que el portal dejó de responder después de un despliegue. En monitoreo, el servidor web está sano y responde por IP, pero `portal.ejemplo.test` devuelve otra dirección desde un resolver interno. Hubo un cambio de zona DNS autorizado a las 09:10, pero el valor cargado fue incorrecto.

**Resolución:** se compara respuesta autoritativa, caché del recursivo y ticket; se identifica error de configuración y se revierte por procedimiento. El SOC documenta tiempos, equipos afectados, si hubo desvíos hacia un destino ajeno y la diferencia entre indisponibilidad y posible redirección maliciosa. No se afirma ataque cuando la evidencia disponible respalda un error operativo.

<!-- Ampliación de referencia: los apartados siguientes expanden conceptos sin reemplazar los informes originales. -->

# 13. Informes profesionales Blue Team

Los siguientes tres informes son **simulaciones con datos inventados**. Están redactados como si fueran entregables operativos reales, pero no deben presentarse como incidentes ejecutados o atendidos por una empresa. Las direcciones de ejemplo pertenecen a espacios reservados para documentación.

## Informe Blue Team 01 — Servicio DHCP no autorizado en una red de usuarios

**ID:** BT-SIM-001  
**Clasificación:** Actividad de infraestructura no autorizada / riesgo de redirección de tráfico  
**Fecha del escenario:** 2026-12-10  
**Entorno:** Empresa ficticia, VLAN 30, sede central  
**Estado:** Investigación completada en simulación; acciones propuestas sujetas a autorización

### Resumen ejecutivo

Se identificaron concesiones DHCP en VLAN 30 que asignaban un resolvedor DNS fuera del inventario autorizado. Varios puestos presentaron errores intermitentes de resolución de nombres. La evidencia sintética conecta respuestas DHCP con un puerto de acceso que tenía conectado un equipo no inventariado. No se observó en el dataset evidencia suficiente para afirmar robo de información, aunque la configuración permitía redirigir consultas de nombres y justificaba una intervención coordinada.

### Cronología y evidencias

| Hora UTC | Fuente | Evento observado | Relevancia |
|---|---|---|---|
| 12:04:10 | Monitor DHCP | Oferta desde 192.0.2.77 | No pertenece a la lista de servidores autorizados |
| 12:04:11 | Captura de red | Opción 6 ofrece DNS 192.0.2.77 | Cambia el resolvedor efectivo de clientes |
| 12:05:02 | Switch SW-AC-03 | MAC nueva en Gi1/0/18 | Punto físico potencial del origen |
| 12:07:20 | Helpdesk | Cinco usuarios reportan páginas inaccesibles | Impacto en disponibilidad |
| 12:12:00 | Inventario | Sin cambio aprobado para VLAN 30 | Aumenta sospecha de instalación no autorizada |

*Los valores son ficticios. La IP 192.0.2.77 se usa únicamente para documentación.*

### Análisis técnico

DHCPv4 permite que clientes reciban opciones de más de un servidor presente en el segmento si no existe un control de red apropiado. El dato más relevante no es que haya un equipo nuevo, sino que ese equipo emitió una oferta con parámetros no aprobados. Un adversario podría abusar de esta posición, pero un dispositivo de laboratorio mal conectado también podría explicar lo observado. La atribución de intención no surge de la captura.

### Alcance, impacto y límites

Se confirmaron en la simulación cinco estaciones afectadas por DNS incorrecto. No hay evidencia sobre interceptación de credenciales ni contenido; esos riesgos requieren otras fuentes, como tráfico, certificados y logs de acceso. La continuidad de otros segmentos se mantiene, según el escenario.

### Recomendaciones priorizadas

**Inmediato:** redes verifica y controla el puerto de origen según procedimiento, identifica responsable y configura las interfaces confiables de DHCP snooping si el equipo lo permite. **Corto plazo:** auditar VLAN similares, reservas y DHCP relay; asegurar que solo servidores autorizados respondan. **Mediano plazo:** crear alerta por respuestas DHCP de fuentes no inventariadas y capacitación para evitar routers hogareños conectados como bridge sin revisión.

### Comunicación y cierre

El SOC entrega captura, concesiones, identificadores de puertos, cronología y límites de la conclusión. Redes ejecuta cambios de switch; seguridad física ayuda si corresponde. Se cierra tras verificar que los clientes reciben opciones correctas y que el puerto no vuelve a emitir ofertas no autorizadas. **Conclusión:** servicio DHCP no autorizado confirmado en simulación; intención maliciosa y exfiltración, no demostradas.

---

## Informe Blue Team 02 — Intentos de acceso indebido y fallas de validación en API

**ID:** BT-SIM-002  
**Clasificación:** Posible vulnerabilidad de control de acceso / intento de enumeración  
**Fecha del escenario:** 2026-12-11  
**Servicio:** API ficticia de pedidos  
**Estado:** Escalamiento a AppSec y desarrollo en simulación

### Resumen ejecutivo

Una cuenta autenticada consultó de forma secuencial identificadores de pedidos que no le pertenecían. La mayoría de respuestas fueron HTTP 403, pero dos solicitudes devolvieron HTTP 200 con datos de pedidos de otra cuenta. La validación del tipo de identificador funcionaba; el defecto aparecía al evaluar propiedad y permisos del objeto. El caso ilustra **pérdida de control de acceso por objeto**, no SQL Injection demostrada.

### Evidencias relevantes

```text
2026-12-11T15:20:05Z user=u-104 GET /api/pedidos/7001 -> 403
2026-12-11T15:20:05Z user=u-104 GET /api/pedidos/7002 -> 403
2026-12-11T15:20:06Z user=u-104 GET /api/pedidos/7003 -> 200
2026-12-11T15:20:06Z user=u-104 GET /api/pedidos/7004 -> 200
2026-12-11T15:20:07Z user=u-104 GET /api/pedidos/7005 -> 403
```

Según los registros del escenario, los pedidos 7003 y 7004 pertenecen a `u-108`, no a `u-104`. Las respuestas completas deben preservarse con acceso restringido y anonimización para evitar exponer datos de terceros en tickets generales.

### Interpretación

La existencia de solicitudes 200 no alcanza por sí sola: algunos recursos podrían ser públicos. En este dataset se conoce el propietario y la política de acceso, de modo que dos respuestas 200 contradicen la regla. Se identificó una ruta de código que verificaba autenticación, pero no autorización sobre el pedido específico. No se encontraron indicadores de SQL dinámico inseguro en la evidencia proporcionada; adjudicar la causa a inyección sería especulativo.

### Impacto

Exposición no autorizada de datos de dos pedidos dentro de la simulación. La investigación real ampliaría el intervalo de búsqueda, otros recursos, cuentas y posibles consultas exitosas. El impacto regulatorio depende de los datos afectados y de la jurisdicción.

### Contención y corrección propuestas

Aplicar control de autorización por objeto en el servidor para todos los endpoints; denegar por defecto; revisar accesos similares; crear pruebas de regresión para usuarios cruzados; documentar el defecto; revocar sesiones si la evaluación de riesgo lo justifica. No se recomienda bloquear a todos los usuarios indiscriminadamente sin evaluar continuidad.

### Evidencia de remediación esperada

Pruebas automatizadas confirman `403` para recursos de otros usuarios, `200` para recursos propios permitidos y ausencia de exposición en respuestas de error. El SOC observa logs en despliegue controlado. **Conclusión:** acceso indebido a objetos confirmado por los datos sintéticos; mecanismo: autorización insuficiente, no una falla de formato de entrada.

---

## Informe Blue Team 03 — Discrepancia de integridad en respaldo y sincronización horaria

**ID:** BT-SIM-003  
**Clasificación:** Riesgo de recuperación / evidencia digital incompleta  
**Fecha del escenario:** 2026-12-12  
**Activos:** Servidor de base de datos y repositorio de respaldos ficticios  
**Estado:** Incidente operativo bajo evaluación en simulación

### Resumen ejecutivo

El proceso nocturno marcó una copia de base de datos como 'completada', pero el archivo transferido al destino no coincidía con el hash SHA-256 de la versión original. Una prueba de restauración también falló. Paralelamente, el reloj del servidor de destino tenía un desvío de siete minutos, lo que dificultaba reconstruir la secuencia. El escenario confirma una **copia no confiable y una restauración fallida**; no permite atribuir manipulación maliciosa.

### Datos recibidos

| Elemento | Resultado |
|---|---|
| Backup local generado | Tarea informó 'éxito' |
| SHA-256 origen | `H_ORIGEN` (identificador simplificado de simulación) |
| SHA-256 destino | `H_DESTINO`, distinto de H_ORIGEN |
| Prueba de restauración | Falló en validación de estructura |
| NTP del destino | Offset aproximado de +7 minutos |
| RPO comprometido | 30 minutos |
| RTO comprometido | 4 horas |

### Reconstrucción técnica

Un resultado exitoso del programador no garantiza que el archivo de destino sea íntegro ni restaurable. Al existir diferencia de SHA-256, hay divergencia de contenido entre las dos versiones comparadas. Puede tratarse de truncamiento, modificación, transferencia defectuosa o procesamiento legítimo no documentado (por ejemplo compresión o cifrado diferente). Para comparar hashes deben aplicarse a representaciones equivalentes; si el destino se comprime o cifra después del origen, la diferencia es esperable y se debe diseñar otra verificación.

La hora desalineada se documenta como problema de confiabilidad de la cronología. No se corrigen timestamps originales para que 'encajen': se conserva offset conocido y se normaliza la línea temporal de análisis.

### Riesgo operativo

La organización no puede declarar cumplimiento de RPO/RTO solo porque existe un archivo. Se valida otra copia independiente, se revisa retención y se ejecuta restauración de prueba sobre un entorno aislado. Se evita sobrescribir la única copia disponible.

### Acciones recomendadas

**Prioridad alta:** aislar lógicamente la copia fallida para investigación, verificar otros puntos de recuperación, efectuar una restauración de prueba autorizada y recopilar logs de transferencias y almacenamiento. **Prioridad media:** corregir configuración NTP sin alterar evidencia histórica y configurar verificación de integridad/restore automatizada. **Prioridad estructural:** revisar segregación de credenciales, almacenamiento inmutable y escalamiento por fracaso de restauración.

### Conclusión

La integridad de un respaldo en el destino **no está demostrada**; la restauración de ese archivo falló; el desvío de tiempo afecta trazabilidad. No hay evidencia suficiente para afirmar ransomware o sabotaje. Se escala como riesgo de continuidad y preservación de información, con evaluación forense adicional si aparecen indicadores de acceso indebido.

# 14. Mapas conceptuales

## 14.1 Visión global de Defensa de Red 01

```mermaid
flowchart TB
    A[Defensa de Red 01] --> B[Desarrollo seguro]
    A --> C[Datos e integridad]
    A --> D[Amenazas y operaciones]
    A --> E[Protocolos y servicios]
    B --> B1[Normalización / procedimientos / SDK / dependencias]
    C --> C1[Validación / constraints / hashes / backup]
    D --> D1[Físico / sistema / app / identidad / continuidad]
    E --> E1[DHCP DNS ICMP RIP NTP]
    E --> E2[SSH SCP SNMP HTTP FTP Correo]
    B1 --> F[Monitoreo + respuesta Blue Team]
    C1 --> F
    D1 --> F
    E1 --> F
    E2 --> F
```

## 14.2 Cómo se protegen los datos durante su vida útil

```mermaid
flowchart LR
    A[Origen] --> B[Entrada y validación]
    B --> C[Autorización]
    C --> D[Transacción + reglas BD]
    D --> E[Almacenamiento]
    E --> F[Versiones + auditoría]
    F --> G[Backup + restauración probada]
    G --> H[Disponibilidad recuperada]
    E -. verificación de archivos .-> I[Hash / HMAC / firma según caso]
```

## 14.3 Cuadro de elección de controles

| Necesidad concreta | Control adecuado | Qué sería un error |
|---|---|---|
| Evitar importe negativo | CHECK y validación de negocio | Confiar solo en el navegador |
| Evitar consulta SQL alterada | Parámetros y autorización | Ofuscar el código SQL |
| Saber si un archivo cambió | SHA-256 con referencia confiable | Confundir CRC con autenticidad |
| Confirmar origen de actualización | Firma y verificación de confianza | Aceptar cualquier hash proporcionado por el mismo canal no confiable |
| Recuperar tras ransomware | Backup aislado e íntegro, restore ensayado | Suponer que snapshot local alcanza |
| Administrar equipos remotos | SSH y acceso restringido | Telnet abierto a Internet |
| Monitorear switches | SNMPv3 y syslog | Community pública con permisos de escritura |
| Verificar permisos de API | Autorización por objeto | Confiar solo en rol visible en frontend |

# 15. Glosario y referencias

## Glosario breve

**ACL:** lista de control de acceso que especifica permisos sobre un recurso.  
**ASVS:** estándar de verificación de seguridad de aplicaciones de OWASP.  
**Checksum:** valor para detectar cambios, habitualmente errores accidentales.  
**Constraint:** restricción declarada en la base para impedir ciertos estados inválidos.  
**CRC:** familia de códigos de detección de errores, no autenticación criptográfica.  
**DNSSEC:** extensiones para autenticar datos DNS firmados; no cifra las consultas.  
**HMAC:** autenticador de mensajes que combina hash criptográfico y clave secreta.  
**Idempotencia:** propiedad de una operación cuyo efecto deseado no se duplica al repetirla bajo un mismo identificador/control.  
**Integridad referencial:** coherencia de relaciones entre tablas.  
**MIB/OID:** árbol de objetos e identificadores en gestión SNMP.  
**MTU:** tamaño máximo de unidad de transmisión en un enlace o trayectoria relevante.  
**NTS:** mecanismos de protección criptográfica para sincronización de tiempo mediante NTP.  
**RPO:** máximo de datos que la organización tolera perder, expresado como tiempo.  
**RTO:** tiempo objetivo de recuperación de un servicio.  
**SDK:** conjunto de recursos para programar contra una plataforma.  
**SFTP:** protocolo de transferencia sobre SSH, distinto de FTP.  
**SQL dinámico:** construcción de consultas SQL durante ejecución; debe tratar con cuidado los identificadores y entradas.  
**Stored procedure:** procedimiento ejecutado dentro del motor de base de datos.  
**TTL:** tiempo usado en distintos protocolos para controlar vida útil de información o paquetes, con semánticas distintas.

## Fuentes oficiales y documentación técnica

Las RFC citadas son documentos de protocolo, no certificados de implementación segura. Cuando una RFC fue actualizada o reemplazada, la operación debe revisar además la documentación actual del fabricante y el estado del estándar. Consultas: diciembre de 2026.

- OWASP Top 10:2025 (edición oficial en español): https://top10.owasp.org/2025/es/
- OWASP ASVS 5.0: https://asvs.owasp.org/
- OWASP Cheat Sheet Series: https://cheatsheetseries.owasp.org/
- OWASP Web Security Testing Guide: https://owasp.org/www-project-web-security-testing-guide/
- OWASP SAMM: https://owaspsamm.org/
- OWASP Developer Guide: https://devguide.owasp.org/
- DHCPv4, RFC 2131: https://www.rfc-editor.org/rfc/rfc2131
- DHCPv6, RFC 8415: https://www.rfc-editor.org/rfc/rfc8415
- DNS, RFC 1034 y 1035: https://www.rfc-editor.org/rfc/rfc1034 y https://www.rfc-editor.org/rfc/rfc1035
- ICMPv4, RFC 792: https://www.rfc-editor.org/rfc/rfc792
- ICMPv6, RFC 4443: https://www.rfc-editor.org/rfc/rfc4443
- RIPv2, RFC 2453: https://www.rfc-editor.org/rfc/rfc2453
- NTPv4, RFC 5905: https://www.rfc-editor.org/rfc/rfc5905
- Network Time Security, RFC 8915: https://www.rfc-editor.org/rfc/rfc8915
- Telnet, RFC 854: https://www.rfc-editor.org/rfc/rfc854
- SSH, RFC 4251: https://www.rfc-editor.org/rfc/rfc4251
- SNMPv3, RFC 3411: https://www.rfc-editor.org/rfc/rfc3411
- HTTP Semantics, RFC 9110: https://www.rfc-editor.org/rfc/rfc9110
- HTTP/2, RFC 9113: https://www.rfc-editor.org/rfc/rfc9113
- HTTP/3, RFC 9114: https://www.rfc-editor.org/rfc/rfc9114
- FTP, RFC 959: https://www.rfc-editor.org/rfc/rfc959
- SMTP, RFC 5321: https://www.rfc-editor.org/rfc/rfc5321
- POP3, RFC 1939: https://www.rfc-editor.org/rfc/rfc1939
- IMAP4rev2, RFC 9051: https://www.rfc-editor.org/rfc/rfc9051
- MIME, RFC 2045: https://www.rfc-editor.org/rfc/rfc2045
- TLS 1.3, RFC 8446: https://www.rfc-editor.org/rfc/rfc8446
- OpenSSH `scp` manual (ver protocolo SFTP usado por defecto en versiones modernas): https://man.openbsd.org/scp

## Cierre

La idea de esta unidad no es memorizar una columna de puertos. Es poder razonar dónde falla una operación, qué protocolo interviene, qué evidencia deja, qué controles tienen sentido y qué medida requiere un cambio autorizado. Un mismo síntoma —por ejemplo, 'no puedo entrar al sistema'— puede venir de DHCP, DNS, NTP, TLS, autenticación, autorización, aplicación o base de datos. Conocer las diferencias permite investigar con método y comunicar hallazgos sin inventar certezas.



# 16. Atlas de protocolos: lectura, implementación y diagnóstico de extremo a extremo

Este atlas es una ampliación de consulta. El objetivo no es memorizar puertos sin comprender el intercambio: cada conversación de red involucra roles, estados, decisiones y errores posibles. Los comandos se orientan a sistemas propios o administrados con autorización; las salidas son ilustrativas. Una implementación concreta siempre se prueba en un entorno de ensayo antes de pasar a producción.

**Cómo leer los ejemplos:** las redes `192.0.2.0/24`, `198.51.100.0/24` y `203.0.113.0/24` se reservan para documentación. `example.com` también se emplea como dominio de ejemplo. Para un despliegue real hay que reemplazarlos por valores propios, con permisos y revisión de seguridad.


## 16.1 Agrupar antes de memorizar: mapa de funciones

```mermaid
flowchart TD
    S0["Equipo inicia actividad"]
    S1["Configuración: DHCP / NDP"]
    S0 --> S1
    S2["Nombres: DNS"]
    S1 --> S2
    S3["Rutas: RIP / OSPF / BGP"]
    S2 --> S3
    S4["Transporte y diagnóstico: TCP / UDP / ICMP"]
    S3 --> S4
    S5["Aplicaciones: HTTP / SSH / FTP / SMTP"]
    S4 --> S5
    S6["Observación: SNMP / Syslog"]
    S5 --> S6
    S7["Protección: TLS / autorización / segmentación"]
    S6 --> S7
```

| Familia | Protocolos | Pregunta que contesta | Dato que no garantiza |
| --- | --- | --- | --- |
| Direcciones y vecinos | DHCP, ARP, NDP/RA | ¿Qué dirección y siguiente salto local uso? | Que la aplicación de destino funcione |
| Nombres | DNS | ¿Qué registros existen para este nombre? | Que el host esté disponible |
| Rutas | RIP, OSPF, BGP | ¿Por dónde va el tráfico entre redes? | Que la identidad del usuario sea legítima |
| Transporte | TCP, UDP, TLS | ¿Cómo se intercambian y protegen datos? | Que la autorización del recurso sea correcta |
| Control | ICMP, NTP | ¿Qué falla en la ruta y qué hora es? | Que exista un incidente malicioso |
| Acceso y archivos | Telnet, SSH, SCP, SFTP, FTP, FTPS, TFTP, SMB | ¿Cómo se administra o mueve un archivo? | Que el archivo sea confiable |
| Web y directorio | HTTP, LDAP, RADIUS | ¿Cómo consulto recursos o gestiono AAA? | Que una sesión esté autorizada para todo |
| Correo | SMTP, POP3, IMAP, MIME | ¿Cómo se envía, guarda y representa un mensaje? | Que el remitente sea quien dice ser |
| Observación | SNMP, Syslog | ¿Qué le pasa a un equipo y qué reporta? | Que la telemetría esté completa |

## 16.2 DHCP — Configuración automática

**Función y contexto:** El cliente obtiene dirección, máscara, gateway, DNS y duración de concesión sin configurarlos manualmente. En IPv6, DHCPv6 y SLAAC cumplen funciones parcialmente distintas.

**Referencias técnicas:** RFC 2131; RFC 2132; RFC 8415 para DHCPv6. **Transporte/puertos habituales:** UDP 67/68 (IPv4); UDP 546/547 (IPv6). **Participantes:** Servidor de direcciones, relay y cliente. Un estándar describe el comportamiento interoperable; no obliga a que una organización use siempre el puerto predeterminado ni determina por sí solo las políticas de acceso.


### Qué problema resuelve DHCP y qué no hace

DHCP se ubica en el grupo **configuración automática**. Para analizar un incidente conviene identificar primero qué parte de la comunicación depende de este mecanismo y qué parte depende de servicios de otra capa. Un resultado positivo del protocolo no debe confundirse con éxito de la aplicación completa.



### Diagrama de mensajes

```mermaid
flowchart TD
    S0["Cliente sin dirección"]
    S1["DISCOVER broadcast"]
    S0 --> S1
    S2["OFFER candidato"]
    S1 --> S2
    S3["REQUEST elegido"]
    S2 --> S3
    S4["ACK o NAK"]
    S3 --> S4
    S5["renovación T1/T2"]
    S4 --> S5
    S6["liberación/expiración."]
    S5 --> S6
```


### Detalles de los mensajes y sus efectos

1. **Detalle 1.** DISCOVER puede originarse con IP 0.0.0.0 y destino broadcast.
2. **Detalle 2.** OFFER no significa concesión definitiva.
3. **Detalle 3.** REQUEST anuncia el servidor elegido y la dirección solicitada.
4. **Detalle 4.** ACK confirma la concesión; NAK puede rechazarla.
5. **Detalle 5.** El lease se renueva antes de vencer; el relay permite atravesar subredes.

### Situación resuelta

**Escenario resuelto.** Una notebook recibe `192.0.2.48/24`, gateway `192.0.2.1`, DNS `192.0.2.53`; si obtiene `192.0.2.254` como gateway, comparo OFFER y la configuración aprobada antes de atribuir un incidente.



### Configuración y pruebas iniciales

1. `ipconfig /all` (Windows): dirección, DHCP server y lease.
2. `nmcli device show` o `networkctl status` (Linux, según gestor): configuración efectiva.
3. `tcpdump -ni <interfaz> "udp port 67 or udp port 68"` en entorno autorizado.
4. Verificar configuración de DHCP snooping por VLAN y puertos confiables.

### Síntomas y causas frecuentes

- **Situación 1:** Servidor DHCP falso en puerto de acceso: gateway y DNS inesperados.
- **Situación 2:** Pool agotado: clientes con direcciones APIPA o sin ruta.
- **Situación 3:** Relay omitido: cliente y servidor en VLAN diferentes no se encuentran.

### Controles y mantenimiento

- No habilitar otro DHCP en la misma VLAN sin coordinación.
- Reservas, exclusiones y tiempos de lease deben estar documentados.
- DHCP snooping protege frente a respuestas de servidores no confiables, no corrige DNS comprometido.

### Qué lo diferencia de otros servicios

Comparado con los demás protocolos del grupo configuración automática, DHCP tiene una función específica y no debe sustituir controles de autenticación, segmentación ni monitoreo.



## 16.3 DNS — Resolución de nombres

**Función y contexto:** Convierte nombres en RR como A, AAAA, MX, TXT, NS, CNAME o SRV; también permite delegar zonas. No asigna direcciones a los equipos, y DNSSEC autentica datos DNS sin cifrar la consulta.

**Referencias técnicas:** RFC 1034/1035; RFC 2308; RFC 4033–4035 DNSSEC; RFC 8484 DoH; RFC 7858 DoT. **Transporte/puertos habituales:** UDP/TCP 53; DoT TCP 853; DoH HTTPS 443. **Participantes:** Resolver recursivo, autoridad, stub, caché. Un estándar describe el comportamiento interoperable; no obliga a que una organización use siempre el puerto predeterminado ni determina por sí solo las políticas de acceso.


### Qué problema resuelve DNS y qué no hace

DNS se ubica en el grupo **resolución de nombres**. Para analizar un incidente conviene identificar primero qué parte de la comunicación depende de este mecanismo y qué parte depende de servicios de otra capa. Un resultado positivo del protocolo no debe confundirse con éxito de la aplicación completa.



### Secuencia de comunicación

```mermaid
flowchart TD
    S0["Aplicación"]
    S1["resolver local"]
    S0 --> S1
    S2["caché"]
    S1 --> S2
    S3["root/registro/autoridad según necesidad"]
    S2 --> S3
    S4["respuesta y TTL"]
    S3 --> S4
    S5["conexión a IP."]
    S4 --> S5
```


### Interpretación de fases y campos

1. **Detalle 1.** El cliente puede usar un resolver recursivo; no suele preguntar a raíces directamente.
2. **Detalle 2.** Los TTL gobiernan la vigencia de las respuestas en caché.
3. **Detalle 3.** NXDOMAIN significa nombre inexistente, no necesariamente caída de Internet.
4. **Detalle 4.** Un registro MX orienta la entrega de correo; TXT suele incluir SPF y otras políticas.
5. **Detalle 5.** DNSSEC aporta autenticidad/integridad de registros validados; DoH/DoT cifra el transporte a un resolver.

### Ejemplo operativo comentado

**Escenario resuelto.** La aplicación no abre porque `intranet.example.com` responde NXDOMAIN: compruebo zona interna, servidor consultado y conexión VPN; no asumo que el servidor web está caído.



### Comprobaciones en entorno administrado

1. `dig A example.com` consulta un tipo concreto.
2. `dig +trace example.com` muestra delegaciones y no reemplaza el resultado del resolver corporativo.
3. `resolvectl status` identifica DNS configurado si systemd-resolved está presente.
4. `Resolve-DnsName example.com -Type MX` en Windows.

### Errores que cambian el diagnóstico

- **Situación 1:** Split-horizon: nombre interno resuelve distinto fuera de la VPN.
- **Situación 2:** Registro obsoleto: el TTL prolonga la dirección antigua.
- **Situación 3:** DNS tunneling sospechado: analizar frecuencia, longitud, entropía y contexto antes de concluir.

### Medidas de seguridad operativa

- No publicar registros internos innecesarios en zonas públicas.
- Mantener delegación, registros y permisos DNS bajo control de cambios.
- Registrar consultas con límites de privacidad y retención documentada.

### Límites frente a protocolos relacionados

DHCP asigna parámetros de red; DNS resuelve registros de nombres.



## 16.4 ICMP — Control y diagnóstico

**Función y contexto:** Transporta mensajes de control, diagnósticos y errores de entrega. Echo Request/Reply es solo una familia de mensajes; IPv6 depende de ICMPv6 para funciones fundamentales.

**Referencias técnicas:** RFC 792 (ICMPv4); RFC 4443 (ICMPv6). **Transporte/puertos habituales:** Integrado en IP; no usa puertos TCP/UDP. **Participantes:** Equipo origen, routers, destino. Un estándar describe el comportamiento interoperable; no obliga a que una organización use siempre el puerto predeterminado ni determina por sí solo las políticas de acceso.


### Qué problema resuelve ICMP y qué no hace

ICMP se ubica en el grupo **control y diagnóstico**. Para analizar un incidente conviene identificar primero qué parte de la comunicación depende de este mecanismo y qué parte depende de servicios de otra capa. Un resultado positivo del protocolo no debe confundirse con éxito de la aplicación completa.



### Ruta de la solicitud

```mermaid
flowchart TD
    S0["Emisor envía datagrama"]
    S1["router o destino detecta condición"]
    S0 --> S1
    S2["genera ICMP pertinente"]
    S1 --> S2
    S3["emisor interpreta y ajusta diagnóstico."]
    S2 --> S3
```


### Lectura técnica del recorrido

1. **Detalle 1.** Echo Request y Echo Reply permiten comprobar una respuesta, no la disponibilidad de un servicio web.
2. **Detalle 2.** Destination Unreachable puede indicar causas distintas según el código.
3. **Detalle 3.** Time Exceeded permite inferir saltos con traceroute.
4. **Detalle 4.** Fragmentation Needed ayuda a Path MTU Discovery en IPv4.
5. **Detalle 5.** ICMPv6 participa en Neighbor Discovery, Router Advertisement y PMTU.

### Un caso de diagnóstico

**Escenario resuelto.** Un host responde por TCP 443 pero no a ping. El incidente no es una caída confirmada: verifico HTTP/TLS y regla de firewall que puede bloquear Echo.



### Verificación del servicio

1. `ping -c 4 192.0.2.1` en Linux o `ping -n 4 192.0.2.1` en Windows.
2. `traceroute example.com` o `tracert example.com`: la ruta puede variar por balanceo.
3. `tracepath example.com` estima PMTU donde esté instalado.
4. Capturar `icmp or icmp6` para verificar tipo/código, no solo contar paquetes.

### Fallos específicos

- **Situación 1:** Ping bloqueado pero HTTPS funciona: política legítima posible.
- **Situación 2:** PMTU black hole: conexiones pequeñas funcionan, grandes fallan.
- **Situación 3:** ICMPv6 filtrado de forma excesiva: falla descubrimiento de vecinos o IPv6.

### Recomendaciones de protección

- Limitar abusos y tasas sin bloquear todo el tráfico ICMP esencial.
- No confundir ausencia de respuesta ICMP con host apagado.
- Tratar tipo, código y contexto de ruta como evidencia.

### Contraste con herramientas cercanas

Comparado con los demás protocolos del grupo control y diagnóstico, ICMP tiene una función específica y no debe sustituir controles de autenticación, segmentación ni monitoreo.



## 16.5 RIP — Enrutamiento dinámico clásico

**Función y contexto:** Intercambia rutas mediante una métrica de saltos. Es simple, pero converge lentamente y limita el alcance: 16 saltos equivale a destino inalcanzable.

**Referencias técnicas:** RFC 2453 (RIPv2); RFC 2080 (RIPng). **Transporte/puertos habituales:** UDP 520 (RIPv2); UDP 521 (RIPng). **Participantes:** Routers vecinos; vectores de distancia. Un estándar describe el comportamiento interoperable; no obliga a que una organización use siempre el puerto predeterminado ni determina por sí solo las políticas de acceso.


### Qué problema resuelve RIP y qué no hace

RIP se ubica en el grupo **enrutamiento dinámico clásico**. Para analizar un incidente conviene identificar primero qué parte de la comunicación depende de este mecanismo y qué parte depende de servicios de otra capa. Un resultado positivo del protocolo no debe confundirse con éxito de la aplicación completa.



### Diagrama de mensajes

```mermaid
flowchart TD
    S0["Router anuncia tabla"]
    S1["vecino suma un salto"]
    S0 --> S1
    S2["compara métrica"]
    S1 --> S2
    S3["actualiza"]
    S2 --> S3
    S4["reanuncia periódicamente"]
    S3 --> S4
    S5["converge."]
    S4 --> S5
```


### Detalles de los mensajes y sus efectos

1. **Detalle 1.** RIPv2 soporta CIDR y máscaras, a diferencia de RIPv1.
2. **Detalle 2.** Hop count no mide latencia ni ancho de banda.
3. **Detalle 3.** Split horizon, poison reverse y hold-down ayudan con bucles de rutas.
4. **Detalle 4.** La convergencia puede generar períodos transitorios de pérdida.
5. **Detalle 5.** RIPng adapta RIP a IPv6; no es el protocolo habitual de redes empresariales grandes.

### Situación resuelta

**Escenario resuelto.** Entre dos routers de laboratorio una ruta toma 3 saltos; al fallar un enlace llega a 16. La tabla revela retiro de la ruta, no necesariamente un ataque.



### Configuración y pruebas iniciales

1. Consultar `show ip route rip` en router autorizado.
2. Verificar interfaces anunciadas y redes permitidas.
3. Corroborar que el siguiente salto coincida con topología esperada.
4. Revisar temporizadores y rutas fluctuantes mediante logs del router.

### Síntomas y causas frecuentes

- **Situación 1:** Métrica de 16: ruta inválida.
- **Situación 2:** Actualizaciones desde vecino no previsto: riesgo de desvío.
- **Situación 3:** Convergencia lenta después de corte de enlace.

### Controles y mantenimiento

- Restringir anuncios a vecinos previstos y autenticar cuando aplique.
- Preferir OSPF/IS-IS en diseños que exijan mayor escalabilidad.
- No usar RIP como solución automática ante toda necesidad de routing.

### Qué lo diferencia de otros servicios

OSPF usa estado de enlace y costos; RIP calcula saltos.



## 16.6 NTP — Sincronización horaria

**Función y contexto:** Ajusta y estima el desfase del reloj con referencias de tiempo. Es fundamental para logs, Kerberos, certificados y secuencias forenses; no garantiza por sí solo que un evento sea auténtico.

**Referencias técnicas:** RFC 5905 (NTPv4); RFC 8915 (NTS). **Transporte/puertos habituales:** UDP 123 (NTP); NTS-KE TCP 4460. **Participantes:** Cliente, servidor, fuentes de tiempo. Un estándar describe el comportamiento interoperable; no obliga a que una organización use siempre el puerto predeterminado ni determina por sí solo las políticas de acceso.


### Qué problema resuelve NTP y qué no hace

NTP se ubica en el grupo **sincronización horaria**. Para analizar un incidente conviene identificar primero qué parte de la comunicación depende de este mecanismo y qué parte depende de servicios de otra capa. Un resultado positivo del protocolo no debe confundirse con éxito de la aplicación completa.



### Secuencia de comunicación

```mermaid
flowchart TD
    S0["Cliente envía marcas de tiempo"]
    S1["servidor responde con sus marcas"]
    S0 --> S1
    S2["cliente estima offset y delay"]
    S1 --> S2
    S3["selecciona fuente"]
    S2 --> S3
    S4["ajusta reloj."]
    S3 --> S4
```


### Interpretación de fases y campos

1. **Detalle 1.** NTP usa cuatro marcas temporales clásicas para estimar retraso y offset.
2. **Detalle 2.** Stratum describe distancia lógica a una referencia, no calidad absoluta.
3. **Detalle 3.** Un offset grande puede invalidar correlaciones y autenticaciones.
4. **Detalle 4.** NTS agrega seguridad criptográfica al intercambio NTP.
5. **Detalle 5.** El cambio de hora brusco afecta cronologías; en operación se suele preferir corrección gradual según política.

### Ejemplo operativo comentado

**Escenario resuelto.** Dos logs se contradicen por cinco minutos; al revisar NTP se confirma que uno tiene offset +300 s. Reconstruyo la línea temporal sin alterar el registro original.



### Comprobaciones en entorno administrado

1. `timedatectl status` muestra sincronización en sistemas compatibles.
2. `chronyc tracking` y `chronyc sources -v` si se usa chrony.
3. `w32tm /query /status` en Windows.
4. Comparar hora local, UTC, offset y origen de sincronización antes de correlacionar.

### Errores que cambian el diagnóstico

- **Situación 1:** Servidor de tiempo incorrecto: divergencia en registros.
- **Situación 2:** Máquinas virtuales con fuentes de tiempo en conflicto.
- **Situación 3:** Desfase en DC: problemas Kerberos por tolerancias temporales.

### Medidas de seguridad operativa

- Mantener jerarquía de tiempo autorizada y monitorear offset.
- Restringir servidores de NTP expuestos para evitar abuso.
- Guardar timestamps originales además de su versión normalizada a UTC.

### Límites frente a protocolos relacionados

NTP sincroniza relojes; no valida por sí solo integridad de eventos.



## 16.7 Telnet — Terminal remota heredada

**Función y contexto:** Ofrece una sesión de texto remota sin cifrado de contenido ni credenciales. Puede resultar útil para entender protocolos históricos, pero no debe usarse para administración sobre redes no confiables.

**Referencias técnicas:** RFC 854 (Telnet). **Transporte/puertos habituales:** TCP 23. **Participantes:** Cliente terminal y servidor. Un estándar describe el comportamiento interoperable; no obliga a que una organización use siempre el puerto predeterminado ni determina por sí solo las políticas de acceso.


### Qué problema resuelve Telnet y qué no hace

Telnet se ubica en el grupo **terminal remota heredada**. Para analizar un incidente conviene identificar primero qué parte de la comunicación depende de este mecanismo y qué parte depende de servicios de otra capa. Un resultado positivo del protocolo no debe confundirse con éxito de la aplicación completa.



### Ruta de la solicitud

```mermaid
flowchart TD
    S0["Cliente abre TCP 23"]
    S1["negociación de opciones"]
    S0 --> S1
    S2["intercambio de texto"]
    S1 --> S2
    S3["sesión"]
    S2 --> S3
    S4["cierre."]
    S3 --> S4
```


### Lectura técnica del recorrido

1. **Detalle 1.** El tráfico es legible por observadores de red.
2. **Detalle 2.** Telnet no autentica criptográficamente al servidor.
3. **Detalle 3.** La negociación de opciones IAC no es cifrado.
4. **Detalle 4.** La ausencia de cifrado compromete claves y comandos.
5. **Detalle 5.** No es equivalente a `telnet host 25` usado como prueba manual de TCP; el cliente Telnet puede enviar negociación propia.

### Un caso de diagnóstico

**Escenario resuelto.** Un switch antiguo presenta Telnet activo. La respuesta defensiva es registrar dependencia, segmentar y planificar sustitución; no usarlo como canal habitual de administración.



### Verificación del servicio

1. Comprobar inventario y puertos heredados mediante configuración autorizada.
2. Identificar si existe dependencia industrial o equipos antiguos antes de deshabilitarlo.
3. Probar acceso alternativo SSH con control de claves.
4. Registrar plan de retiro de credenciales y sesiones Telnet.

### Fallos específicos

- **Situación 1:** Credenciales capturables en red local comprometida.
- **Situación 2:** Equipos antiguos que no soportan SSH.
- **Situación 3:** Cambios sin plan de migración pueden interrumpir mantenimiento.

### Recomendaciones de protección

- Deshabilitar por defecto y sustituir por SSH o consola fuera de banda segura.
- Si un equipo heredado depende de Telnet, aislar red y controlar acceso mediante salto autorizado.
- Nunca afirmar que Telnet es seguro por estar en VLAN privada.

### Contraste con herramientas cercanas

Comparado con los demás protocolos del grupo terminal remota heredada, Telnet tiene una función específica y no debe sustituir controles de autenticación, segmentación ni monitoreo.



## 16.8 SSH — Acceso remoto cifrado

**Función y contexto:** Proporciona transporte cifrado, autenticación de host y usuario y canales multiplexados para shell, port forwarding y transferencia. La huella de clave del host ayuda a detectar suplantación.

**Referencias técnicas:** RFC 4251–4254; RFC 5656; extensiones OpenSSH. **Transporte/puertos habituales:** TCP 22 por defecto. **Participantes:** Cliente, servidor sshd, identidad de usuario. Un estándar describe el comportamiento interoperable; no obliga a que una organización use siempre el puerto predeterminado ni determina por sí solo las políticas de acceso.


### Qué problema resuelve SSH y qué no hace

SSH se ubica en el grupo **acceso remoto cifrado**. Para analizar un incidente conviene identificar primero qué parte de la comunicación depende de este mecanismo y qué parte depende de servicios de otra capa. Un resultado positivo del protocolo no debe confundirse con éxito de la aplicación completa.



### Diagrama de mensajes

```mermaid
flowchart TD
    S0["TCP"]
    S1["identificación de versiones"]
    S0 --> S1
    S2["intercambio de claves"]
    S1 --> S2
    S3["verificación de host"]
    S2 --> S3
    S4["autenticación"]
    S3 --> S4
    S5["apertura de canal"]
    S4 --> S5
    S6["sesión."]
    S5 --> S6
```


### Detalles de los mensajes y sus efectos

1. **Detalle 1.** El intercambio de claves establece material para cifrado y autenticación.
2. **Detalle 2.** La clave de host identifica al servidor; no es la clave privada del usuario.
3. **Detalle 3.** Autenticación pública evita enviar una contraseña como secreto principal.
4. **Detalle 4.** La sesión puede transportar múltiples canales sobre una conexión.
5. **Detalle 5.** Port forwarding es útil, pero debe restringirse por política para evitar rutas no previstas.

### Situación resuelta

**Escenario resuelto.** Un administrador ve advertencia de cambio de clave de host. No borra `known_hosts` a ciegas: verifica la nueva huella con infraestructura.



### Configuración y pruebas iniciales

1. `ssh -v usuario@host` ayuda a diagnosticar negociación sin exponer secretos.
2. `sshd -T` muestra configuración efectiva en OpenSSH server.
3. `ssh-keygen -lf ~/.ssh/known_hosts` requiere revisar formato y ruta concreta.
4. `journalctl -u ssh --since today` o `-u sshd`, según distribución.

### Síntomas y causas frecuentes

- **Situación 1:** Host key changed: reinstalación legítima o posible intermediario; verificar por canal independiente.
- **Situación 2:** Intentos masivos: revisar IP, usuarios, métodos y resultados.
- **Situación 3:** Clave privada con permisos inseguros o compartida entre personas.

### Controles y mantenimiento

- Autenticación con claves y MFA según criticidad.
- Deshabilitar algoritmos obsoletos y limitar cuentas con acceso.
- Registrar comandos administrativos por mecanismos autorizados sin capturar secretos innecesarios.

### Qué lo diferencia de otros servicios

Telnet permite terminal remota sin cifrado; SSH cifra y autentica el host.



## 16.9 SCP — Copia remota sobre SSH

**Función y contexto:** Copia archivos entre hosts usando transporte seguro. OpenSSH moderno utiliza SFTP como protocolo subyacente por defecto en `scp`, por lo que conviene conocer compatibilidades y opciones.

**Referencias técnicas:** Familia SSH; comportamiento moderno de scp de OpenSSH. **Transporte/puertos habituales:** TCP 22 por defecto. **Participantes:** Cliente y servidor con acceso SSH/SFTP. Un estándar describe el comportamiento interoperable; no obliga a que una organización use siempre el puerto predeterminado ni determina por sí solo las políticas de acceso.


### Qué problema resuelve SCP y qué no hace

SCP se ubica en el grupo **copia remota sobre ssh**. Para analizar un incidente conviene identificar primero qué parte de la comunicación depende de este mecanismo y qué parte depende de servicios de otra capa. Un resultado positivo del protocolo no debe confundirse con éxito de la aplicación completa.



### Secuencia de comunicación

```mermaid
flowchart TD
    S0["SSH autenticado"]
    S1["solicitud de transferencia"]
    S0 --> S1
    S2["verificación de rutas"]
    S1 --> S2
    S3["transmisión"]
    S2 --> S3
    S4["cierre y validación opcional de hash."]
    S3 --> S4
```


### Interpretación de fases y campos

1. **Detalle 1.** SCP no debe confundirse con FTP.
2. **Detalle 2.** En OpenSSH moderno `scp` usa SFTP por defecto; `-O` puede solicitar protocolo SCP heredado.
3. **Detalle 3.** Seguridad del transporte no reemplaza permisos de destino ni control de integridad externo.
4. **Detalle 4.** Conexiones entre hosts requieren claves, rutas y autorización.
5. **Detalle 5.** Las rutas remotas deben tratarse con cuidado en automatizaciones.

### Ejemplo operativo comentado

**Escenario resuelto.** Un reporte llega al servidor pero el proceso posterior no lo lee. El hash coincide: el problema es propietario/ACL, no corrupción de transferencia.



### Comprobaciones en entorno administrado

1. `scp informe.txt usuario@servidor:/ruta/autorizada/` con archivos no sensibles de prueba.
2. `ssh usuario@servidor "sha256sum /ruta/autorizada/informe.txt"` para validar contenido si corresponde.
3. `scp -v` permite observar diagnóstico de transporte.
4. Verificar propietarios y ACL del directorio de destino.

### Errores que cambian el diagnóstico

- **Situación 1:** Transferencia falla por permisos aun cuando SSH autentica.
- **Situación 2:** Compatibilidad entre clientes antiguos y servidores SFTP modernos.
- **Situación 3:** Sobrescritura accidental por ruta de destino mal especificada.

### Medidas de seguridad operativa

- Crear cuentas y directorios de transferencia con permisos mínimos.
- No guardar claves privadas sin protección en scripts.
- Controlar que el directorio temporal y los archivos finales tengan política de retención.

### Límites frente a protocolos relacionados

Comparado con los demás protocolos del grupo copia remota sobre ssh, SCP tiene una función específica y no debe sustituir controles de autenticación, segmentación ni monitoreo.



## 16.10 SFTP — Transferencia y gestión remota de archivos

**Función y contexto:** Administra archivos sobre un canal SSH mediante operaciones como listar, leer, escribir, renombrar y gestionar atributos. No es FTP con SSL.

**Referencias técnicas:** Protocolo de transferencia SSH, extensiones de implementación. **Transporte/puertos habituales:** TCP 22 usualmente. **Participantes:** Cliente SFTP y subsistema del servidor SSH. Un estándar describe el comportamiento interoperable; no obliga a que una organización use siempre el puerto predeterminado ni determina por sí solo las políticas de acceso.


### Qué problema resuelve SFTP y qué no hace

SFTP se ubica en el grupo **transferencia y gestión remota de archivos**. Para analizar un incidente conviene identificar primero qué parte de la comunicación depende de este mecanismo y qué parte depende de servicios de otra capa. Un resultado positivo del protocolo no debe confundirse con éxito de la aplicación completa.



### Ruta de la solicitud

```mermaid
flowchart TD
    S0["Cliente inicia SSH"]
    S1["autentica"]
    S0 --> S1
    S2["solicita subsistema SFTP"]
    S1 --> S2
    S3["operaciones de archivos"]
    S2 --> S3
    S4["confirma resultados"]
    S3 --> S4
    S5["cierra."]
    S4 --> S5
```


### Lectura técnica del recorrido

1. **Detalle 1.** SFTP viaja sobre SSH y usa habitualmente un canal.
2. **Detalle 2.** Permite operaciones de archivo más ricas que una copia puntual.
3. **Detalle 3.** En servidores puede configurarse SFTP-only con chroot y restricciones.
4. **Detalle 4.** Errores de permisos pueden ocurrir después de autenticación exitosa.
5. **Detalle 5.** El protocolo tiene distintas versiones y extensiones de implementación.

### Un caso de diagnóstico

**Escenario resuelto.** Un proveedor necesita subir facturas. Se le habilita usuario SFTP-only restringido al directorio de entrada, no acceso SSH completo.



### Verificación del servicio

1. `sftp usuario@servidor` con cuenta de prueba.
2. Dentro de la sesión: `pwd`, `ls`, `put archivo-prueba.txt`, `get archivo-prueba.txt`.
3. Verificar el subsistema habilitado y directorios restringidos.
4. Comparar huella del archivo fuente y destino cuando integridad sea requerida.

### Fallos específicos

- **Situación 1:** Autenticación exitosa pero directorio chroot con permisos incompatibles.
- **Situación 2:** Archivo cargado parcialmente antes de corte de red.
- **Situación 3:** Directorio compartido por cuentas con demasiados permisos.

### Recomendaciones de protección

- Aplicar cuentas SFTP-only cuando no se necesita shell.
- Usar nombres temporales y rename atómico si el flujo lo permite.
- Monitorear transferencias excepcionales y errores de permisos.

### Contraste con herramientas cercanas

Comparado con los demás protocolos del grupo transferencia y gestión remota de archivos, SFTP tiene una función específica y no debe sustituir controles de autenticación, segmentación ni monitoreo.



## 16.11 SNMP — Observación y gestión de equipos

**Función y contexto:** Recupera estados y contadores de routers, switches, UPS y otros equipos. También puede emitir notificaciones. SNMPv3 con authPriv ofrece autenticación y privacidad; v1/v2c dependen de comunidades.

**Referencias técnicas:** RFC 3411–3418 (SNMPv3); MIB/OID según definición. **Transporte/puertos habituales:** UDP 161 consulta; UDP 162 traps típicos. **Participantes:** Manager, agent, MIB, OID. Un estándar describe el comportamiento interoperable; no obliga a que una organización use siempre el puerto predeterminado ni determina por sí solo las políticas de acceso.


### Qué problema resuelve SNMP y qué no hace

SNMP se ubica en el grupo **observación y gestión de equipos**. Para analizar un incidente conviene identificar primero qué parte de la comunicación depende de este mecanismo y qué parte depende de servicios de otra capa. Un resultado positivo del protocolo no debe confundirse con éxito de la aplicación completa.



### Diagrama de mensajes

```mermaid
flowchart TD
    S0["Manager consulta OID"]
    S1["agente retorna valor"]
    S0 --> S1
    S2["gestor guarda métricas; ante evento agente emite trap o inform."]
    S1 --> S2
```


### Detalles de los mensajes y sus efectos

1. **Detalle 1.** GET consulta variable; GETNEXT/GETBULK recorren tablas.
2. **Detalle 2.** SET modifica valores cuando el agente y permisos lo permiten.
3. **Detalle 3.** Trap es notificación sin confirmación; inform permite confirmación.
4. **Detalle 4.** OID identifica un objeto; MIB describe su semántica.
5. **Detalle 5.** Contadores de 32 bits pueden desbordarse más rápido que Counter64.

### Situación resuelta

**Escenario resuelto.** Una interfaz muestra un pico de errores; comparo delta de contadores, uptime y cambios de enlace antes de declarar saturación.



### Configuración y pruebas iniciales

1. `snmpwalk -v3 -l authPriv ...` solo contra equipos autorizados, con credenciales protegidas.
2. Consultar `ifOperStatus`, `ifInErrors`, `ifOutOctets` según MIB.
3. Validar eventos de pérdida de polling frente a caída real de enlace.
4. Comprobar ACL, vistas SNMPv3 y destino de traps.

### Síntomas y causas frecuentes

- **Situación 1:** Contadores reiniciados tras reboot interpretados como tráfico negativo.
- **Situación 2:** Comunidad v2c filtrada por error en logs de configuración.
- **Situación 3:** Traps perdidos por UDP sin confirmación.

### Controles y mantenimiento

- Preferir SNMPv3 authPriv y cuentas de solo lectura para monitoreo.
- No habilitar SET sin necesidad concreta.
- Segmentar gestión, filtrar origen y auditar cambios de comunidades/usuarios.

### Qué lo diferencia de otros servicios

Syslog transporta eventos; SNMP consulta objetos y obtiene métricas.



## 16.12 HTTP — Aplicaciones web

**Función y contexto:** Define métodos, recursos, cabeceras y respuestas para intercambio de representaciones web. HTTPS utiliza protección de transporte; HTTP por sí solo no aporta cifrado.

**Referencias técnicas:** RFC 9110 (semántica), RFC 9112 (HTTP/1.1), RFC 9113 (HTTP/2), RFC 9114 (HTTP/3). **Transporte/puertos habituales:** TCP 80 normalmente; HTTPS 443 TCP/UDP según HTTP/2 o HTTP/3. **Participantes:** Cliente, servidor, proxies, caches, aplicaciones. Un estándar describe el comportamiento interoperable; no obliga a que una organización use siempre el puerto predeterminado ni determina por sí solo las políticas de acceso.


### Qué problema resuelve HTTP y qué no hace

HTTP se ubica en el grupo **aplicaciones web**. Para analizar un incidente conviene identificar primero qué parte de la comunicación depende de este mecanismo y qué parte depende de servicios de otra capa. Un resultado positivo del protocolo no debe confundirse con éxito de la aplicación completa.



### Secuencia de comunicación

```mermaid
flowchart TD
    S0["Cliente resuelve nombre"]
    S1["conecta"]
    S0 --> S1
    S2["envía método/URI/headers"]
    S1 --> S2
    S3["servidor valida y procesa"]
    S2 --> S3
    S4["responde estado/headers/body"]
    S3 --> S4
    S5["cliente interpreta/cachea."]
    S4 --> S5
```


### Interpretación de fases y campos

1. **Detalle 1.** GET solicita representación; POST suele enviar datos; PUT suele reemplazar recurso; PATCH modifica parcialmente.
2. **Detalle 2.** Un 401 suele pedir autenticación; 403 suele indicar denegación; 404 puede proteger existencia según diseño.
3. **Detalle 3.** Cookies requieren políticas como Secure, HttpOnly y SameSite según caso.
4. **Detalle 4.** CORS controla lectura entre orígenes en navegadores, no reemplaza autorización de API.
5. **Detalle 5.** HTTP/2 multiplexa streams; HTTP/3 transporta HTTP sobre QUIC.

### Ejemplo operativo comentado

**Escenario resuelto.** La API responde `200` para un recurso ajeno; no es éxito de seguridad: la revisión de autorización detecta exposición de información.



### Comprobaciones en entorno administrado

1. `curl -I https://example.com` consulta cabeceras cuando el servidor admite HEAD.
2. `curl -v https://example.com` muestra negociación sin exponer credenciales.
3. En proxy/logs revisar method, path, status, bytes, user y request-id.
4. Correlacionar 4xx/5xx con cambios y latencia de backend.

### Errores que cambian el diagnóstico

- **Situación 1:** 403 tras login: autorización fallida, no necesariamente error de contraseña.
- **Situación 2:** 502/504: problemas de gateway/backend y timeout.
- **Situación 3:** Caché devuelve versión antigua aunque origen ya fue corregido.

### Medidas de seguridad operativa

- Forzar HTTPS y políticas TLS adecuadas.
- Validar datos y autorizar cada recurso en backend.
- Evitar logs con cookies, tokens o datos personales sin protección.

### Límites frente a protocolos relacionados

HTTPS no es otro método de autorización: es HTTP protegido mediante TLS.



## 16.13 FTP — Transferencia clásica de archivos

**Función y contexto:** Usa una conexión de control persistente y otra de datos para listados y transferencias. Los modos activo y pasivo cambian quién inicia la conexión de datos. FTP básico no cifra credenciales ni contenido.

**Referencias técnicas:** RFC 959; RFC 2428; RFC 3659. **Transporte/puertos habituales:** TCP 21 control; TCP 20 en escenarios activos clásicos; puerto de datos negociado. **Participantes:** Cliente, servidor, canal de control y canal de datos. Un estándar describe el comportamiento interoperable; no obliga a que una organización use siempre el puerto predeterminado ni determina por sí solo las políticas de acceso.


### Qué problema resuelve FTP y qué no hace

FTP se ubica en el grupo **transferencia clásica de archivos**. Para analizar un incidente conviene identificar primero qué parte de la comunicación depende de este mecanismo y qué parte depende de servicios de otra capa. Un resultado positivo del protocolo no debe confundirse con éxito de la aplicación completa.



### Ruta de la solicitud

```mermaid
flowchart TD
    S0["TCP 21"]
    S1["banner 220"]
    S0 --> S1
    S2["USER/PASS"]
    S1 --> S2
    S3["TYPE"]
    S2 --> S3
    S4["PASV/EPSV o PORT/EPRT"]
    S3 --> S4
    S5["LIST/RETR/STOR con canal de datos"]
    S4 --> S5
    S6["226"]
    S5 --> S6
    S7["QUIT."]
    S6 --> S7
```


### Lectura técnica del recorrido

1. **Detalle 1.** Comando USER identifica cuenta; PASS envía contraseña en FTP sin TLS.
2. **Detalle 2.** `TYPE I` activa representación binaria para transferencia exacta.
3. **Detalle 3.** PASV devuelve IP y puerto del servidor; EPSV anuncia puerto y ayuda con IPv6/NAT.
4. **Detalle 4.** En modo activo el servidor inicia canal de datos hacia el cliente.
5. **Detalle 5.** En pasivo el cliente inicia la conexión al puerto anunciado por servidor.

### Un caso de diagnóstico

**Escenario resuelto.** La conexión de control autentica bien pero los listados no aparecen; `425` y captura muestran bloqueo del puerto pasivo. No es un problema de contraseñas.



### Verificación del servicio

1. `curl -v ftp://servidor-de-prueba/` únicamente sobre servidor propio y archivos inocuos.
2. Comprobar banner/control separado de conectividad del puerto de datos.
3. Analizar respuestas `150` inicio, `226` completado, `425` falla de datos, `530` no autenticado.
4. Verificar rango de puertos pasivos y NAT/firewall.

### Fallos específicos

- **Situación 1:** Login funciona pero LIST cuelga: canal de datos bloqueado.
- **Situación 2:** Servidor anuncia IP privada en PASV a cliente externo.
- **Situación 3:** Archivos alterados por modo ASCII en contenido binario.

### Recomendaciones de protección

- Migrar a SFTP o HTTPS cuando no se requiere FTP.
- Si es imprescindible, usar FTPS con TLS y firewall coherente.
- Aislar servicio y cuentas; evitar FTP anónimo salvo caso muy justificado.

### Contraste con herramientas cercanas

SFTP no usa dos canales FTP; FTPS sí conserva la arquitectura FTP y cifra mediante TLS.



## 16.14 FTPS — FTP protegido mediante TLS

**Función y contexto:** Mantiene arquitectura FTP (control + datos) y añade TLS. Puede proteger tanto el canal de control como el de datos; no equivale a SFTP.

**Referencias técnicas:** RFC 4217; RFC 2228. **Transporte/puertos habituales:** TCP 21 explícito usual; TCP 990 implícito por convención; datos negociados. **Participantes:** Cliente FTP, servidor FTP y TLS. Un estándar describe el comportamiento interoperable; no obliga a que una organización use siempre el puerto predeterminado ni determina por sí solo las políticas de acceso.


### Qué problema resuelve FTPS y qué no hace

FTPS se ubica en el grupo **ftp protegido mediante tls**. Para analizar un incidente conviene identificar primero qué parte de la comunicación depende de este mecanismo y qué parte depende de servicios de otra capa. Un resultado positivo del protocolo no debe confundirse con éxito de la aplicación completa.



### Diagrama de mensajes

```mermaid
flowchart TD
    S0["TCP control"]
    S1["AUTH TLS o TLS implícito"]
    S0 --> S1
    S2["handshake TLS"]
    S1 --> S2
    S3["autenticación"]
    S2 --> S3
    S4["PBSZ/PROT"]
    S3 --> S4
    S5["canal de datos protegido"]
    S4 --> S5
    S6["transferencia."]
    S5 --> S6
```


### Detalles de los mensajes y sus efectos

1. **Detalle 1.** En FTPS explícito se negocia TLS con `AUTH TLS` en puerto de control habitual.
2. **Detalle 2.** `PROT P` solicita protección de datos; `PROT C` significa datos claros.
3. **Detalle 3.** Los puertos de datos pasivos siguen requiriendo configuración de firewall.
4. **Detalle 4.** TLS exige validar identidad y certificado del servidor.
5. **Detalle 5.** No deducir confidencialidad de datos solo por ver TLS en control.

### Situación resuelta

**Escenario resuelto.** Un proveedor informa “FTPS conecta pero no transfiere”: el problema resulta ser el rango pasivo filtrado, no la negociación TLS.



### Configuración y pruebas iniciales

1. `openssl s_client -starttls ftp -connect servidor:21` para revisar negociación autorizada.
2. Confirmar configuración `PROT P` en cliente y servidor.
3. Revisar certificado, cadena, vencimiento y hostname.
4. Probar LIST, RETR y STOR pequeños para validar canal de datos.

### Síntomas y causas frecuentes

- **Situación 1:** Control cifrado pero datos en claro por `PROT C`.
- **Situación 2:** Firewall bloquea puertos pasivos aunque AUTH TLS funciona.
- **Situación 3:** Certificado caducado produce rechazo de cliente seguro.

### Controles y mantenimiento

- Exigir TLS de control y datos cuando se usa FTPS.
- Restringir rango pasivo y reglas de firewall.
- Evitar TLS obsoleto y revisar certificados durante mantenimiento.

### Qué lo diferencia de otros servicios

Comparado con los demás protocolos del grupo ftp protegido mediante tls, FTPS tiene una función específica y no debe sustituir controles de autenticación, segmentación ni monitoreo.



## 16.15 SMTP — Entrega y retransmisión de correo

**Función y contexto:** Transfiere mensajes de correo desde el cliente hasta servidores receptores y entre estos. MIME define contenido, SMTP el transporte; POP/IMAP recuperan mensajes.

**Referencias técnicas:** RFC 5321; RFC 6409; RFC 3207 STARTTLS; RFC 4954 AUTH. **Transporte/puertos habituales:** TCP 25 entre MTAs; TCP 587 submission; TCP 465 submissions. **Participantes:** MUA, MSA, MTA, servidores de destino. Un estándar describe el comportamiento interoperable; no obliga a que una organización use siempre el puerto predeterminado ni determina por sí solo las políticas de acceso.


### Qué problema resuelve SMTP y qué no hace

SMTP se ubica en el grupo **entrega y retransmisión de correo**. Para analizar un incidente conviene identificar primero qué parte de la comunicación depende de este mecanismo y qué parte depende de servicios de otra capa. Un resultado positivo del protocolo no debe confundirse con éxito de la aplicación completa.



### Secuencia de comunicación

```mermaid
flowchart TD
    S0["Cliente envía al MSA"]
    S1["autenticación/submission"]
    S0 --> S1
    S2["MX destino por DNS"]
    S1 --> S2
    S3["EHLO"]
    S2 --> S3
    S4["MAIL FROM"]
    S3 --> S4
    S5["RCPT TO"]
    S4 --> S5
    S6["DATA"]
    S5 --> S6
    S7["cola/entrega o error."]
    S6 --> S7
```


### Interpretación de fases y campos

1. **Detalle 1.** EHLO anuncia capacidades ESMTP.
2. **Detalle 2.** MAIL FROM indica remitente de sobre, distinto del encabezado From visible.
3. **Detalle 3.** RCPT TO determina destinatario de sobre.
4. **Detalle 4.** DATA transmite encabezados y cuerpo hasta terminador protocolar.
5. **Detalle 5.** STARTTLS mejora transporte si se exige y valida; no cifra automáticamente el mensaje de extremo a extremo.

### Ejemplo operativo comentado

**Escenario resuelto.** La app indica “enviado” después de respuesta SMTP 250, pero el destinatario no lo ve: rastreo colas y servidores siguientes; 250 local no demuestra lectura.



### Comprobaciones en entorno administrado

1. `dig MX example.com` observa destinos declarados en DNS.
2. Revisar headers `Received` y resultados SPF/DKIM/DMARC de mensaje de prueba.
3. Consultar colas, códigos 4xx temporales y 5xx permanentes en MTA autorizado.
4. Verificar política de relay para evitar servidor abierto.

### Errores que cambian el diagnóstico

- **Situación 1:** Open relay por configuración incorrecta.
- **Situación 2:** Entrega diferida por DNS, TLS o rechazo remoto.
- **Situación 3:** Spoofing de From visible pese a autenticación de transporte.

### Medidas de seguridad operativa

- Configurar submission autenticado con TLS y políticas anti-relay.
- Publicar SPF, firmar DKIM y definir DMARC con monitoreo previo.
- No confundir aceptación SMTP con entrega al buzón final.

### Límites frente a protocolos relacionados

MIME estructura contenido y POP3/IMAP permiten leer; SMTP transporta.



## 16.16 POP3 — Recuperación de correo clásica

**Función y contexto:** Permite autenticarse, enumerar y descargar mensajes, a menudo con posibilidad de borrarlos del servidor. No ofrece la misma riqueza de sincronización multidispositivo que IMAP.

**Referencias técnicas:** RFC 1939; RFC 2595 TLS; RFC 8314 recomendaciones. **Transporte/puertos habituales:** TCP 110; TCP 995 con TLS implícito. **Participantes:** Cliente y almacén de buzón. Un estándar describe el comportamiento interoperable; no obliga a que una organización use siempre el puerto predeterminado ni determina por sí solo las políticas de acceso.


### Qué problema resuelve POP3 y qué no hace

POP3 se ubica en el grupo **recuperación de correo clásica**. Para analizar un incidente conviene identificar primero qué parte de la comunicación depende de este mecanismo y qué parte depende de servicios de otra capa. Un resultado positivo del protocolo no debe confundirse con éxito de la aplicación completa.



### Ruta de la solicitud

```mermaid
flowchart TD
    S0["Conexión"]
    S1["AUTHORIZATION"]
    S0 --> S1
    S2["USER/PASS o método habilitado"]
    S1 --> S2
    S3["TRANSACTION LIST/RETR/DELE"]
    S2 --> S3
    S4["UPDATE QUIT."]
    S3 --> S4
```


### Lectura técnica del recorrido

1. **Detalle 1.** En POP3 los estados AUTHORIZATION, TRANSACTION y UPDATE ordenan comandos válidos.
2. **Detalle 2.** STAT informa cantidad y tamaño del buzón.
3. **Detalle 3.** LIST enumera mensajes; RETR descarga uno.
4. **Detalle 4.** DELE marca para eliminación; QUIT suele confirmar al cerrar sesión correctamente.
5. **Detalle 5.** UIDL identifica mensajes para evitar descargas duplicadas según cliente.

### Un caso de diagnóstico

**Escenario resuelto.** Una persona ve correos solo en una PC. El cliente POP3 descargó y borró copias del servidor; no hay evidencia de eliminación maliciosa.



### Verificación del servicio

1. Verificar si el cliente usa TLS en 995 o STARTTLS según soporte.
2. Comparar configuración “dejar copia en servidor” con política corporativa.
3. Revisar errores de autenticación o límites del buzón.
4. Analizar cabezales del mensaje descargado, no suponer legitimidad por POP3.

### Fallos específicos

- **Situación 1:** Borrado inesperado por cliente POP3 configurado para retirar mensajes.
- **Situación 2:** Correo aparece en un equipo y no en otro.
- **Situación 3:** Credenciales en claro si se usa sin TLS.

### Recomendaciones de protección

- Preferir IMAP o soluciones modernas según necesidad de sincronización.
- No exponer POP3 sin cifrado.
- Documentar políticas de retención y backups de buzones.

### Contraste con herramientas cercanas

IMAP sincroniza estados de buzón; POP3 suele centrarse en descarga.



## 16.17 IMAP — Acceso sincronizado a buzones

**Función y contexto:** Permite trabajar con carpetas, flags y estados de mensajes alojados en servidor. Es adecuado para varios dispositivos y búsquedas remotas.

**Referencias técnicas:** RFC 9051 (IMAP4rev2); RFC 3501 (histórica). **Transporte/puertos habituales:** TCP 143; TCP 993 con TLS implícito. **Participantes:** Cliente IMAP y servidor de mensajes. Un estándar describe el comportamiento interoperable; no obliga a que una organización use siempre el puerto predeterminado ni determina por sí solo las políticas de acceso.


### Qué problema resuelve IMAP y qué no hace

IMAP se ubica en el grupo **acceso sincronizado a buzones**. Para analizar un incidente conviene identificar primero qué parte de la comunicación depende de este mecanismo y qué parte depende de servicios de otra capa. Un resultado positivo del protocolo no debe confundirse con éxito de la aplicación completa.



### Diagrama de mensajes

```mermaid
flowchart TD
    S0["Conexión"]
    S1["TLS/autenticación"]
    S0 --> S1
    S2["SELECT mailbox"]
    S1 --> S2
    S3["FETCH/SEARCH/STORE/APPEND"]
    S2 --> S3
    S4["sincronización"]
    S3 --> S4
    S5["LOGOUT."]
    S4 --> S5
```


### Detalles de los mensajes y sus efectos

1. **Detalle 1.** Los comandos suelen llevar etiquetas para asociar respuestas.
2. **Detalle 2.** SELECT abre un buzón; EXAMINE lo consulta de modo de solo lectura cuando aplica.
3. **Detalle 3.** FETCH obtiene encabezados, cuerpos u otros atributos.
4. **Detalle 4.** STORE cambia flags como \Seen.
5. **Detalle 5.** UID y UIDVALIDITY importan para clientes que sincronizan estados estables.

### Situación resuelta

**Escenario resuelto.** El correo figura como leído, pero el usuario lo niega. El flag fue modificado por una automatización: no confirma que una persona haya abierto el cuerpo.



### Configuración y pruebas iniciales

1. Verificar conexión IMAPS y autenticación del cliente.
2. Comparar UID y flags si hay discrepancias entre dispositivos.
3. Revisar si reglas del cliente movieron correos entre carpetas.
4. Evaluar cambios recientes de retención y cuotas de buzón.

### Síntomas y causas frecuentes

- **Situación 1:** Sincronización parcial por conexión inestable.
- **Situación 2:** Clientes con caché obsoleta interpretan carpetas vacías.
- **Situación 3:** Cambios de flags por reglas automatizadas se perciben como lectura humana.

### Controles y mantenimiento

- Proteger IMAP con TLS y MFA/modern auth cuando el producto lo soporte.
- Auditar acceso a buzones y delegaciones.
- No inferir que un mensaje fue leído por una persona solo por flag \Seen.

### Qué lo diferencia de otros servicios

Comparado con los demás protocolos del grupo acceso sincronizado a buzones, IMAP tiene una función específica y no debe sustituir controles de autenticación, segmentación ni monitoreo.



## 16.18 MIME — Estructura de mensajes de correo

**Función y contexto:** Describe tipos de contenido, conjuntos de caracteres, codificación de transferencia y estructura multipart. No es protocolo de entrega ni reemplaza SMTP/IMAP/POP3.

**Referencias técnicas:** RFC 2045–2049; RFC 2183; RFC 2231. **Transporte/puertos habituales:** No tiene puerto: se transporta dentro de correo. **Participantes:** MUA, MTA, parser MIME y antivirus. Un estándar describe el comportamiento interoperable; no obliga a que una organización use siempre el puerto predeterminado ni determina por sí solo las políticas de acceso.


### Qué problema resuelve MIME y qué no hace

MIME se ubica en el grupo **estructura de mensajes de correo**. Para analizar un incidente conviene identificar primero qué parte de la comunicación depende de este mecanismo y qué parte depende de servicios de otra capa. Un resultado positivo del protocolo no debe confundirse con éxito de la aplicación completa.



### Secuencia de comunicación

```mermaid
flowchart TD
    S0["Cliente construye headers MIME"]
    S1["multipart boundary"]
    S0 --> S1
    S2["partes text/plain, text/html o adjuntos"]
    S1 --> S2
    S3["SMTP transporta"]
    S2 --> S3
    S4["cliente o gateway interpreta."]
    S3 --> S4
```


### Interpretación de fases y campos

1. **Detalle 1.** Content-Type determina tipo y parámetros como boundary.
2. **Detalle 2.** Content-Transfer-Encoding explica 7bit, quoted-printable o base64.
3. **Detalle 3.** Content-Disposition diferencia inline y attachment según contexto.
4. **Detalle 4.** Los límites multipart separan partes; contenido anidado es válido.
5. **Detalle 5.** La extensión de archivo no es prueba suficiente de su tipo real.

### Ejemplo operativo comentado

**Escenario resuelto.** Un adjunto se anuncia `application/pdf`, pero la firma indica ejecutable. El control correcto inspecciona contenido, no solo la etiqueta MIME.



### Comprobaciones en entorno administrado

1. Inspeccionar cabeceras de un `.eml` sintético y sus partes.
2. Decodificar base64 únicamente en herramientas seguras, sin ejecutar adjuntos.
3. Comparar Content-Type declarado con magia de archivo.
4. Revisar nombres codificados, dobles extensiones y discrepancias de parser.

### Errores que cambian el diagnóstico

- **Situación 1:** Adjunto `factura.pdf.exe` con Content-Type engañoso.
- **Situación 2:** Parser defectuoso interpreta diferente multipart anidado.
- **Situación 3:** Logs omiten nombre real de adjunto codificado.

### Medidas de seguridad operativa

- Rechazar tipos peligrosos según contexto y aplicar sandboxing de adjuntos.
- Desarrollar parsers que limiten tamaño y profundidad de anidamiento.
- Conservar mensaje bruto cuando se investiga phishing.

### Límites frente a protocolos relacionados

Comparado con los demás protocolos del grupo estructura de mensajes de correo, MIME tiene una función específica y no debe sustituir controles de autenticación, segmentación ni monitoreo.



## 16.19 TLS — Protección criptográfica de transporte

**Función y contexto:** Protege confidencialidad e integridad del transporte autenticado; no sustituye autorización de la aplicación ni evita datos maliciosos enviados por usuarios autorizados.

**Referencias técnicas:** RFC 8446 TLS 1.3; RFC 8996 desuso TLS 1.0/1.1. **Transporte/puertos habituales:** Depende de aplicación; frecuente TCP 443, 993, 995, 465. **Participantes:** Cliente, servidor, autoridades de certificación. Un estándar describe el comportamiento interoperable; no obliga a que una organización use siempre el puerto predeterminado ni determina por sí solo las políticas de acceso.


### Qué problema resuelve TLS y qué no hace

TLS se ubica en el grupo **protección criptográfica de transporte**. Para analizar un incidente conviene identificar primero qué parte de la comunicación depende de este mecanismo y qué parte depende de servicios de otra capa. Un resultado positivo del protocolo no debe confundirse con éxito de la aplicación completa.



### Ruta de la solicitud

```mermaid
flowchart TD
    S0["Cliente inicia handshake"]
    S1["servidor presenta identidad y parámetros"]
    S0 --> S1
    S2["acuerdo de claves"]
    S1 --> S2
    S3["validación de certificado"]
    S2 --> S3
    S4["canal protegido"]
    S3 --> S4
    S5["datos de aplicación."]
    S4 --> S5
```


### Lectura técnica del recorrido

1. **Detalle 1.** SNI ayuda a seleccionar certificado en múltiples hosts.
2. **Detalle 2.** ALPN anuncia protocolos como h2/h3 en contexto TLS/QUIC.
3. **Detalle 3.** La cadena de certificados requiere confianza, validez y coincidencia de nombre.
4. **Detalle 4.** TLS 1.3 elimina varios mecanismos obsoletos.
5. **Detalle 5.** Un proxy TLS autorizado puede terminar una sesión y abrir otra al backend.

### Un caso de diagnóstico

**Escenario resuelto.** El portal ofrece HTTPS correcto, pero permite consultar datos ajenos: TLS protege la conexión; la falla real está en autorización.



### Verificación del servicio

1. `openssl s_client -connect example.com:443 -servername example.com` para revisar certificado.
2. `curl -v https://example.com` diagnostica negociación.
3. Distinguir expiración, nombre incorrecto y CA no confiable.
4. Revisar configuración de TLS en terminador y backend.

### Fallos específicos

- **Situación 1:** Certificado válido pero servidor equivocado por DNS.
- **Situación 2:** Cadena intermedia incompleta produce errores selectivos.
- **Situación 3:** Backend HTTP en claro dentro de red interna cuando política exige cifrado extremo a extremo.

### Recomendaciones de protección

- Automatizar renovación de certificados con controles.
- Definir versiones y suites aprobadas sin sacrificar compatibilidad sin análisis.
- No interpretar “candado HTTPS” como garantía de legitimidad del sitio.

### Contraste con herramientas cercanas

Comparado con los demás protocolos del grupo protección criptográfica de transporte, TLS tiene una función específica y no debe sustituir controles de autenticación, segmentación ni monitoreo.



## 16.20 ARP — Resolución IPv4 local

**Función y contexto:** Asocia dirección IPv4 local con MAC del próximo salto en una LAN. No consulta el DNS ni atraviesa routers como una resolución global.

**Referencias técnicas:** RFC 826; comportamiento relacionado con RFC 5227. **Transporte/puertos habituales:** EtherType ARP 0x0806, sin puerto IP. **Participantes:** Hosts y switches en segmento L2. Un estándar describe el comportamiento interoperable; no obliga a que una organización use siempre el puerto predeterminado ni determina por sí solo las políticas de acceso.


### Qué problema resuelve ARP y qué no hace

ARP se ubica en el grupo **resolución ipv4 local**. Para analizar un incidente conviene identificar primero qué parte de la comunicación depende de este mecanismo y qué parte depende de servicios de otra capa. Un resultado positivo del protocolo no debe confundirse con éxito de la aplicación completa.



### Diagrama de mensajes

```mermaid
flowchart TD
    S0["Host necesita enviar al gateway"]
    S1["busca caché ARP"]
    S0 --> S1
    S2["pregunta broadcast Who has IP"]
    S1 --> S2
    S3["propietario responde MAC"]
    S2 --> S3
    S4["se envía trama."]
    S3 --> S4
```


### Detalles de los mensajes y sus efectos

1. **Detalle 1.** ARP Request suele transmitirse por broadcast.
2. **Detalle 2.** ARP Reply transporta asociación IP/MAC.
3. **Detalle 3.** La caché ARP reduce consultas repetidas.
4. **Detalle 4.** ARP no autentica criptográficamente las asociaciones.
5. **Detalle 5.** En IPv6 se usa Neighbor Discovery sobre ICMPv6, no ARP.

### Situación resuelta

**Escenario resuelto.** La IP del gateway cambia de MAC durante failover documentado. La variación tiene explicación operacional; no es prueba suficiente de spoofing.



### Configuración y pruebas iniciales

1. `ip neigh` (Linux) o `arp -a` (Windows) muestra asociaciones.
2. Comparar MAC del gateway con inventario autorizado.
3. Revisar Dynamic ARP Inspection si existe y depende de DHCP snooping.
4. Observar cambios masivos de MAC/IP con logs de switch.

### Síntomas y causas frecuentes

- **Situación 1:** ARP spoofing puede redirigir tráfico dentro de segmento L2.
- **Situación 2:** Cambios de MAC por alta disponibilidad pueden ser legítimos.
- **Situación 3:** Un host fuera de subred no aparece como MAC remota final en ARP.

### Controles y mantenimiento

- Segmentar redes, usar DAI cuando proceda y monitorear gateway.
- No tratar cada cambio ARP como ataque.
- Mantener inventario de dispositivos HA y sus MAC virtuales.

### Qué lo diferencia de otros servicios

Comparado con los demás protocolos del grupo resolución ipv4 local, ARP tiene una función específica y no debe sustituir controles de autenticación, segmentación ni monitoreo.



## 16.21 TCP — Transporte confiable orientado a conexión

**Función y contexto:** Ofrece secuenciación, retransmisión, control de flujo y congestión. Un TCP establecido no demuestra que la aplicación haya autenticado al usuario.

**Referencias técnicas:** RFC 9293 (TCP consolidado). **Transporte/puertos habituales:** No posee puerto fijo; utiliza puertos de aplicaciones. **Participantes:** Dos extremos con sockets. Un estándar describe el comportamiento interoperable; no obliga a que una organización use siempre el puerto predeterminado ni determina por sí solo las políticas de acceso.


### Qué problema resuelve TCP y qué no hace

TCP se ubica en el grupo **transporte confiable orientado a conexión**. Para analizar un incidente conviene identificar primero qué parte de la comunicación depende de este mecanismo y qué parte depende de servicios de otra capa. Un resultado positivo del protocolo no debe confundirse con éxito de la aplicación completa.



### Secuencia de comunicación

```mermaid
flowchart TD
    S0["SYN"]
    S1["SYN-ACK"]
    S0 --> S1
    S2["ACK"]
    S1 --> S2
    S3["intercambio segmentado"]
    S2 --> S3
    S4["FIN/ACK o RST."]
    S3 --> S4
```


### Interpretación de fases y campos

1. **Detalle 1.** Secuencias y ACK ordenan bytes transferidos.
2. **Detalle 2.** Ventana anuncia capacidad de recepción.
3. **Detalle 3.** Retransmisión corrige pérdidas en transporte.
4. **Detalle 4.** RST aborta conexiones; puede surgir de múltiples causas.
5. **Detalle 5.** SYN backlog agotado y latencia pueden afectar apertura de conexiones.

### Ejemplo operativo comentado

**Escenario resuelto.** El puerto 443 acepta TCP pero devuelve HTTP 503. La conectividad de transporte existe: el problema se encuentra más arriba.



### Comprobaciones en entorno administrado

1. `ss -tan` muestra estados TCP en Linux.
2. `Test-NetConnection host -Port 443` verifica conexión TCP desde Windows.
3. Interpretar SYN retransmitidos frente a rechazo RST.
4. Medir RTT y retransmisiones para explicar degradación.

### Errores que cambian el diagnóstico

- **Situación 1:** TCP 443 abierto sin respuesta HTTP útil.
- **Situación 2:** Firewall deja SYN sin respuesta; no implica host apagado.
- **Situación 3:** RST inmediato puede ser servicio cerrado o política de rechazo.

### Medidas de seguridad operativa

- Baselinar latencia y errores por aplicación.
- Filtrar puertos según mínimo necesario.
- No confundir handshake TCP con handshake TLS o login.

### Límites frente a protocolos relacionados

Comparado con los demás protocolos del grupo transporte confiable orientado a conexión, TCP tiene una función específica y no debe sustituir controles de autenticación, segmentación ni monitoreo.



## 16.22 UDP — Transporte de datagramas

**Función y contexto:** Transporta datagramas sin establecer conexión ni confirmar entrega. Las aplicaciones que lo necesitan implementan fiabilidad, reintentos o seguridad en niveles superiores.

**Referencias técnicas:** RFC 768 (UDP); RFC 8085 recomendaciones de uso. **Transporte/puertos habituales:** Depende de aplicación; DNS, NTP y otros. **Participantes:** Aplicaciones sobre IP. Un estándar describe el comportamiento interoperable; no obliga a que una organización use siempre el puerto predeterminado ni determina por sí solo las políticas de acceso.


### Qué problema resuelve UDP y qué no hace

UDP se ubica en el grupo **transporte de datagramas**. Para analizar un incidente conviene identificar primero qué parte de la comunicación depende de este mecanismo y qué parte depende de servicios de otra capa. Un resultado positivo del protocolo no debe confundirse con éxito de la aplicación completa.



### Ruta de la solicitud

```mermaid
flowchart TD
    S0["App emite datagrama"]
    S1["IP lo enruta"]
    S0 --> S1
    S2["receptor lo recibe o se pierde"]
    S1 --> S2
    S3["la app decide si reintenta."]
    S2 --> S3
```


### Lectura técnica del recorrido

1. **Detalle 1.** UDP usa checksum; en IPv6 su uso normal requiere checksum.
2. **Detalle 2.** No existe handshake UDP comparable a SYN/SYN-ACK/ACK.
3. **Detalle 3.** Una respuesta ausente puede ser pérdida, filtro o servicio silencioso.
4. **Detalle 4.** QUIC construye transporte seguro y confiable sobre UDP.
5. **Detalle 5.** Hay que distinguir amplificación y tráfico legítimo de datagramas.

### Un caso de diagnóstico

**Escenario resuelto.** Una consulta DNS no responde por UDP pero sí por TCP. Reviso fragmentación y políticas de firewall antes de culpar al nombre consultado.



### Verificación del servicio

1. `ss -uan` muestra sockets UDP locales.
2. `tcpdump -ni <if> udp port 123` revisa NTP autorizado.
3. Evaluar request/response y timeout en la aplicación concreta.
4. No interpretar puerto UDP “open|filtered” como servicio confirmado.

### Fallos específicos

- **Situación 1:** DNS UDP sin respuesta por MTU o filtros.
- **Situación 2:** Servicio NTP no responde a fuentes no permitidas.
- **Situación 3:** Pérdida bajo congestión sin reintento suficiente.

### Recomendaciones de protección

- Limitar servicios UDP expuestos y potencial de amplificación.
- Configurar tamaños de paquetes y reintentos según aplicación.
- Monitorear pérdidas y latencia sin atribuirlas automáticamente a ataque.

### Contraste con herramientas cercanas

Comparado con los demás protocolos del grupo transporte de datagramas, UDP tiene una función específica y no debe sustituir controles de autenticación, segmentación ni monitoreo.



## 16.23 OSPF — Enrutamiento dinámico interno

**Función y contexto:** Protocolo de estado de enlace que forma adyacencias y calcula rutas mediante SPF. Permite escalabilidad y convergencia diferentes de RIP.

**Referencias técnicas:** RFC 2328 OSPFv2; RFC 5340 OSPFv3. **Transporte/puertos habituales:** IP protocolo 89 (no TCP/UDP). **Participantes:** Routers en áreas de un sistema autónomo. Un estándar describe el comportamiento interoperable; no obliga a que una organización use siempre el puerto predeterminado ni determina por sí solo las políticas de acceso.


### Qué problema resuelve OSPF y qué no hace

OSPF se ubica en el grupo **enrutamiento dinámico interno**. Para analizar un incidente conviene identificar primero qué parte de la comunicación depende de este mecanismo y qué parte depende de servicios de otra capa. Un resultado positivo del protocolo no debe confundirse con éxito de la aplicación completa.



### Diagrama de mensajes

```mermaid
flowchart TD
    S0["Hello descubre vecino"]
    S1["negocia adyacencia"]
    S0 --> S1
    S2["intercambia LSAs"]
    S1 --> S2
    S3["construye LSDB"]
    S2 --> S3
    S4["SPF"]
    S3 --> S4
    S5["instala rutas."]
    S4 --> S5
```


### Detalles de los mensajes y sus efectos

1. **Detalle 1.** Area 0 funciona como backbone en diseños OSPF clásicos.
2. **Detalle 2.** LSA anuncia información de estado de enlace.
3. **Detalle 3.** Costo no es número simple de saltos como RIP.
4. **Detalle 4.** Autenticación y coherencia de parámetros son relevantes para vecindad.
5. **Detalle 5.** DR/BDR aparecen en determinados tipos de red multiacceso.

### Situación resuelta

**Escenario resuelto.** Dos routers ven enlace pero no forman adyacencia: sus áreas no coinciden. El problema se resuelve en configuración OSPF, no en DNS.



### Configuración y pruebas iniciales

1. `show ip ospf neighbor` en router autorizado.
2. Comparar área, timers, MTU, autenticación y router ID.
3. Corroborar cambios de LSDB/ruta junto con topología.
4. Monitorear flapping de adyacencias y cambios de costo.

### Síntomas y causas frecuentes

- **Situación 1:** Vecinos no forman FULL por mismatch de área o autenticación.
- **Situación 2:** Rutas ausentes por redistribución incorrecta.
- **Situación 3:** Adyacencias inestables por pérdida de Hello.

### Controles y mantenimiento

- Autenticar vecinos según plataforma y restringir interfaces.
- Diseñar áreas y sumarización documentadas.
- No redistribuir rutas sin filtros y control de cambios.

### Qué lo diferencia de otros servicios

Comparado con los demás protocolos del grupo enrutamiento dinámico interno, OSPF tiene una función específica y no debe sustituir controles de autenticación, segmentación ni monitoreo.



## 16.24 BGP — Enrutamiento entre sistemas autónomos

**Función y contexto:** Intercambia alcanzabilidad y atributos de rutas entre dominios de enrutamiento. No elige rutas solo por velocidad; las políticas son determinantes.

**Referencias técnicas:** RFC 4271 BGP-4; RFC 7454 prácticas de seguridad. **Transporte/puertos habituales:** TCP 179. **Participantes:** Peers BGP, sistemas autónomos, prefijos y políticas. Un estándar describe el comportamiento interoperable; no obliga a que una organización use siempre el puerto predeterminado ni determina por sí solo las políticas de acceso.


### Qué problema resuelve BGP y qué no hace

BGP se ubica en el grupo **enrutamiento entre sistemas autónomos**. Para analizar un incidente conviene identificar primero qué parte de la comunicación depende de este mecanismo y qué parte depende de servicios de otra capa. Un resultado positivo del protocolo no debe confundirse con éxito de la aplicación completa.



### Secuencia de comunicación

```mermaid
flowchart TD
    S0["Peer TCP 179"]
    S1["OPEN"]
    S0 --> S1
    S2["KEEPALIVE"]
    S1 --> S2
    S3["UPDATE/withdraw rutas"]
    S2 --> S3
    S4["aplicación de política"]
    S3 --> S4
    S5["selección de mejor ruta."]
    S4 --> S5
```


### Interpretación de fases y campos

1. **Detalle 1.** AS_PATH registra secuencia de sistemas autónomos anunciados.
2. **Detalle 2.** LOCAL_PREF influencia rutas internas de un AS.
3. **Detalle 3.** MED es atributo comparativo sujeto a políticas.
4. **Detalle 4.** Anuncios de prefijos erróneos pueden crear secuestros o fugas de rutas.
5. **Detalle 5.** RPKI/ROV ayuda a validar autorización de origen de prefijos, no todos los aspectos del camino.

### Ejemplo operativo comentado

**Escenario resuelto.** Un prefijo deja de anunciarse tras mantenimiento del ISP: la web queda inaccesible desde ciertas regiones, aunque el servidor funciona.



### Comprobaciones en entorno administrado

1. Revisar estado de vecinos, prefijos recibidos y anunciados.
2. Comparar AS_PATH con expectativa y registros externos si corresponde.
3. Controlar filtros de prefijos, maximum-prefix y políticas ROV.
4. Correlacionar incidentes BGP con pérdida de rutas y cambios de proveedor.

### Errores que cambian el diagnóstico

- **Situación 1:** Route leak accidental causa desvíos globales.
- **Situación 2:** Sesión caída retira prefijos.
- **Situación 3:** Prefijo anunciado por origen inesperado requiere investigación.

### Medidas de seguridad operativa

- Aplicar filtros de ingreso/egreso y RPKI ROAs adecuados.
- Monitorear cambios de origen y anuncios de rutas críticas.
- Probar políticas en entorno controlado antes de producción.

### Límites frente a protocolos relacionados

Comparado con los demás protocolos del grupo enrutamiento entre sistemas autónomos, BGP tiene una función específica y no debe sustituir controles de autenticación, segmentación ni monitoreo.



## 16.25 Syslog — Transporte de eventos de infraestructura

**Función y contexto:** Envía eventos de dispositivos hacia colectores. Formato, transporte y autenticidad son decisiones separadas: UDP puede perder mensajes; TLS protege el canal.

**Referencias técnicas:** RFC 5424 formato; RFC 5425 TLS; RFC 5426 UDP. **Transporte/puertos habituales:** UDP 514; TCP 6514 con TLS típico. **Participantes:** Originador, relay, collector y SIEM. Un estándar describe el comportamiento interoperable; no obliga a que una organización use siempre el puerto predeterminado ni determina por sí solo las políticas de acceso.


### Qué problema resuelve Syslog y qué no hace

Syslog se ubica en el grupo **transporte de eventos de infraestructura**. Para analizar un incidente conviene identificar primero qué parte de la comunicación depende de este mecanismo y qué parte depende de servicios de otra capa. Un resultado positivo del protocolo no debe confundirse con éxito de la aplicación completa.



### Ruta de la solicitud

```mermaid
flowchart TD
    S0["Equipo genera evento"]
    S1["aplica severidad/facility"]
    S0 --> S1
    S2["envía a relay/colector"]
    S1 --> S2
    S3["parsea"]
    S2 --> S3
    S4["almacena e indexa"]
    S3 --> S4
    S5["detecta."]
    S4 --> S5
```


### Lectura técnica del recorrido

1. **Detalle 1.** PRI codifica facility y severity.
2. **Detalle 2.** Timestamp del evento puede diferir del momento de ingesta.
3. **Detalle 3.** Los campos estructurados requieren parsing cuidadoso.
4. **Detalle 4.** Transporte sin confirmación puede perder logs durante congestión.
5. **Detalle 5.** TLS no garantiza que el originador nunca haya manipulado el mensaje antes de enviarlo.

### Un caso de diagnóstico

**Escenario resuelto.** Un firewall dejó de enviar logs a las 11:00; la ausencia de alertas después de esa hora no prueba ausencia de tráfico sospechoso.



### Verificación del servicio

1. Verificar escucha del collector y reglas de red.
2. Comparar contador de eventos del originador con los recibidos.
3. Analizar timestamps y timezone de ambos extremos.
4. Generar evento de prueba benigno en entorno autorizado y observar end-to-end.

### Fallos específicos

- **Situación 1:** Colector caído deja punto ciego durante un incidente.
- **Situación 2:** Parser interpreta facility como otra columna.
- **Situación 3:** Eventos llegan duplicados por dos relays.

### Recomendaciones de protección

- Usar transporte autenticado y confiable según requisitos.
- Supervisar lag, pérdidas y salud de pipeline.
- Minimizar secretos en logs y aplicar retención y ACL.

### Contraste con herramientas cercanas

Comparado con los demás protocolos del grupo transporte de eventos de infraestructura, Syslog tiene una función específica y no debe sustituir controles de autenticación, segmentación ni monitoreo.



## 16.26 SMB — Compartición de archivos e impresoras

**Función y contexto:** Permite acceso a recursos de archivos y otros servicios de Windows en red. SMB moderno puede firmar y cifrar según configuración; SMBv1 es heredado e inseguro.

**Referencias técnicas:** SMB 3.x Microsoft Open Specifications. **Transporte/puertos habituales:** TCP 445 normalmente. **Participantes:** Cliente, servidor y recurso compartido. Un estándar describe el comportamiento interoperable; no obliga a que una organización use siempre el puerto predeterminado ni determina por sí solo las políticas de acceso.


### Qué problema resuelve SMB y qué no hace

SMB se ubica en el grupo **compartición de archivos e impresoras**. Para analizar un incidente conviene identificar primero qué parte de la comunicación depende de este mecanismo y qué parte depende de servicios de otra capa. Un resultado positivo del protocolo no debe confundirse con éxito de la aplicación completa.



### Diagrama de mensajes

```mermaid
flowchart TD
    S0["Cliente resuelve nombre"]
    S1["TCP 445"]
    S0 --> S1
    S2["negociación de dialecto"]
    S1 --> S2
    S3["autenticación"]
    S2 --> S3
    S4["tree connect"]
    S3 --> S4
    S5["operaciones de archivo."]
    S4 --> S5
```


### Detalles de los mensajes y sus efectos

1. **Detalle 1.** Negociación de dialecto define capacidades.
2. **Detalle 2.** SMB signing protege integridad de mensajes contra ciertos ataques.
3. **Detalle 3.** SMB encryption protege datos del recurso si está habilitado.
4. **Detalle 4.** Autenticación puede apoyarse en Kerberos o NTLM según entorno.
5. **Detalle 5.** Permisos share y NTFS interactúan en decisiones efectivas de acceso.

### Situación resuelta

**Escenario resuelto.** Una cuenta de servicio copia cientos de archivos a un share habitual. Se investiga horario, volumen y autorización, no se confirma exfiltración solo por conteo.



### Configuración y pruebas iniciales

1. `Get-SmbConnection` en Windows muestra sesiones cliente.
2. `Get-SmbShare` consulta recursos del servidor autorizado.
3. Revisar eventos de acceso y cuentas utilizadas.
4. Comparar ACL share y NTFS si falla acceso.

### Síntomas y causas frecuentes

- **Situación 1:** Credenciales correctas pero ACL deniega lectura.
- **Situación 2:** Movimientos masivos de archivos tras compromiso.
- **Situación 3:** SMBv1 habilitado por compatibilidad con equipo antiguo.

### Controles y mantenimiento

- Deshabilitar SMBv1 y aplicar firma/cifrado según política.
- Restringir TCP 445 entre segmentos.
- Revisar cuentas de servicio y permisos mínimos de recursos.

### Qué lo diferencia de otros servicios

Comparado con los demás protocolos del grupo compartición de archivos e impresoras, SMB tiene una función específica y no debe sustituir controles de autenticación, segmentación ni monitoreo.



## 16.27 LDAP — Acceso a servicios de directorio

**Función y contexto:** Consulta y modifica entradas de directorio organizadas en DN, atributos y esquemas. LDAP no es Kerberos: uno accede a información de directorio; el otro maneja autenticación por tickets.

**Referencias técnicas:** RFC 4511; RFC 4513 autenticación. **Transporte/puertos habituales:** TCP 389; LDAPS TCP 636 habitual. **Participantes:** Cliente LDAP y servidor de directorio. Un estándar describe el comportamiento interoperable; no obliga a que una organización use siempre el puerto predeterminado ni determina por sí solo las políticas de acceso.


### Qué problema resuelve LDAP y qué no hace

LDAP se ubica en el grupo **acceso a servicios de directorio**. Para analizar un incidente conviene identificar primero qué parte de la comunicación depende de este mecanismo y qué parte depende de servicios de otra capa. Un resultado positivo del protocolo no debe confundirse con éxito de la aplicación completa.



### Secuencia de comunicación

```mermaid
flowchart TD
    S0["Cliente conecta"]
    S1["negocia TLS si procede"]
    S0 --> S1
    S2["bind"]
    S1 --> S2
    S3["search/modify"]
    S2 --> S3
    S4["recibe entradas/resultados"]
    S3 --> S4
    S5["unbind."]
    S4 --> S5
```


### Interpretación de fases y campos

1. **Detalle 1.** DN identifica una entrada en árbol.
2. **Detalle 2.** Filter define criterios de búsqueda; se debe escapar de forma segura.
3. **Detalle 3.** Bind puede ser simple o mecanismos SASL.
4. **Detalle 4.** LDAP signing/channel binding pueden ser relevantes en entornos AD.
5. **Detalle 5.** LDAP sobre TLS protege canal, no otorga permisos extra.

### Ejemplo operativo comentado

**Escenario resuelto.** Una aplicación autentica pero no encuentra grupos: LDAP busca bajo OU incorrecta. La falla es de consulta, no del password.



### Comprobaciones en entorno administrado

1. `ldapsearch` sobre directorio de prueba autorizado.
2. Verificar bind, base DN, filtro y scope.
3. Revisar logs de intentos fallidos y operaciones de escritura.
4. Comparar permisos de lectura anónima con política.

### Errores que cambian el diagnóstico

- **Situación 1:** Consulta devuelve cero por base DN incorrecta.
- **Situación 2:** Bind funciona pero operación MODIFY es denegada.
- **Situación 3:** Simple bind sin cifrado expone credenciales.

### Medidas de seguridad operativa

- Exigir cifrado y controles de firma según plataforma.
- Usar cuentas de lectura limitada para integraciones.
- Validar filtros y tamaños de resultados para evitar abuso.

### Límites frente a protocolos relacionados

Comparado con los demás protocolos del grupo acceso a servicios de directorio, LDAP tiene una función específica y no debe sustituir controles de autenticación, segmentación ni monitoreo.



## 16.28 RADIUS — AAA de acceso a red

**Función y contexto:** Centraliza Authentication, Authorization y Accounting para acceso a Wi-Fi empresarial, VPN y dispositivos. No equivale a DHCP ni a Kerberos, aunque puede integrarse con identidades.

**Referencias técnicas:** RFC 2865; RFC 2866 accounting; RFC 6614 RADIUS/TLS. **Transporte/puertos habituales:** UDP 1812 auth; UDP 1813 accounting; TLS depende despliegue. **Participantes:** NAS/autenticador, servidor RADIUS y base de identidades. Un estándar describe el comportamiento interoperable; no obliga a que una organización use siempre el puerto predeterminado ni determina por sí solo las políticas de acceso.


### Qué problema resuelve RADIUS y qué no hace

RADIUS se ubica en el grupo **aaa de acceso a red**. Para analizar un incidente conviene identificar primero qué parte de la comunicación depende de este mecanismo y qué parte depende de servicios de otra capa. Un resultado positivo del protocolo no debe confundirse con éxito de la aplicación completa.



### Ruta de la solicitud

```mermaid
flowchart TD
    S0["Usuario solicita acceso"]
    S1["NAS construye Access-Request"]
    S0 --> S1
    S2["RADIUS valida"]
    S1 --> S2
    S3["Access-Accept/Reject/Challenge"]
    S2 --> S3
    S4["se aplica política"]
    S3 --> S4
    S5["accounting."]
    S4 --> S5
```


### Lectura técnica del recorrido

1. **Detalle 1.** Access-Request transporta atributos del acceso.
2. **Detalle 2.** Access-Challenge permite métodos con interacción adicional.
3. **Detalle 3.** Access-Accept no configura por sí solo los servicios de aplicación.
4. **Detalle 4.** Accounting registra inicio, actualización y fin de sesión.
5. **Detalle 5.** El secreto compartido clásico y el transporte requieren diseño cuidadoso.

### Un caso de diagnóstico

**Escenario resuelto.** Un equipo conecta al SSID pero no recibe IP. RADIUS autorizó; el siguiente paso es revisar DHCP en VLAN asignada.



### Verificación del servicio

1. Consultar logs del servidor RADIUS y del NAS autorizado.
2. Correlacionar usuario, NAS-IP, MAC y hora.
3. Revisar certificado EAP-TLS y cadena de confianza donde corresponda.
4. Distinguir problema de Wi-Fi radio de rechazo AAA.

### Fallos específicos

- **Situación 1:** Contraseña correcta pero grupo sin permisos para VLAN.
- **Situación 2:** Certificado de servidor RADIUS no confiable para supplicant.
- **Situación 3:** Accounting ausente pese a acceso concedido.

### Recomendaciones de protección

- Preferir EAP-TLS cuando sea apropiado, con validación de certificados.
- Segmentar y limitar clientes RADIUS autorizados.
- Monitorear Access-Reject anómalos sin confundirlos con ataques automáticamente.

### Contraste con herramientas cercanas

Comparado con los demás protocolos del grupo aaa de acceso a red, RADIUS tiene una función específica y no debe sustituir controles de autenticación, segmentación ni monitoreo.



## 16.29 TFTP — Transferencia simple sin autenticación

**Función y contexto:** Transfiere archivos mediante bloques y ACK simples, con mínimo estado y sin cifrado ni autenticación. Se utiliza en algunos procesos de arranque o firmware dentro de redes controladas.

**Referencias técnicas:** RFC 1350. **Transporte/puertos habituales:** UDP 69 inicial; transferencias usan TID negociados. **Participantes:** Cliente y servidor TFTP. Un estándar describe el comportamiento interoperable; no obliga a que una organización use siempre el puerto predeterminado ni determina por sí solo las políticas de acceso.


### Qué problema resuelve TFTP y qué no hace

TFTP se ubica en el grupo **transferencia simple sin autenticación**. Para analizar un incidente conviene identificar primero qué parte de la comunicación depende de este mecanismo y qué parte depende de servicios de otra capa. Un resultado positivo del protocolo no debe confundirse con éxito de la aplicación completa.



### Diagrama de mensajes

```mermaid
flowchart TD
    S0["RRQ/WRQ"]
    S1["DATA bloque"]
    S0 --> S1
    S2["ACK"]
    S1 --> S2
    S3["siguiente bloque"]
    S2 --> S3
    S4["fin de transferencia."]
    S3 --> S4
```


### Detalles de los mensajes y sus efectos

1. **Detalle 1.** El primer intercambio usa puerto 69; luego aparecen identificadores de transferencia.
2. **Detalle 2.** Cada bloque requiere confirmación.
3. **Detalle 3.** No ofrece cuentas ni confidencialidad.
4. **Detalle 4.** Errores se comunican con paquetes ERROR.
5. **Detalle 5.** Timeout y reintentos pueden duplicar bloques o alargar transferencias.

### Situación resuelta

**Escenario resuelto.** Una actualización falla aunque UDP 69 está abierto: los puertos de transferencia posteriores no pasan el firewall.



### Configuración y pruebas iniciales

1. Revisar que el servidor solo exponga directorio autorizado.
2. Comparar hash de firmware entregado con valor oficial fuera de banda.
3. Capturar RRQ/WRQ de prueba en red aislada.
4. Verificar si arranque PXE o equipo legado realmente lo requiere.

### Síntomas y causas frecuentes

- **Situación 1:** Transferencia falla en firewall que solo permite UDP 69.
- **Situación 2:** Firmware incorrecto por versión mal nombrada.
- **Situación 3:** Servidor expuesto permite descarga de configuraciones.

### Controles y mantenimiento

- No publicar TFTP en Internet.
- Restringir por VLAN y ventana operativa.
- Verificar firma/hash de imágenes antes de instalar.

### Qué lo diferencia de otros servicios

Comparado con los demás protocolos del grupo transferencia simple sin autenticación, TFTP tiene una función específica y no debe sustituir controles de autenticación, segmentación ni monitoreo.



## 16.30 NDP/RA — Descubrimiento de vecinos y routers IPv6

**Función y contexto:** Permite descubrir routers y vecinos, resolver direcciones L2 y autoconfigurar IPv6. No utiliza ARP y algunas funciones se complementan con DHCPv6.

**Referencias técnicas:** RFC 4861 Neighbor Discovery; RFC 4862 SLAAC; RFC 6106/8106 RDNSS. **Transporte/puertos habituales:** ICMPv6 tipos 133–137 y otros; no TCP/UDP. **Participantes:** Host IPv6, router, vecinos. Un estándar describe el comportamiento interoperable; no obliga a que una organización use siempre el puerto predeterminado ni determina por sí solo las políticas de acceso.


### Qué problema resuelve NDP/RA y qué no hace

NDP/RA se ubica en el grupo **descubrimiento de vecinos y routers ipv6**. Para analizar un incidente conviene identificar primero qué parte de la comunicación depende de este mecanismo y qué parte depende de servicios de otra capa. Un resultado positivo del protocolo no debe confundirse con éxito de la aplicación completa.



### Secuencia de comunicación

```mermaid
flowchart TD
    S0["Host envía RS"]
    S1["router responde RA"]
    S0 --> S1
    S2["host configura prefijo/SLAAC"]
    S1 --> S2
    S3["NS/NA localiza vecinos"]
    S2 --> S3
    S4["tráfico."]
    S3 --> S4
```


### Interpretación de fases y campos

1. **Detalle 1.** RA puede anunciar prefijos y parámetros.
2. **Detalle 2.** RS solicita anuncios en lugar de esperar intervalos.
3. **Detalle 3.** NS/NA reemplazan resolución ARP.
4. **Detalle 4.** DAD busca duplicados de dirección IPv6.
5. **Detalle 5.** Bloquear todo ICMPv6 rompe funciones esenciales.

### Ejemplo operativo comentado

**Escenario resuelto.** Un equipo navega por IPv4 pero no por IPv6. Un firewall bloquea Neighbor Advertisement; el problema no está en DNS.



### Comprobaciones en entorno administrado

1. `ip -6 addr`, `ip -6 route` y `ip -6 neigh` en Linux.
2. Revisar anuncios RA desde routers autorizados.
3. Verificar RA Guard en switches cuando corresponda.
4. Comprobar DHCPv6 y RDNSS según política.

### Errores que cambian el diagnóstico

- **Situación 1:** Router Advertisement falso altera gateway en segmento.
- **Situación 2:** Host IPv6 obtiene ruta pero no DNS esperado.
- **Situación 3:** Reglas bloquean ICMPv6 Neighbor Solicitation.

### Medidas de seguridad operativa

- Controlar quién puede enviar RA en accesos.
- Mantener inventario IPv6 real, incluso si se prioriza IPv4.
- No asumir que apagar DHCPv6 desactiva IPv6.

### Límites frente a protocolos relacionados

Comparado con los demás protocolos del grupo descubrimiento de vecinos y routers ipv6, NDP/RA tiene una función específica y no debe sustituir controles de autenticación, segmentación ni monitoreo.




# 17. Escenarios donde los protocolos trabajan juntos
Una red real no ejecuta protocolos como fichas sueltas. La mayor parte de los incidentes involucra varias capas y una persona de Blue Team debe reconstruirlas sin confundir una falla de red con una falla de permisos. Los siguientes recorridos son **simulaciones**, no reportes de incidentes reales. Todas las conclusiones se limitan a los datos mencionados.

## 17.1 Inicio de jornada en una notebook corporativa

**Protocolos que intervienen:** DHCP + ARP + DNS + NTP + HTTPS.
**Situación inicial:** Una notebook arranca en la VLAN de usuarios; recibe IP por DHCP, resuelve gateway local mediante ARP, sincroniza hora, consulta DNS y abre portal HTTPS.

### La secuencia completa

1. El DHCP entrega IP y gateway
2. ARP encuentra la MAC del gateway
3. NTP ajusta el reloj
4. DNS entrega la IP del portal
5. TLS confirma identidad del sitio
6. HTTP solicita la página.

### Dónde empieza el error de interpretación

Conexión Wi-Fi estable pero DHCP sin OFFER: el problema se ubica antes de DNS y HTTPS.

### Evidencia y conclusión

**Hallazgo del caso ficticio:** El switch registra un servidor DHCP no aprobado que anuncia otra puerta de enlace.
**Conclusión:** La falla inicial corresponde a configuración de red no autorizada, no a un error web.

### Qué implementaría para prevenir o detectar el problema

Snooping por VLAN, segmentación del pool, monitoreo de cambios, logs de asignaciones, NTP corporativo.


## 17.2 Ingreso remoto por VPN a un servidor

**Protocolos que intervienen:** DNS + TCP + TLS + RADIUS + SSH.
**Situación inicial:** Una persona trabaja desde afuera y se conecta a VPN empresarial antes de iniciar una sesión SSH sobre un servidor Linux.

### La secuencia completa

1. DNS encuentra concentrador
2. TLS protege o negocia canal VPN según producto
3. RADIUS o IdP autoriza el acceso
4. Rutas VPN habilitan conexión TCP 22
5. SSH autentica al servidor y al usuario.

### Dónde empieza el error de interpretación

VPN conecta pero TCP 22 falla: revisar ACL y rutas, no resetear contraseña SSH de inmediato.

### Evidencia y conclusión

**Hallazgo del caso ficticio:** El log AAA indica Access-Accept y el firewall VPN indica bloqueo del segmento de servidores.
**Conclusión:** La identidad fue aceptada en VPN, pero una política de segmentación impidió la administración remota.

### Qué implementaría para prevenir o detectar el problema

MFA, acceso por roles, jump host, registros correlacionados, restricciones de clave SSH.


## 17.3 Un correo con adjunto atraviesa la organización

**Protocolos que intervienen:** DNS MX + SMTP + MIME + DKIM/DMARC + IMAP.
**Situación inicial:** Un proveedor envía un correo con factura adjunta; la organización recibe el mensaje, lo filtra y lo muestra en un cliente IMAP.

### La secuencia completa

1. DNS MX localiza dominio de recepción
2. SMTP transporta
3. MIME delimita adjunto
4. SPF/DKIM/DMARC aportan señales de autenticación/alineación
5. IMAP presenta mensaje al usuario.

### Dónde empieza el error de interpretación

El MTA acepta mensaje pero el usuario no lo ve: buscar reglas de cuarentena, entregas y carpetas, no asumir que SMTP nunca lo recibió.

### Evidencia y conclusión

**Hallazgo del caso ficticio:** Los registros muestran 250 Accepted y luego regla antiphishing tras evaluación MIME.
**Conclusión:** El mensaje entró a infraestructura pero no llegó a bandeja principal por un control deliberado.

### Qué implementaría para prevenir o detectar el problema

Gateway de correo, validación adjuntos, políticas DMARC, auditoría de cuarentena.


## 17.4 Portal web lento en una sucursal

**Protocolos que intervienen:** DNS + BGP + TCP + TLS + HTTP.
**Situación inicial:** Una sede informa que una aplicación HTTPS tarda veinte segundos; otros edificios operan con normalidad.

### La secuencia completa

1. Resolver encuentra IP
2. BGP decide salida WAN
3. TCP establece conexión
4. TLS autentica
5. HTTP invoca backend.

### Dónde empieza el error de interpretación

DNS resuelve y TLS arranca tarde: revisar RTT, retransmisiones y rutas antes de atribuirlo al código web.

### Evidencia y conclusión

**Hallazgo del caso ficticio:** Traceroute y métricas WAN muestran cambio de ISP y latencia anómala, servidor sin sobrecarga.
**Conclusión:** El cuello de botella se encuentra en tránsito WAN, no en autenticación de la aplicación.

### Qué implementaría para prevenir o detectar el problema

Monitoreo WAN, rutas redundantes, alertas de SLA y pruebas desde múltiples puntos.


## 17.5 Transferencia nocturna de reportes

**Protocolos que intervienen:** NTP + SSH/SFTP + Syslog + SHA-256.
**Situación inicial:** Una tarea autorizada exporta un informe a servidor de recepción mediante SFTP.

### La secuencia completa

1. Hora válida ordena logs
2. SSH autentica host y cuenta
3. SFTP escribe archivo temporal
4. Rename termina carga
5. Checksum compara contenido
6. Syslog recoge errores.

### Dónde empieza el error de interpretación

Login correcto pero hash distinto: revisar bytes y transformaciones, no declarar que SFTP es inseguro.

### Evidencia y conclusión

**Hallazgo del caso ficticio:** Se descubre que el exportador agregó una cabecera distinta entre generación y envío.
**Conclusión:** El archivo no fue interceptado: cambió el contenido en una etapa anterior a la transferencia.

### Qué implementaría para prevenir o detectar el problema

Versionado, hash calculado antes y después, archivos temporales y control de esquema.


## 17.6 Monitoreo de temperatura en sala de equipos

**Protocolos que intervienen:** SNMP + NTP + Syslog + HTTP.
**Situación inicial:** Un UPS y un sensor ambiental alimentan métricas de un panel de operaciones.

### La secuencia completa

1. SNMP lee temperatura y alarmas
2. NTP permite ordenar muestras
3. Syslog envía eventos
4. HTTP consulta tablero.

### Dónde empieza el error de interpretación

Panel verde aunque sensor no responde: verificar frescura de datos y estado de polling.

### Evidencia y conclusión

**Hallazgo del caso ficticio:** La última lectura válida es de tres horas antes; el dashboard seguía mostrando el último valor.
**Conclusión:** No hubo evidencia de temperatura normal en ese período; hubo pérdida de visibilidad.

### Qué implementaría para prevenir o detectar el problema

Alarmar por ausencia de telemetría, timestamp de última muestra, redundancia de sensores.


## 17.7 Servidor recién incorporado al dominio

**Protocolos que intervienen:** DHCP + DNS SRV + NTP + Kerberos + LDAP + SMB.
**Situación inicial:** Una VM Windows se une al dominio y aplica políticas corporativas.

### La secuencia completa

1. DHCP configura red
2. DNS SRV descubre DC
3. NTP mantiene tolerancia
4. Kerberos entrega tickets
5. LDAP consulta directorio
6. SMB accede a SYSVOL.

### Dónde empieza el error de interpretación

Login local funciona, pero GPO falla: revisar acceso a SYSVOL además del DNS del dominio.

### Evidencia y conclusión

**Hallazgo del caso ficticio:** La VM usa un DNS externo por configuración manual y no encuentra registros SRV internos.
**Conclusión:** El fallo de dominio se explica por resolver DNS equivocado.

### Qué implementaría para prevenir o detectar el problema

DNS de dominio correcto, tiempo coherente, ACL de SYSVOL, cambios controlados.


## 17.8 Pérdida de acceso a una impresora de red

**Protocolos que intervienen:** DHCP + ARP + TCP + SNMP.
**Situación inicial:** Usuarios no pueden imprimir, aunque la impresora aparece como encendida en el dashboard.

### La secuencia completa

1. DHCP reserva dirección
2. ARP relaciona IP/MAC
3. TCP conecta servicio de impresión
4. SNMP monitorea estado.

### Dónde empieza el error de interpretación

SNMP responde pero puerto del spooler no: separar plano de gestión de plano de servicio.

### Evidencia y conclusión

**Hallazgo del caso ficticio:** Un cambio de ACL permitió SNMP 161 pero bloqueó el servicio de impresión.
**Conclusión:** El equipo está encendido; la conectividad de la aplicación de impresión está bloqueada.

### Qué implementaría para prevenir o detectar el problema

Reglas documentadas, pruebas de servicio, baselines de puertos.


## 17.9 Falla intermitente de descarga desde FTP heredado

**Protocolos que intervienen:** DNS + TCP + FTP PASV + NAT + Firewall.
**Situación inicial:** Un sistema legado autentica en FTP, pero a veces los listados se congelan.

### La secuencia completa

1. DNS resuelve destino
2. TCP 21 mantiene control
3. PASV anuncia puerto
4. El cliente abre segunda conexión
5. Firewall/NAT necesita reglas coherentes.

### Dónde empieza el error de interpretación

`230 Login successful` pero `425 Cannot open data connection`: inspeccionar canal de datos.

### Evidencia y conclusión

**Hallazgo del caso ficticio:** Servidor anuncia IP privada en respuesta PASV cuando el cliente llega desde Internet.
**Conclusión:** El control funciona, el canal de datos fracasa por NAT.

### Qué implementaría para prevenir o detectar el problema

Migración, configuración de IP externa y rango de puertos pasivos, FTPS/SFTP según caso.


## 17.10 Actualización de firmware de un switch

**Protocolos que intervienen:** DHCP + TFTP + NTP + SHA-256 + Syslog.
**Situación inicial:** Un switch de laboratorio recibe configuración IP y descarga firmware para mantenimiento autorizado.

### La secuencia completa

1. DHCP entrega parámetros si se usa arranque automatizado
2. TFTP copia
3. SHA-256 compara imagen con valor oficial
4. NTP ordena eventos
5. Syslog guarda proceso.

### Dónde empieza el error de interpretación

TFTP informa transferencia completa, pero hash difiere: no instalar firmware.

### Evidencia y conclusión

**Hallazgo del caso ficticio:** La imagen del servidor era versión anterior con nombre similar.
**Conclusión:** La transferencia ocurrió, pero la imagen equivocada no debe desplegarse.

### Qué implementaría para prevenir o detectar el problema

Repositorio controlado, verificación de firma oficial, rollback.


## 17.11 Acceso web por IPv6 falla en una sola VLAN

**Protocolos que intervienen:** RA + NDP + DNS AAAA + ICMPv6 + HTTPS.
**Situación inicial:** Usuarios abren servicios por IPv4 pero fallan conexiones IPv6 en un segmento nuevo.

### La secuencia completa

1. RA anuncia prefijo y gateway
2. NDP descubre MAC
3. DNS AAAA entrega destino
4. ICMPv6 soporta vecino/PMTU
5. HTTPS consume el transporte.

### Dónde empieza el error de interpretación

IPv6 configurado pero no hay vecino del gateway: mirar NS/NA antes de TLS.

### Evidencia y conclusión

**Hallazgo del caso ficticio:** Firewall de la VLAN bloquea ICMPv6 Neighbor Advertisement.
**Conclusión:** Se bloqueó un mecanismo básico de IPv6; no es un certificado defectuoso.

### Qué implementaría para prevenir o detectar el problema

RA Guard adecuado, política IPv6 completa, pruebas dual stack.


## 17.12 Monitoreo de rutas entre sedes

**Protocolos que intervienen:** OSPF + BGP + ICMP + SNMP + Syslog.
**Situación inicial:** Una ruta interna se retira tras falla de uplink; el proveedor conserva BGP activo.

### La secuencia completa

1. OSPF distribuye topología interna
2. BGP maneja salida externa
3. ICMP informa pérdida
4. SNMP y Syslog registran cambios.

### Dónde empieza el error de interpretación

BGP Established no garantiza que OSPF tenga ruta hacia el servicio.

### Evidencia y conclusión

**Hallazgo del caso ficticio:** La adyacencia OSPF cayó por Hello perdido mientras el peer BGP siguió estable.
**Conclusión:** La incidencia es interior a la red de la empresa.

### Qué implementaría para prevenir o detectar el problema

Rutas redundantes, alertas por adyacencia, pruebas de alcance por destino.


## 17.13 Portal de archivos con API y base de datos

**Protocolos que intervienen:** DNS + TLS + HTTP + SQL parametrizado + backups.
**Situación inicial:** Una API permite subir documentos mediante HTTPS y consulta base de datos.

### La secuencia completa

1. DNS ubica servicio
2. TLS protege transporte
3. HTTP transporta solicitud
4. API valida y autoriza
5. BD aplica restricciones
6. Respaldo permite recuperación.

### Dónde empieza el error de interpretación

HTTP 200 y hash distinto no implican interceptación: revisar normalización del documento.

### Evidencia y conclusión

**Hallazgo del caso ficticio:** El pipeline transformaba saltos de línea en archivos antes de persistir.
**Conclusión:** La corrupción ocurre en transformación de aplicación, no en la ruta de red.

### Qué implementaría para prevenir o detectar el problema

Integridad binaria, validación de contenido, contratos de API, pruebas de restauración.


## 17.14 Acceso Wi-Fi empresarial a servicios internos

**Protocolos que intervienen:** RADIUS + DHCP + DNS + HTTPS + Syslog.
**Situación inicial:** Un usuario se autentica en red inalámbrica corporativa con certificado.

### La secuencia completa

1. RADIUS valida credencial de dispositivo
2. El controlador asigna VLAN
3. DHCP entrega IP de VLAN
4. DNS resuelve intranet
5. HTTPS sirve aplicación
6. Syslog registra.

### Dónde empieza el error de interpretación

RADIUS Accept pero dirección APIPA: revisar relay DHCP de VLAN asignada.

### Evidencia y conclusión

**Hallazgo del caso ficticio:** La VLAN 240 fue agregada sin configurar helper hacia DHCP.
**Conclusión:** La autenticación fue exitosa, pero faltó configuración de direccionamiento.

### Qué implementaría para prevenir o detectar el problema

Pruebas por VLAN, control de certificados y plan de cambios.


## 17.15 Revisión de fuga de datos mediante SMB y correo

**Protocolos que intervienen:** SMB + DNS + SMTP + MIME + TLS.
**Situación inicial:** Una alerta informa archivos sensibles consultados desde un share y correo saliente voluminoso.

### La secuencia completa

1. SMB registra acceso
2. DNS resuelve destinatarios
3. SMTP transporta mensaje
4. MIME empaqueta adjuntos
5. TLS protege salto de transporte.

### Dónde empieza el error de interpretación

Volumen no prueba filtración: correlacionar usuario, hash de documento y destinatario permitido.

### Evidencia y conclusión

**Hallazgo del caso ficticio:** Las evidencias muestran envío a buzón interno de auditoría aprobado y regla de retención.
**Conclusión:** Actividad legítima de auditoría; ajustar detección sin eliminar cobertura.

### Qué implementaría para prevenir o detectar el problema

DLP, clasificación documental, privilegios mínimos, aprobaciones de intercambio.


## 17.16 Problema de hora al investigar autenticaciones

**Protocolos que intervienen:** NTP + Kerberos + Syslog + SIEM.
**Situación inicial:** Un analista ve accesos que parecen ocurrir antes del fallo de credenciales.

### La secuencia completa

1. NTP sincroniza equipos
2. Kerberos exige tiempo razonablemente coherente
3. Syslog remite eventos
4. SIEM normaliza para cronología.

### Dónde empieza el error de interpretación

La zona horaria del dispositivo no coincide: conservar raw y convertir timestamps.

### Evidencia y conclusión

**Hallazgo del caso ficticio:** Una VM tenía offset +7 minutos por fuente de tiempo incorrecta.
**Conclusión:** La secuencia original estaba mal ordenada por desfase, no porque la cuenta viajara en el tiempo.

### Qué implementaría para prevenir o detectar el problema

Alarmas por drift, UTC coherente, monitoreo de fuentes y precisión.


## 17.17 Corte aparente de DNS durante mantenimiento

**Protocolos que intervienen:** DNS + TCP/UDP + ICMP + HTTP.
**Situación inicial:** Usuarios informan “Internet caído” cuando el navegador no abre un portal.

### La secuencia completa

1. DNS resuelve
2. TCP/UDP transporta consultas
3. ICMP prueba camino
4. HTTP requiere nombre o dirección.

### Dónde empieza el error de interpretación

Acceso HTTPS por IP funciona pero por nombre falla: separar resolución de servicio.

### Evidencia y conclusión

**Hallazgo del caso ficticio:** Consulta UDP 53 se pierde y TCP 53 sí funciona tras cambio de firewall.
**Conclusión:** La aplicación sigue disponible; se afectó la resolución de nombres.

### Qué implementaría para prevenir o detectar el problema

Permitir TCP/UDP DNS conforme al diseño, monitorear resolvers.


## 17.18 Cambios inesperados en switches

**Protocolos que intervienen:** SSH + SNMP + Syslog + NTP.
**Situación inicial:** Aparecen VLAN nuevas y un administrador niega haber hecho modificaciones.

### La secuencia completa

1. SSH permite gestión
2. SNMP observa interfaces
3. Syslog recoge cambios
4. NTP ordena sesión y comandos.

### Dónde empieza el error de interpretación

Logs de cambio sin usuario consistente requieren revisar AAA y jump host.

### Evidencia y conclusión

**Hallazgo del caso ficticio:** La modificación corresponde a tarea aprobada automatizada con cuenta de servicio.
**Conclusión:** Cambio autorizado pero visibilidad operativa mejorable.

### Qué implementaría para prevenir o detectar el problema

Control de cambios, cuentas individuales, registro de automatización, autenticación fuerte.


## 17.19 Notificación masiva por una aplicación

**Protocolos que intervienen:** HTTP + SMTP + DNS MX + DKIM + IMAP.
**Situación inicial:** Una aplicación envía recordatorios y los destinatarios reportan demoras.

### La secuencia completa

1. HTTP dispara evento
2. SMTP encola
3. DNS resuelve MX
4. DKIM firma
5. IMAP muestra tras entrega.

### Dónde empieza el error de interpretación

API indica trabajo aceptado, pero SMTP responde 451 al destino: reintentos diferidos.

### Evidencia y conclusión

**Hallazgo del caso ficticio:** Proveedor remoto limita tasa por reputación y devuelve respuestas temporales.
**Conclusión:** No hay pérdida confirmada; hay demora controlada por respuesta 4xx.

### Qué implementaría para prevenir o detectar el problema

Rate limiting, backoff, alertas de cola, monitoreo de reputación.


## 17.20 Puerto SSH activo en un servidor inesperado

**Protocolos que intervienen:** DNS + TCP + SSH + Syslog + IAM.
**Situación inicial:** Inventario marca un servidor que no debería permitir administración directa.

### La secuencia completa

1. DNS identifica hostname
2. TCP 22 responde
3. SSH negocia
4. IAM controla usuarios
5. Syslog guarda accesos.

### Dónde empieza el error de interpretación

Banner SSH solo prueba servicio expuesto; revisar ACL y sesiones antes de hablar de compromiso.

### Evidencia y conclusión

**Hallazgo del caso ficticio:** Solo permite redes de gestión y no hay inicios de sesión fuera de ventana.
**Conclusión:** Exposición limitada y documentada; aún corresponde revisar necesidad del servicio.

### Qué implementaría para prevenir o detectar el problema

Bastion, segmentación, inventario, endurecimiento de SSH y reglas.


## 17.21 Respaldo remoto falla de forma selectiva

**Protocolos que intervienen:** SFTP + SSH + DNS + TCP + checksum.
**Situación inicial:** Un backup incremental sube a destino SFTP, pero un archivo grande falla.

### La secuencia completa

1. DNS resuelve
2. TCP mantiene transporte
3. SSH autentica
4. SFTP escribe bloques
5. Checksum valida copia.

### Dónde empieza el error de interpretación

Archivos pequeños OK y grandes cortan: revisar cuota y almacenamiento antes de culpar cifrado.

### Evidencia y conclusión

**Hallazgo del caso ficticio:** Destino alcanzó cuota del usuario luego de cargar algunos bloques.
**Conclusión:** La falla está en almacenamiento remoto.

### Qué implementaría para prevenir o detectar el problema

Alerta de capacidad, escritura temporal, comprobación de integridad.


## 17.22 Revisión de resolución interna tras despliegue

**Protocolos que intervienen:** DHCP + DNS + HTTP + TLS.
**Situación inicial:** Un servicio nuevo abre desde algunos equipos y desde otros no.

### La secuencia completa

1. DHCP puede entregar DNS distintos por segmento
2. Cada resolver maneja cachés y TTL
3. HTTP/TLS llega a backend elegido.

### Dónde empieza el error de interpretación

Una subred mantiene A antiguo hasta TTL, otra ya ve IP nueva.

### Evidencia y conclusión

**Hallazgo del caso ficticio:** Los clientes usan resolvers con políticas de caché distintas.
**Conclusión:** Despliegue con transición incompleta, no credenciales comprometidas.

### Qué implementaría para prevenir o detectar el problema

Plan de cambio DNS, TTL programado, health checks en ambas IP.


## 17.23 Auditoría de acceso a armario de cableado

**Protocolos que intervienen:** Control físico + SNMP + Syslog + SSH.
**Situación inicial:** Se abre un rack fuera de horario y un switch registra flapping de puertos.

### La secuencia completa

1. Control físico registra tarjeta
2. SNMP muestra interfaces
3. Syslog registra link state
4. SSH registra cambios de gestión.

### Dónde empieza el error de interpretación

Apertura de gabinete y enlace caído coinciden, pero correlación temporal no identifica autor por sí sola.

### Evidencia y conclusión

**Hallazgo del caso ficticio:** Ticket de mantenimiento describe reemplazo de patch cord por técnico autorizado.
**Conclusión:** La intervención fue legítima; un ticket faltante había generado incertidumbre.

### Qué implementaría para prevenir o detectar el problema

MFA físico, cámaras según política, inventario de cables, horarios de mantenimiento.


## 17.24 Conexión segura de FTP legado

**Protocolos que intervienen:** FTP + FTPS + TLS + Firewall/NAT.
**Situación inicial:** La organización debe mantener conexión con proveedor que solo ofrece FTPS.

### La secuencia completa

1. FTP controla sesión
2. AUTH TLS protege canal
3. PROT P cifra datos
4. PASV abre puerto negociado
5. Firewall limita origen.

### Dónde empieza el error de interpretación

AUTH TLS OK pero `PROT C`: datos de archivo quedan expuestos.

### Evidencia y conclusión

**Hallazgo del caso ficticio:** La configuración antigua no exigía PROT P, aunque el certificado era válido.
**Conclusión:** Se confirma debilidad de configuración de FTPS, no ausencia de TLS total.

### Qué implementaría para prevenir o detectar el problema

Exigir PROT P, certificados, rango pasivo restringido y plan de migración.


## 17.25 Ataque de correo simulado en entrenamiento

**Protocolos que intervienen:** SMTP + MIME + SPF/DKIM/DMARC + HTTP + DNS.
**Situación inicial:** Un mensaje de prueba contiene un enlace de apariencia legítima hacia dominio de documentación.

### La secuencia completa

1. SMTP transporta
2. MIME arma cuerpo HTML
3. SPF/DKIM/DMARC evalúan remitente
4. DNS resuelve enlace
5. HTTP registra clic si ocurre.

### Dónde empieza el error de interpretación

Autenticación DMARC correcta no garantiza que el contenido no sea phishing: puede enviarse desde cuenta comprometida.

### Evidencia y conclusión

**Hallazgo del caso ficticio:** El remitente fue un buzón de simulación aprobado, pero la plataforma no etiquetó la campaña.
**Conclusión:** Actividad controlada; lección sobre diferencia entre autenticidad del dominio y benignidad del contenido.

### Qué implementaría para prevenir o detectar el problema

Etiquetado de simulaciones, coordinación con SOC y métricas claras.


## 17.26 API consulta datos con identidad externa

**Protocolos que intervienen:** HTTPS + OAuth + HTTP + SQL + Syslog.
**Situación inicial:** Una integración consulta datos de proveedores mediante token.

### La secuencia completa

1. HTTPS cifra
2. OAuth delega permisos
3. HTTP invoca endpoint
4. Backend valida autorización
5. SQL consulta
6. Syslog registra decisión.

### Dónde empieza el error de interpretación

Token válido no implica permiso a cualquier recurso: verificar scope, audiencia y ownership del objeto.

### Evidencia y conclusión

**Hallazgo del caso ficticio:** Una API ignoraba tenant_id de consulta y devolvía datos de otro cliente.
**Conclusión:** Falla de control de acceso a nivel de objeto, no error de TLS.

### Qué implementaría para prevenir o detectar el problema

Autorización por objeto, tests cross-tenant y auditoría de acceso.


## 17.27 Caída parcial de Internet por rutas

**Protocolos que intervienen:** BGP + DNS + ICMP + TLS.
**Situación inicial:** Usuarios de un ISP no alcanzan portal, otros sí.

### La secuencia completa

1. DNS ofrece IP correcta
2. BGP gobierna anuncios globales
3. ICMP puede registrar destino inaccesible
4. TLS no arranca si falta camino.

### Dónde empieza el error de interpretación

Resolver responde igual en ambas regiones, pero traceroute falla en AS intermedio.

### Evidencia y conclusión

**Hallazgo del caso ficticio:** Prefijo fue retirado de una sesión BGP del proveedor.
**Conclusión:** Indisponibilidad relacionada con propagación de rutas.

### Qué implementaría para prevenir o detectar el problema

Múltiples peers, observabilidad externa, rollback de políticas.


## 17.28 Detección de botnet IoT sin suposiciones

**Protocolos que intervienen:** DHCP + DNS + NTP + HTTP + SNMP.
**Situación inicial:** Cámara IP realiza consultas DNS periódicas y conexiones HTTPS nuevas.

### La secuencia completa

1. DHCP permite ubicar MAC/IP
2. NTP ordena eventos
3. DNS registra destinos
4. HTTP/TLS revela metadatos disponibles
5. SNMP indica firmware.

### Dónde empieza el error de interpretación

Beaconing aparente no prueba C2; consultar documentación de actualizaciones y tráfico normal.

### Evidencia y conclusión

**Hallazgo del caso ficticio:** La cámara consultaba plataforma de gestión cada cinco minutos, según fabricante.
**Conclusión:** Falso positivo explicado por mantenimiento legítimo.

### Qué implementaría para prevenir o detectar el problema

Segmentación IoT, inventario, egress control y baseline de destinos.


## 17.29 Errores de sincronización de buzón

**Protocolos que intervienen:** SMTP + IMAP + POP3 + MIME.
**Situación inicial:** Un empleado configura dos clientes distintos y reporta desaparición de correos.

### La secuencia completa

1. SMTP entrega
2. IMAP muestra servidor
3. POP3 descarga y puede borrar
4. MIME interpreta mensajes.

### Dónde empieza el error de interpretación

La copia del servidor desaparece después de sesión POP3 que aplicó borrado.

### Evidencia y conclusión

**Hallazgo del caso ficticio:** Se confirma que el segundo cliente tenía habilitado “quitar del servidor”.
**Conclusión:** El comportamiento es una configuración accidental del cliente, no un borrado remoto malicioso.

### Qué implementaría para prevenir o detectar el problema

Estandarizar cliente IMAP, backups, política de retención.


## 17.30 Diagnóstico de DNSSEC y HTTPS

**Protocolos que intervienen:** DNSSEC + DNS + TLS + HTTP.
**Situación inicial:** La web tiene certificado válido, pero algunos resolvers rechazan el nombre.

### La secuencia completa

1. DNSSEC valida cadena de firmas DNS
2. DNS entrega registros
3. TLS valida servidor
4. HTTP sirve aplicación.

### Dónde empieza el error de interpretación

Validación DNSSEC falla antes del handshake TLS: el certificado no participa todavía.

### Evidencia y conclusión

**Hallazgo del caso ficticio:** El dominio tiene DS desactualizado después de rotación de claves DNSSEC.
**Conclusión:** Indisponibilidad por delegación DNSSEC incorrecta.

### Qué implementaría para prevenir o detectar el problema

Planificar rotaciones de KSK/ZSK y monitorear validadores múltiples.


# 18. Cuadros de implementación segura: validación, integridad, ofuscación y camuflaje
Estos ejemplos son defensivos. En desarrollo seguro la dificultad no está solo en escribir una función que filtre texto, sino en coordinar la validación de entrada, la autorización de negocio, las restricciones de la base y las auditorías. Los fragmentos se presentan con datos de ejemplo y deben adaptarse a los contratos y bibliotecas del proyecto real.

## 18.1 El camino de un dato, desde HTTP hasta la base

```mermaid
flowchart TD
    E0["Cliente envía JSON"]
    E1["Límite de tamaño y parser confiable"]
    E0 --> E1
    E2["Normalización específica del campo"]
    E1 --> E2
    E3["Validación sintáctica y de negocio"]
    E2 --> E3
    E4["Autenticación y autorización del actor"]
    E3 --> E4
    E5["Consulta parametrizada"]
    E4 --> E5
    E6["Constraint y transacción en BD"]
    E5 --> E6
    E7["Commit confirmado"]
    E6 --> E7
    E8["Registro de auditoría sin secretos"]
    E7 --> E8
    E9["Respuesta con identificador de operación"]
    E8 --> E9
```

| Etapa | Qué protege | Ejemplo de rechazo | Responsable típico |
| --- | --- | --- | --- |
| Límite de request | Disponibilidad del parser | Body demasiado grande | Gateway/API |
| Parseo | Estructura del dato | JSON inválido | Framework |
| Normalización | Representación canónica | Caracteres Unicode incompatibles con identificador ASCII | Backend |
| Validación | Contrato de negocio | Cantidad negativa | Backend |
| Autenticación | Identidad de actor | Token ausente | IdP/Backend |
| Autorización | Recurso permitido | Pedido de otro tenant | Backend |
| Parametrización | Separación dato/código | Intento de modificar sintaxis SQL | Driver/DB |
| Constraint | Estado consistente | Foreign key inexistente | Base de datos |
| Transacción | Atomicidad | Actualización parcial | Base de datos |
| Auditoría | Trazabilidad | Modificación sin actor ni timestamp | Backend/SIEM |

## 18.2 Identificadores Unicode

**Situación:** Una API recibe `cliente_id` con caracteres que se parecen visualmente a letras ASCII.
**Implementación correcta:** Definir alfabeto permitido y normalización consistente; rechazar entradas ambiguas para identificadores sensibles.
**Error común:** Cambiar a minúsculas sin política puede fusionar dos identidades distintas.
**Cómo lo comprobaría:** Probar mayúsculas, minúsculas, espacios, confusables y normalization forms.


## 18.3 Normalización de rutas

**Situación:** Un servicio recibe rutas de archivos de distintos sistemas operativos.
**Implementación correcta:** Resolver ruta contra un directorio base autorizado y verificar pertenencia después de canonicalizar.
**Error común:** No confiar en comparar strings crudos ni en reemplazar `../` de forma parcial.
**Cómo lo comprobaría:** Probar rutas relativas, separadores alternos y enlaces simbólicos en entorno controlado.


## 18.4 Procedimiento almacenado con SQL dinámico

**Situación:** Una búsqueda con stored procedure arma cláusulas de filtro concatenando texto.
**Implementación correcta:** Usar parámetros verdaderos, listas permitidas para identificadores y evitar ejecución dinámica si no hace falta.
**Error común:** Stored procedure no es inmunidad automática contra SQL injection.
**Cómo lo comprobaría:** Revisar plan, permisos EXECUTE y registros de errores sin secretos.


## 18.5 Reutilización de SDK HTTP

**Situación:** Cinco servicios copiaron un cliente HTTP con TLS verification desactivado.
**Implementación correcta:** Actualizar biblioteca común y forzar validación de certificados en configuración central.
**Error común:** El código reutilizado propaga la misma vulnerabilidad en cinco productos.
**Cómo lo comprobaría:** Inventariar dependencias y hacer pruebas de TLS antes de publicar versión.


## 18.6 Ofuscación de cliente web

**Situación:** Frontend incluye una API key secreta dentro de código JavaScript minificado.
**Implementación correcta:** Mover secreto a backend; usar credenciales limitadas y rotación; minificar solo para distribución.
**Error común:** Ofuscación no oculta un secreto de alguien que puede descargar el bundle.
**Cómo lo comprobaría:** Inspeccionar assets compilados, source maps publicados y secretos expuestos.


## 18.7 Camuflaje de endpoints administrativos

**Situación:** Un equipo renombra `/admin` a un nombre difícil de adivinar.
**Implementación correcta:** Exigir autenticación fuerte, autorización por rol, segmentación y logs de acceso.
**Error común:** Una URL secreta no es un control de autorización.
**Cómo lo comprobaría:** Intentar acceso con usuario sin rol y verificar respuesta 403 y auditoría.


## 18.8 Validación del lado cliente

**Situación:** Formulario HTML bloquea montos negativos, pero API recibe solicitudes directas.
**Implementación correcta:** Validar nuevamente en servidor y aplicar CHECK en base de datos.
**Error común:** El navegador no es frontera de confianza.
**Cómo lo comprobaría:** Enviar request directo de prueba al backend y confirmar rechazo.


## 18.9 Restricción UNIQUE bajo concurrencia

**Situación:** Dos usuarios intentan reservar el mismo código al mismo tiempo.
**Implementación correcta:** Usar índice UNIQUE y transacción, atrapando conflicto de forma segura.
**Error común:** Un SELECT “si no existe” previo puede sufrir condición de carrera.
**Cómo lo comprobaría:** Lanzar solicitudes simultáneas y comprobar una sola inserción.


## 18.10 Control de versiones de documentos

**Situación:** Dos editores actualizan el mismo recurso casi al mismo tiempo.
**Implementación correcta:** Usar ETag/If-Match o versión optimista y rechazar escritura obsoleta.
**Error común:** Última escritura gana sin aviso puede perder cambios.
**Cómo lo comprobaría:** Simular dos lectores de misma versión y verificar conflicto 409/412 según diseño.


## 18.11 Checksum de paquete

**Situación:** Archivo llega por canal confiable pero aparece dañado al guardarse.
**Implementación correcta:** Comparar checksum/CRC para errores accidentales y SHA-256 para igualdad del contenido.
**Error común:** Checksum simple no autentica al remitente ni previene modificación maliciosa.
**Cómo lo comprobaría:** Alterar un byte en copia de prueba y constatar diferencia.


## 18.12 HMAC en webhook

**Situación:** Una aplicación recibe notificaciones de proveedor externo.
**Implementación correcta:** Validar HMAC sobre bytes exactos y aplicar ventana temporal/replay control.
**Error común:** Comparar strings sin método constante o normalizar antes de verificar puede romper seguridad.
**Cómo lo comprobaría:** Probar firma válida, mensaje modificado, timestamp vencido y replay.


## 18.13 Firma de artefactos

**Situación:** Pipeline entrega paquete para despliegue en múltiples servidores.
**Implementación correcta:** Verificar firma de editor y procedencia con política de publicación.
**Error común:** Hash publicado en el mismo servidor comprometido puede ser cambiado junto al archivo.
**Cómo lo comprobaría:** Comparar manifest firmado, cadena de confianza y artefacto recibido.


## 18.14 Backups consistentes de base

**Situación:** Copia de archivos de BD se hace durante transacciones activas.
**Implementación correcta:** Usar mecanismo de snapshot consistente o backup nativo con WAL/log de transacciones.
**Error común:** Copiar carpetas a mano no asegura que se pueda restaurar.
**Cómo lo comprobaría:** Restaurar en entorno aislado y ejecutar comprobaciones de integridad.


## 18.15 Autorización cross-tenant

**Situación:** API acepta `tenant_id` enviado por cliente sin validarlo contra sesión.
**Implementación correcta:** Derivar contexto de identidad confiable y comprobar propiedad de cada objeto.
**Error común:** Un token válido para un tenant no autoriza datos de otro.
**Cómo lo comprobaría:** Probar lectura y modificación cruzada con dos identidades de ensayo.


## 18.16 SDK desactualizado

**Situación:** Un proveedor de autenticación publicó corrección de validación de tokens.
**Implementación correcta:** Actualizar dependencia, revisar changelog, ejecutar regresión y publicar SBOM.
**Error común:** Reutilizar un SDK sin actualizar crea deuda de seguridad.
**Cómo lo comprobaría:** Verificar versión en dependencias y comportamiento del token inválido.


## 18.17 Logging con datos sensibles

**Situación:** La app escribe cabeceras Authorization y cuerpo completo en logs.
**Implementación correcta:** Excluir secretos, pseudonimizar identificadores y limitar acceso al SIEM.
**Error común:** Más telemetría no siempre significa mejor seguridad.
**Cómo lo comprobaría:** Generar transacción de prueba y buscar que el token no aparezca en registros.


## 18.18 Deserialización de entrada

**Situación:** Servicio acepta objetos complejos desde terceros.
**Implementación correcta:** Usar formatos y tipos explícitos, evitar instanciación arbitraria y validar schema.
**Error común:** El parseo puede ejecutar comportamientos no previstos con frameworks inseguros.
**Cómo lo comprobaría:** Probar campos extra, tipos inesperados y payload grande sin comandos ofensivos.


## 18.19 Manejo de excepciones

**Situación:** Un error 500 revela consulta SQL y rutas de servidor.
**Implementación correcta:** Responder error genérico con request-id y guardar detalle en log protegido.
**Error común:** Ocultar error al usuario no equivale a descartar fallo; debe investigarse.
**Cómo lo comprobaría:** Forzar error de validación de prueba y verificar ambos canales.


## 18.20 Control de acceso por función

**Situación:** Cuenta de lectura invoca endpoint de modificación.
**Implementación correcta:** Aplicar autorización del lado servidor por operación y recurso.
**Error común:** Deshabilitar botón en UI no impide llamar API.
**Cómo lo comprobaría:** Verificar 403 con token de lectura y ausencia de cambios en BD.


## 18.21 Ofuscación de binarios

**Situación:** Una aplicación comercial distribuye cliente ofuscado para dificultar ingeniería inversa.
**Implementación correcta:** Usar ofuscación como barrera complementaria y mantener secretos en servidor o hardware adecuado.
**Error común:** La ofuscación puede complicar debugging y detección, no cambia el modelo de confianza.
**Cómo lo comprobaría:** Evaluar impacto en actualizaciones, crash dumps y soporte.


## 18.22 Camuflaje de servicios

**Situación:** Un daemon escucha en un puerto inusual para reducir escaneos automáticos.
**Implementación correcta:** Aplicar firewall, autenticación y principio de mínimo privilegio independientemente del puerto.
**Error común:** Mover de puerto no protege frente a reconocimiento ni abuso de credenciales.
**Cómo lo comprobaría:** Probar que red no autorizada no llegue al servicio y que logs registren denegación.


## 18.23 Validación de fechas y horarios

**Situación:** Una orden informa una fecha sin zona horaria y se ejecuta dos veces al cambiar horario.
**Implementación correcta:** Usar timestamp con offset/UTC y reglas de negocio para ventanas temporales.
**Error común:** Parsear fecha local ambigua como UTC puede cambiar plazo de operación.
**Cómo lo comprobaría:** Probar cambios de huso, horario de verano y duplicados.


## 18.24 Control de rango financiero

**Situación:** API acepta números flotantes para importes con decimales.
**Implementación correcta:** Usar tipo decimal/fijo, límites y reglas de redondeo centralizadas.
**Error común:** Comparar floats puede generar diferencias de centavos y conflictos de integridad.
**Cómo lo comprobaría:** Probar extremos, cero, cantidades negativas y precisión.


## 18.25 IDOR por URL

**Situación:** Usuario A cambia número de pedido para acceder al de B.
**Implementación correcta:** Resolver identidad real y comprobar permiso a cada recurso antes de devolverlo.
**Error común:** La URL difícil de adivinar no reemplaza validación de ownership.
**Cómo lo comprobaría:** Probar lectura de objeto ajeno y verificar 403/404 según política sin filtración.


## 18.26 Validación de archivo adjunto

**Situación:** Se carga un adjunto con extensión `.jpg` pero el contenido real no es imagen.
**Implementación correcta:** Usar allowlist de tipos, inspección de firma, límites y procesamiento seguro.
**Error común:** Content-Type y extensión son declaraciones controlables por cliente.
**Cómo lo comprobaría:** Probar archivo con etiqueta falsa y confirmar rechazo.


# 19. Cuadros comparativos globales de protocolos y controles

## 19.1 Qué prueba un resultado positivo

| Señal observada | Permite afirmar | No permite afirmar |
| --- | --- | --- |
| DHCP ACK | Se confirmó una concesión según el servidor | El DNS o gateway funciona |
| DNS A válido | El resolver obtuvo un registro A | La app escucha en esa dirección |
| ICMP Echo Reply | Se respondió a un paquete ICMP | HTTP, SSH o SMTP están operativos |
| TCP SYN-ACK | Hay una respuesta al establecimiento TCP | El usuario está autenticado |
| TLS handshake válido | Canal protegido con identidad evaluada | La API autoriza el recurso |
| SSH authentication success | Credencial aceptada por servidor | La actividad posterior es legítima |
| FTP 230 | Autenticación/control aceptado | El canal de datos abrirá |
| FTP 226 | Transferencia de ese intercambio finalizada | El contenido es seguro o idéntico |
| SMTP 250 | El componente aceptó una orden/mensaje | El destinatario lo leyó |
| IMAP \Seen | Flag marcado | Una persona efectivamente leyó contenido |
| SNMP polling exitoso | Agente respondió a un OID | Los datos están actualizados indefinidamente |
| Syslog sin nuevos mensajes | No hay registros recibidos | No ocurrió ninguna actividad |
| Hash SHA-256 coincide | Los contenidos probablemente son idénticos, con seguridad criptográfica muy alta | La fuente es confiable o archivo benigno |
| Backup finalizado | Terminó una operación de copia | La restauración es exitosa |
| HTTP 200 | El servidor respondió éxito semántico de esa solicitud | Se respetaron reglas de autorización de negocio |
| Kerberos TGS emitido | Se emitió ticket para servicio | Acceso a todo recurso posterior concedido |

## 19.2 Protocolos parecidos que no son intercambiables

| A | B | Diferencia esencial | Preferencia habitual |
| --- | --- | --- | --- |
| FTP | SFTP | FTP separa control/datos; SFTP usa SSH | SFTP para intercambio seguro sencillo |
| FTP | FTPS | FTPS mantiene FTP y agrega TLS | FTPS cuando lo exige integración existente |
| SCP | SFTP | SCP copia; SFTP permite operaciones ricas de archivos | SFTP para flujos automatizados complejos |
| SMTP | IMAP | Entrega/reenvío vs consulta/sincronización de buzón | Usar ambos según función |
| POP3 | IMAP | Descarga clásica vs estado sincronizado | IMAP en múltiples dispositivos |
| MIME | SMTP | Estructura de mensaje vs transporte | Complementarios |
| DNS | DHCP | Nombres/registros vs parámetros IP | Se utilizan juntos |
| ARP | NDP | Vecinos IPv4 vs IPv6 | Según familia IP |
| RIP | OSPF | Vector distancia por saltos vs estado enlace | OSPF en redes internas mayores |
| OSPF | BGP | Enrutamiento interno vs interdominio | Roles distintos |
| SNMP | Syslog | Consulta/métrica/trap vs eventos estructurados | Ambos para observabilidad |
| Telnet | SSH | Terminal sin cifrado vs acceso cifrado | SSH |
| HTTP | TLS | Semántica web vs protección de transporte | HTTPS = HTTP protegido |
| NTP | Syslog | Referencia horaria vs colección de eventos | Ambos para investigaciones |

## 19.3 Priorización al investigar un servicio que no responde

```mermaid
flowchart TD
    E0["¿El equipo tiene parámetros IP?"]
    E1["¿Resuelve nombre esperado?"]
    E0 --> E1
    E2["¿Existe ruta/gateway/vecino?"]
    E1 --> E2
    E3["¿El puerto/transporte llega?"]
    E2 --> E3
    E4["¿TLS o autenticación negocian?"]
    E3 --> E4
    E5["¿La aplicación responde?"]
    E4 --> E5
    E6["¿La identidad tiene autorización?"]
    E5 --> E6
    E7["¿El dato persistido supera constraints?"]
    E6 --> E7
    E8["¿Los logs registran secuencia coherente?"]
    E7 --> E8
```

Una condición negativa en una etapa no demuestra que las siguientes estén defectuosas. Conviene corregir el primer error reproducible, volver a probar y recién después avanzar. Para incidentes con impacto, documentar cada paso evita cambios innecesarios.

# 20. Glosario extendido de consulta rápida
- **Lease:** Tiempo durante el cual una configuración DHCP se considera válida.
- **DORA:** Secuencia Discover, Offer, Request, Acknowledge de DHCPv4.
- **Relay:** Agente que reenvía solicitudes DHCP entre subredes.
- **TTL DNS:** Tiempo durante el cual puede reutilizarse una respuesta cacheada.
- **NXDOMAIN:** Respuesta DNS que indica que el nombre consultado no existe.
- **SRV:** Registro DNS que publica ubicación y puerto de servicios.
- **MX:** Registro DNS usado para localizar servidores de recepción de correo.
- **AAAA:** Registro DNS que asocia nombre a dirección IPv6.
- **DNSSEC:** Extensiones de seguridad que autentican respuestas DNS validadas.
- **DoH:** DNS transportado sobre HTTPS.
- **DoT:** DNS transportado sobre TLS.
- **NAT:** Traducción de direcciones y, a veces, puertos entre redes.
- **PMTU:** Máximo tamaño de paquete útil en una ruta concreta.
- **ICMP Time Exceeded:** Señal de expiración de TTL/hop limit.
- **Hop count:** Métrica de distancia por saltos de RIP.
- **LSA:** Anuncio de estado de enlace de OSPF.
- **LSDB:** Base de datos de estado de enlace de OSPF.
- **AS_PATH:** Atributo BGP con secuencia de sistemas autónomos.
- **RPKI:** Infraestructura de claves públicas asociada a recursos de numeración.
- **SYN:** Bandera TCP de apertura de conexión.
- **RST:** Bandera TCP que aborta o rechaza una conexión.
- **QUIC:** Transporte seguro sobre UDP usado por HTTP/3.
- **KEX:** Intercambio de claves durante negociación SSH.
- **Host key:** Clave que identifica criptográficamente un servidor SSH.
- **Known hosts:** Registro local de identidades de servidores SSH conocidos.
- **FTP control:** Conexión donde se intercambian órdenes y respuestas FTP.
- **FTP data:** Conexión separada usada para listados y contenido en FTP.
- **PASV:** Orden FTP para solicitar dirección/puerto de datos pasivo.
- **EPSV:** Extensión pasiva de FTP adecuada para IPv6/NAT.
- **PROT P:** Protección de canal de datos FTPS.
- **SNMP OID:** Identificador jerárquico de objeto administrado.
- **MIB:** Modelo que define objetos y semántica para SNMP.
- **Trap:** Notificación SNMP no confirmada.
- **Inform:** Notificación SNMP que espera confirmación.
- **HTTP 401:** Respuesta de autenticación requerida o inválida.
- **HTTP 403:** Respuesta de acceso prohibido al recurso.
- **HTTP 429:** Respuesta de limitación de tasa de solicitudes.
- **ETag:** Identificador de versión de representación HTTP.
- **If-Match:** Condición HTTP para actualizar solo versión esperada.
- **STARTTLS:** Mecanismo para negociar TLS sobre una conexión de aplicación existente.
- **SMTP envelope:** Remitente/destinatarios de transporte, diferentes de algunos headers visibles.
- **UIDL:** Identificador de mensaje POP3 usado para controlar descargas.
- **IMAP UIDVALIDITY:** Valor que delimita validez de UID en un buzón.
- **MIME boundary:** Separador de partes multipart del mensaje.
- **SPF:** Política DNS para autorizar orígenes de envío según dominio de envelope.
- **DKIM:** Firma criptográfica de partes de mensaje de correo.
- **DMARC:** Política y reportes sobre alineación SPF/DKIM con From visible.
- **Canonicalización:** Conversión a representación definida antes de procesar.
- **Normalización Unicode:** Transformación de composición de caracteres según norma elegida.
- **SQL parametrizado:** Separación de valores de entrada de la sintaxis SQL.
- **Constraint:** Regla de integridad aplicada por la base de datos.
- **Atomicidad:** Propiedad transaccional de todo o nada.
- **Integridad referencial:** Validez de vínculos entre claves de tablas.
- **Checksum:** Comprobación compacta de errores de datos.
- **Hash criptográfico:** Función que genera huella de datos con propiedades de seguridad.
- **HMAC:** Autenticador de mensajes basado en hash y clave secreta.
- **Firma digital:** Prueba criptográfica verificable con clave pública.
- **SBOM:** Inventario de componentes y dependencias de software.
- **Ofuscación:** Transformación que dificulta inspección sin alterar función esencial.
- **Camuflaje:** Ocultamiento o disfraz de apariencia de un componente.
- **RPO:** Máxima pérdida temporal de datos tolerable en recuperación.
- **RTO:** Tiempo objetivo de recuperación de servicio.
- **Restore test:** Prueba que confirma recuperación utilizable desde respaldo.

---
**Fuentes base del atlas:** referencias RFC del IETF / RFC Editor, documentación oficial de OWASP y manuales de las herramientas mencionadas. Las versiones de producto pueden variar: contrastar configuración y sintaxis con la documentación de la versión desplegada. Las simulaciones no representan pruebas ejecutadas sobre una red real.


# 21. Cuaderno de operaciones: del protocolo a la evidencia comprobable
Esta sección funciona como referencia durante diagnóstico, hardening y revisión de incidentes. Cada ficha sigue el intercambio real del servicio elegido, pero evita asumir que una sola captura o un solo log resuelven toda la investigación. Los comandos son de lectura o pruebas de conectividad y deben ejecutarse únicamente en equipos administrados o autorizados.
Para conservar contexto, los resultados de ejemplo se consideran sintéticos. No se presentan como observaciones de producción.

## 21.1 Cuaderno de operaciones de DHCP

**Objetivo técnico:** El cliente obtiene dirección, máscara, gateway, DNS y duración de concesión sin configurarlos manualmente. En IPv6, DHCPv6 y SLAAC cumplen funciones parcialmente distintas.
**Documentación para revisar:** RFC 2131; RFC 2132; RFC 8415 para DHCPv6.

### Evidencias previas al cambio

- **Verificación 1:** `ipconfig /all` (Windows): dirección, DHCP server y lease.
- **Verificación 2:** `nmcli device show` o `networkctl status` (Linux, según gestor): configuración efectiva.
- **Verificación 3:** `tcpdump -ni <interfaz> "udp port 67 or udp port 68"` en entorno autorizado.
- **Verificación 4:** Verificar configuración de DHCP snooping por VLAN y puertos confiables.
- **Atributo relevante 1:** DISCOVER puede originarse con IP 0.0.0.0 y destino broadcast.
- **Atributo relevante 2:** OFFER no significa concesión definitiva.
- **Atributo relevante 3:** REQUEST anuncia el servidor elegido y la dirección solicitada.
- **Atributo relevante 4:** ACK confirma la concesión; NAK puede rechazarla.

### Tres fallas a contrastar

**Diagnóstico 1: Servidor DHCP falso en puerto de acceso: gateway y DNS inesperados.**
- Primera distinción: ¿el intercambio de DHCP empezó correctamente o ni siquiera se alcanzó el servicio?
**Diagnóstico 2: Pool agotado: clientes con direcciones APIPA o sin ruta.**
- Primera distinción: ¿el intercambio de DHCP empezó correctamente o ni siquiera se alcanzó el servicio?
**Diagnóstico 3: Relay omitido: cliente y servidor en VLAN diferentes no se encuentran.**
- Primera distinción: ¿el intercambio de DHCP empezó correctamente o ni siquiera se alcanzó el servicio?

### Despliegue y verificación

**Configuración inicial:** documentar qué sistemas del entorno deben ofrecer o consumir DHCP, y por qué es necesario.
**Puntos de red:** UDP 67/68 (IPv4); UDP 546/547 (IPv6). El puerto habitual describe el protocolo; las reglas efectivas deben validarse contra el diseño, porque podría haber NAT, proxy o transporte alternativo.
1. No habilitar otro DHCP en la misma VLAN sin coordinación.
2. Reservas, exclusiones y tiempos de lease deben estar documentados.
3. DHCP snooping protege frente a respuestas de servidores no confiables, no corrige DNS comprometido.

### Nota situacional

Una notebook recibe `192.0.2.48/24`, gateway `192.0.2.1`, DNS `192.0.2.53`; si obtiene `192.0.2.254` como gateway, comparo OFFER y la configuración aprobada antes de atribuir un incidente.

## 21.2 Cuaderno de operaciones de DNS

**Objetivo técnico:** Convierte nombres en RR como A, AAAA, MX, TXT, NS, CNAME o SRV; también permite delegar zonas. No asigna direcciones a los equipos, y DNSSEC autentica datos DNS sin cifrar la consulta.
**Documentación para revisar:** RFC 1034/1035; RFC 2308; RFC 4033–4035 DNSSEC; RFC 8484 DoH; RFC 7858 DoT.

### Inventario y línea base

- **Verificación 1:** `dig A example.com` consulta un tipo concreto.
- **Verificación 2:** `dig +trace example.com` muestra delegaciones y no reemplaza el resultado del resolver corporativo.
- **Verificación 3:** `resolvectl status` identifica DNS configurado si systemd-resolved está presente.
- **Verificación 4:** `Resolve-DnsName example.com -Type MX` en Windows.
- **Atributo relevante 1:** El cliente puede usar un resolver recursivo; no suele preguntar a raíces directamente.
- **Atributo relevante 2:** Los TTL gobiernan la vigencia de las respuestas en caché.
- **Atributo relevante 3:** NXDOMAIN significa nombre inexistente, no necesariamente caída de Internet.
- **Atributo relevante 4:** Un registro MX orienta la entrega de correo; TXT suele incluir SPF y otras políticas.

### Hipótesis de causa

**Diagnóstico 1: Split-horizon: nombre interno resuelve distinto fuera de la VPN.**
- Primera distinción: ¿el intercambio de DNS empezó correctamente o ni siquiera se alcanzó el servicio?
**Diagnóstico 2: Registro obsoleto: el TTL prolonga la dirección antigua.**
- Primera distinción: ¿el intercambio de DNS empezó correctamente o ni siquiera se alcanzó el servicio?
**Diagnóstico 3: DNS tunneling sospechado: analizar frecuencia, longitud, entropía y contexto antes de concluir.**
- Primera distinción: ¿el intercambio de DNS empezó correctamente o ni siquiera se alcanzó el servicio?

### Controles antes de producción

**Configuración inicial:** documentar qué sistemas del entorno deben ofrecer o consumir DNS, y por qué es necesario.
**Puntos de red:** UDP/TCP 53; DoT TCP 853; DoH HTTPS 443. El puerto habitual describe el protocolo; las reglas efectivas deben validarse contra el diseño, porque podría haber NAT, proxy o transporte alternativo.
1. No publicar registros internos innecesarios en zonas públicas.
2. Mantener delegación, registros y permisos DNS bajo control de cambios.
3. Registrar consultas con límites de privacidad y retención documentada.

### Nota situacional

La aplicación no abre porque `intranet.example.com` responde NXDOMAIN: compruebo zona interna, servidor consultado y conexión VPN; no asumo que el servidor web está caído.

## 21.3 Cuaderno de operaciones de ICMP

**Objetivo técnico:** Transporta mensajes de control, diagnósticos y errores de entrega. Echo Request/Reply es solo una familia de mensajes; IPv6 depende de ICMPv6 para funciones fundamentales.
**Documentación para revisar:** RFC 792 (ICMPv4); RFC 4443 (ICMPv6).

### Diagnóstico inicial

- **Verificación 1:** `ping -c 4 192.0.2.1` en Linux o `ping -n 4 192.0.2.1` en Windows.
- **Verificación 2:** `traceroute example.com` o `tracert example.com`: la ruta puede variar por balanceo.
- **Verificación 3:** `tracepath example.com` estima PMTU donde esté instalado.
- **Verificación 4:** Capturar `icmp or icmp6` para verificar tipo/código, no solo contar paquetes.
- **Atributo relevante 1:** Echo Request y Echo Reply permiten comprobar una respuesta, no la disponibilidad de un servicio web.
- **Atributo relevante 2:** Destination Unreachable puede indicar causas distintas según el código.
- **Atributo relevante 3:** Time Exceeded permite inferir saltos con traceroute.
- **Atributo relevante 4:** Fragmentation Needed ayuda a Path MTU Discovery en IPv4.

### Descartes técnicos

**Diagnóstico 1: Ping bloqueado pero HTTPS funciona: política legítima posible.**
- Primera distinción: ¿el intercambio de ICMP empezó correctamente o ni siquiera se alcanzó el servicio?
**Diagnóstico 2: PMTU black hole: conexiones pequeñas funcionan, grandes fallan.**
- Primera distinción: ¿el intercambio de ICMP empezó correctamente o ni siquiera se alcanzó el servicio?
**Diagnóstico 3: ICMPv6 filtrado de forma excesiva: falla descubrimiento de vecinos o IPv6.**
- Primera distinción: ¿el intercambio de ICMP empezó correctamente o ni siquiera se alcanzó el servicio?

### Operación y pruebas de regresión

**Configuración inicial:** documentar qué sistemas del entorno deben ofrecer o consumir ICMP, y por qué es necesario.
**Puntos de red:** Integrado en IP; no usa puertos TCP/UDP. El puerto habitual describe el protocolo; las reglas efectivas deben validarse contra el diseño, porque podría haber NAT, proxy o transporte alternativo.
1. Limitar abusos y tasas sin bloquear todo el tráfico ICMP esencial.
2. No confundir ausencia de respuesta ICMP con host apagado.
3. Tratar tipo, código y contexto de ruta como evidencia.

### Nota situacional

Un host responde por TCP 443 pero no a ping. El incidente no es una caída confirmada: verifico HTTP/TLS y regla de firewall que puede bloquear Echo.

## 21.4 Cuaderno de operaciones de RIP

**Objetivo técnico:** Intercambia rutas mediante una métrica de saltos. Es simple, pero converge lentamente y limita el alcance: 16 saltos equivale a destino inalcanzable.
**Documentación para revisar:** RFC 2453 (RIPv2); RFC 2080 (RIPng).

### Evidencias previas al cambio

- **Verificación 1:** Consultar `show ip route rip` en router autorizado.
- **Verificación 2:** Verificar interfaces anunciadas y redes permitidas.
- **Verificación 3:** Corroborar que el siguiente salto coincida con topología esperada.
- **Verificación 4:** Revisar temporizadores y rutas fluctuantes mediante logs del router.
- **Atributo relevante 1:** RIPv2 soporta CIDR y máscaras, a diferencia de RIPv1.
- **Atributo relevante 2:** Hop count no mide latencia ni ancho de banda.
- **Atributo relevante 3:** Split horizon, poison reverse y hold-down ayudan con bucles de rutas.
- **Atributo relevante 4:** La convergencia puede generar períodos transitorios de pérdida.

### Tres fallas a contrastar

**Diagnóstico 1: Métrica de 16: ruta inválida.**
- Primera distinción: ¿el intercambio de RIP empezó correctamente o ni siquiera se alcanzó el servicio?
**Diagnóstico 2: Actualizaciones desde vecino no previsto: riesgo de desvío.**
- Primera distinción: ¿el intercambio de RIP empezó correctamente o ni siquiera se alcanzó el servicio?
**Diagnóstico 3: Convergencia lenta después de corte de enlace.**
- Primera distinción: ¿el intercambio de RIP empezó correctamente o ni siquiera se alcanzó el servicio?

### Despliegue y verificación

**Configuración inicial:** documentar qué sistemas del entorno deben ofrecer o consumir RIP, y por qué es necesario.
**Puntos de red:** UDP 520 (RIPv2); UDP 521 (RIPng). El puerto habitual describe el protocolo; las reglas efectivas deben validarse contra el diseño, porque podría haber NAT, proxy o transporte alternativo.
1. Restringir anuncios a vecinos previstos y autenticar cuando aplique.
2. Preferir OSPF/IS-IS en diseños que exijan mayor escalabilidad.
3. No usar RIP como solución automática ante toda necesidad de routing.

### Nota situacional

Entre dos routers de laboratorio una ruta toma 3 saltos; al fallar un enlace llega a 16. La tabla revela retiro de la ruta, no necesariamente un ataque.

## 21.5 Cuaderno de operaciones de NTP

**Objetivo técnico:** Ajusta y estima el desfase del reloj con referencias de tiempo. Es fundamental para logs, Kerberos, certificados y secuencias forenses; no garantiza por sí solo que un evento sea auténtico.
**Documentación para revisar:** RFC 5905 (NTPv4); RFC 8915 (NTS).

### Inventario y línea base

- **Verificación 1:** `timedatectl status` muestra sincronización en sistemas compatibles.
- **Verificación 2:** `chronyc tracking` y `chronyc sources -v` si se usa chrony.
- **Verificación 3:** `w32tm /query /status` en Windows.
- **Verificación 4:** Comparar hora local, UTC, offset y origen de sincronización antes de correlacionar.
- **Atributo relevante 1:** NTP usa cuatro marcas temporales clásicas para estimar retraso y offset.
- **Atributo relevante 2:** Stratum describe distancia lógica a una referencia, no calidad absoluta.
- **Atributo relevante 3:** Un offset grande puede invalidar correlaciones y autenticaciones.
- **Atributo relevante 4:** NTS agrega seguridad criptográfica al intercambio NTP.

### Hipótesis de causa

**Diagnóstico 1: Servidor de tiempo incorrecto: divergencia en registros.**
- Primera distinción: ¿el intercambio de NTP empezó correctamente o ni siquiera se alcanzó el servicio?
**Diagnóstico 2: Máquinas virtuales con fuentes de tiempo en conflicto.**
- Primera distinción: ¿el intercambio de NTP empezó correctamente o ni siquiera se alcanzó el servicio?
**Diagnóstico 3: Desfase en DC: problemas Kerberos por tolerancias temporales.**
- Primera distinción: ¿el intercambio de NTP empezó correctamente o ni siquiera se alcanzó el servicio?

### Controles antes de producción

**Configuración inicial:** documentar qué sistemas del entorno deben ofrecer o consumir NTP, y por qué es necesario.
**Puntos de red:** UDP 123 (NTP); NTS-KE TCP 4460. El puerto habitual describe el protocolo; las reglas efectivas deben validarse contra el diseño, porque podría haber NAT, proxy o transporte alternativo.
1. Mantener jerarquía de tiempo autorizada y monitorear offset.
2. Restringir servidores de NTP expuestos para evitar abuso.
3. Guardar timestamps originales además de su versión normalizada a UTC.

### Nota situacional

Dos logs se contradicen por cinco minutos; al revisar NTP se confirma que uno tiene offset +300 s. Reconstruyo la línea temporal sin alterar el registro original.

## 21.6 Cuaderno de operaciones de Telnet

**Objetivo técnico:** Ofrece una sesión de texto remota sin cifrado de contenido ni credenciales. Puede resultar útil para entender protocolos históricos, pero no debe usarse para administración sobre redes no confiables.
**Documentación para revisar:** RFC 854 (Telnet).

### Diagnóstico inicial

- **Verificación 1:** Comprobar inventario y puertos heredados mediante configuración autorizada.
- **Verificación 2:** Identificar si existe dependencia industrial o equipos antiguos antes de deshabilitarlo.
- **Verificación 3:** Probar acceso alternativo SSH con control de claves.
- **Verificación 4:** Registrar plan de retiro de credenciales y sesiones Telnet.
- **Atributo relevante 1:** El tráfico es legible por observadores de red.
- **Atributo relevante 2:** Telnet no autentica criptográficamente al servidor.
- **Atributo relevante 3:** La negociación de opciones IAC no es cifrado.
- **Atributo relevante 4:** La ausencia de cifrado compromete claves y comandos.

### Descartes técnicos

**Diagnóstico 1: Credenciales capturables en red local comprometida.**
- Primera distinción: ¿el intercambio de Telnet empezó correctamente o ni siquiera se alcanzó el servicio?
**Diagnóstico 2: Equipos antiguos que no soportan SSH.**
- Primera distinción: ¿el intercambio de Telnet empezó correctamente o ni siquiera se alcanzó el servicio?
**Diagnóstico 3: Cambios sin plan de migración pueden interrumpir mantenimiento.**
- Primera distinción: ¿el intercambio de Telnet empezó correctamente o ni siquiera se alcanzó el servicio?

### Operación y pruebas de regresión

**Configuración inicial:** documentar qué sistemas del entorno deben ofrecer o consumir Telnet, y por qué es necesario.
**Puntos de red:** TCP 23. El puerto habitual describe el protocolo; las reglas efectivas deben validarse contra el diseño, porque podría haber NAT, proxy o transporte alternativo.
1. Deshabilitar por defecto y sustituir por SSH o consola fuera de banda segura.
2. Si un equipo heredado depende de Telnet, aislar red y controlar acceso mediante salto autorizado.
3. Nunca afirmar que Telnet es seguro por estar en VLAN privada.

### Nota situacional

Un switch antiguo presenta Telnet activo. La respuesta defensiva es registrar dependencia, segmentar y planificar sustitución; no usarlo como canal habitual de administración.

## 21.7 Cuaderno de operaciones de SSH

**Objetivo técnico:** Proporciona transporte cifrado, autenticación de host y usuario y canales multiplexados para shell, port forwarding y transferencia. La huella de clave del host ayuda a detectar suplantación.
**Documentación para revisar:** RFC 4251–4254; RFC 5656; extensiones OpenSSH.

### Evidencias previas al cambio

- **Verificación 1:** `ssh -v usuario@host` ayuda a diagnosticar negociación sin exponer secretos.
- **Verificación 2:** `sshd -T` muestra configuración efectiva en OpenSSH server.
- **Verificación 3:** `ssh-keygen -lf ~/.ssh/known_hosts` requiere revisar formato y ruta concreta.
- **Verificación 4:** `journalctl -u ssh --since today` o `-u sshd`, según distribución.
- **Atributo relevante 1:** El intercambio de claves establece material para cifrado y autenticación.
- **Atributo relevante 2:** La clave de host identifica al servidor; no es la clave privada del usuario.
- **Atributo relevante 3:** Autenticación pública evita enviar una contraseña como secreto principal.
- **Atributo relevante 4:** La sesión puede transportar múltiples canales sobre una conexión.

### Tres fallas a contrastar

**Diagnóstico 1: Host key changed: reinstalación legítima o posible intermediario; verificar por canal independiente.**
- Primera distinción: ¿el intercambio de SSH empezó correctamente o ni siquiera se alcanzó el servicio?
**Diagnóstico 2: Intentos masivos: revisar IP, usuarios, métodos y resultados.**
- Primera distinción: ¿el intercambio de SSH empezó correctamente o ni siquiera se alcanzó el servicio?
**Diagnóstico 3: Clave privada con permisos inseguros o compartida entre personas.**
- Primera distinción: ¿el intercambio de SSH empezó correctamente o ni siquiera se alcanzó el servicio?

### Despliegue y verificación

**Configuración inicial:** documentar qué sistemas del entorno deben ofrecer o consumir SSH, y por qué es necesario.
**Puntos de red:** TCP 22 por defecto. El puerto habitual describe el protocolo; las reglas efectivas deben validarse contra el diseño, porque podría haber NAT, proxy o transporte alternativo.
1. Autenticación con claves y MFA según criticidad.
2. Deshabilitar algoritmos obsoletos y limitar cuentas con acceso.
3. Registrar comandos administrativos por mecanismos autorizados sin capturar secretos innecesarios.

### Nota situacional

Un administrador ve advertencia de cambio de clave de host. No borra `known_hosts` a ciegas: verifica la nueva huella con infraestructura.

## 21.8 Cuaderno de operaciones de SCP

**Objetivo técnico:** Copia archivos entre hosts usando transporte seguro. OpenSSH moderno utiliza SFTP como protocolo subyacente por defecto en `scp`, por lo que conviene conocer compatibilidades y opciones.
**Documentación para revisar:** Familia SSH; comportamiento moderno de scp de OpenSSH.

### Inventario y línea base

- **Verificación 1:** `scp informe.txt usuario@servidor:/ruta/autorizada/` con archivos no sensibles de prueba.
- **Verificación 2:** `ssh usuario@servidor "sha256sum /ruta/autorizada/informe.txt"` para validar contenido si corresponde.
- **Verificación 3:** `scp -v` permite observar diagnóstico de transporte.
- **Verificación 4:** Verificar propietarios y ACL del directorio de destino.
- **Atributo relevante 1:** SCP no debe confundirse con FTP.
- **Atributo relevante 2:** En OpenSSH moderno `scp` usa SFTP por defecto; `-O` puede solicitar protocolo SCP heredado.
- **Atributo relevante 3:** Seguridad del transporte no reemplaza permisos de destino ni control de integridad externo.
- **Atributo relevante 4:** Conexiones entre hosts requieren claves, rutas y autorización.

### Hipótesis de causa

**Diagnóstico 1: Transferencia falla por permisos aun cuando SSH autentica.**
- Primera distinción: ¿el intercambio de SCP empezó correctamente o ni siquiera se alcanzó el servicio?
**Diagnóstico 2: Compatibilidad entre clientes antiguos y servidores SFTP modernos.**
- Primera distinción: ¿el intercambio de SCP empezó correctamente o ni siquiera se alcanzó el servicio?
**Diagnóstico 3: Sobrescritura accidental por ruta de destino mal especificada.**
- Primera distinción: ¿el intercambio de SCP empezó correctamente o ni siquiera se alcanzó el servicio?

### Controles antes de producción

**Configuración inicial:** documentar qué sistemas del entorno deben ofrecer o consumir SCP, y por qué es necesario.
**Puntos de red:** TCP 22 por defecto. El puerto habitual describe el protocolo; las reglas efectivas deben validarse contra el diseño, porque podría haber NAT, proxy o transporte alternativo.
1. Crear cuentas y directorios de transferencia con permisos mínimos.
2. No guardar claves privadas sin protección en scripts.
3. Controlar que el directorio temporal y los archivos finales tengan política de retención.

### Nota situacional

Un reporte llega al servidor pero el proceso posterior no lo lee. El hash coincide: el problema es propietario/ACL, no corrupción de transferencia.

## 21.9 Cuaderno de operaciones de SFTP

**Objetivo técnico:** Administra archivos sobre un canal SSH mediante operaciones como listar, leer, escribir, renombrar y gestionar atributos. No es FTP con SSL.
**Documentación para revisar:** Protocolo de transferencia SSH, extensiones de implementación.

### Diagnóstico inicial

- **Verificación 1:** `sftp usuario@servidor` con cuenta de prueba.
- **Verificación 2:** Dentro de la sesión: `pwd`, `ls`, `put archivo-prueba.txt`, `get archivo-prueba.txt`.
- **Verificación 3:** Verificar el subsistema habilitado y directorios restringidos.
- **Verificación 4:** Comparar huella del archivo fuente y destino cuando integridad sea requerida.
- **Atributo relevante 1:** SFTP viaja sobre SSH y usa habitualmente un canal.
- **Atributo relevante 2:** Permite operaciones de archivo más ricas que una copia puntual.
- **Atributo relevante 3:** En servidores puede configurarse SFTP-only con chroot y restricciones.
- **Atributo relevante 4:** Errores de permisos pueden ocurrir después de autenticación exitosa.

### Descartes técnicos

**Diagnóstico 1: Autenticación exitosa pero directorio chroot con permisos incompatibles.**
- Primera distinción: ¿el intercambio de SFTP empezó correctamente o ni siquiera se alcanzó el servicio?
**Diagnóstico 2: Archivo cargado parcialmente antes de corte de red.**
- Primera distinción: ¿el intercambio de SFTP empezó correctamente o ni siquiera se alcanzó el servicio?
**Diagnóstico 3: Directorio compartido por cuentas con demasiados permisos.**
- Primera distinción: ¿el intercambio de SFTP empezó correctamente o ni siquiera se alcanzó el servicio?

### Operación y pruebas de regresión

**Configuración inicial:** documentar qué sistemas del entorno deben ofrecer o consumir SFTP, y por qué es necesario.
**Puntos de red:** TCP 22 usualmente. El puerto habitual describe el protocolo; las reglas efectivas deben validarse contra el diseño, porque podría haber NAT, proxy o transporte alternativo.
1. Aplicar cuentas SFTP-only cuando no se necesita shell.
2. Usar nombres temporales y rename atómico si el flujo lo permite.
3. Monitorear transferencias excepcionales y errores de permisos.

### Nota situacional

Un proveedor necesita subir facturas. Se le habilita usuario SFTP-only restringido al directorio de entrada, no acceso SSH completo.

## 21.10 Cuaderno de operaciones de SNMP

**Objetivo técnico:** Recupera estados y contadores de routers, switches, UPS y otros equipos. También puede emitir notificaciones. SNMPv3 con authPriv ofrece autenticación y privacidad; v1/v2c dependen de comunidades.
**Documentación para revisar:** RFC 3411–3418 (SNMPv3); MIB/OID según definición.

### Evidencias previas al cambio

- **Verificación 1:** `snmpwalk -v3 -l authPriv ...` solo contra equipos autorizados, con credenciales protegidas.
- **Verificación 2:** Consultar `ifOperStatus`, `ifInErrors`, `ifOutOctets` según MIB.
- **Verificación 3:** Validar eventos de pérdida de polling frente a caída real de enlace.
- **Verificación 4:** Comprobar ACL, vistas SNMPv3 y destino de traps.
- **Atributo relevante 1:** GET consulta variable; GETNEXT/GETBULK recorren tablas.
- **Atributo relevante 2:** SET modifica valores cuando el agente y permisos lo permiten.
- **Atributo relevante 3:** Trap es notificación sin confirmación; inform permite confirmación.
- **Atributo relevante 4:** OID identifica un objeto; MIB describe su semántica.

### Tres fallas a contrastar

**Diagnóstico 1: Contadores reiniciados tras reboot interpretados como tráfico negativo.**
- Primera distinción: ¿el intercambio de SNMP empezó correctamente o ni siquiera se alcanzó el servicio?
**Diagnóstico 2: Comunidad v2c filtrada por error en logs de configuración.**
- Primera distinción: ¿el intercambio de SNMP empezó correctamente o ni siquiera se alcanzó el servicio?
**Diagnóstico 3: Traps perdidos por UDP sin confirmación.**
- Primera distinción: ¿el intercambio de SNMP empezó correctamente o ni siquiera se alcanzó el servicio?

### Despliegue y verificación

**Configuración inicial:** documentar qué sistemas del entorno deben ofrecer o consumir SNMP, y por qué es necesario.
**Puntos de red:** UDP 161 consulta; UDP 162 traps típicos. El puerto habitual describe el protocolo; las reglas efectivas deben validarse contra el diseño, porque podría haber NAT, proxy o transporte alternativo.
1. Preferir SNMPv3 authPriv y cuentas de solo lectura para monitoreo.
2. No habilitar SET sin necesidad concreta.
3. Segmentar gestión, filtrar origen y auditar cambios de comunidades/usuarios.

### Nota situacional

Una interfaz muestra un pico de errores; comparo delta de contadores, uptime y cambios de enlace antes de declarar saturación.

## 21.11 Cuaderno de operaciones de HTTP

**Objetivo técnico:** Define métodos, recursos, cabeceras y respuestas para intercambio de representaciones web. HTTPS utiliza protección de transporte; HTTP por sí solo no aporta cifrado.
**Documentación para revisar:** RFC 9110 (semántica), RFC 9112 (HTTP/1.1), RFC 9113 (HTTP/2), RFC 9114 (HTTP/3).

### Inventario y línea base

- **Verificación 1:** `curl -I https://example.com` consulta cabeceras cuando el servidor admite HEAD.
- **Verificación 2:** `curl -v https://example.com` muestra negociación sin exponer credenciales.
- **Verificación 3:** En proxy/logs revisar method, path, status, bytes, user y request-id.
- **Verificación 4:** Correlacionar 4xx/5xx con cambios y latencia de backend.
- **Atributo relevante 1:** GET solicita representación; POST suele enviar datos; PUT suele reemplazar recurso; PATCH modifica parcialmente.
- **Atributo relevante 2:** Un 401 suele pedir autenticación; 403 suele indicar denegación; 404 puede proteger existencia según diseño.
- **Atributo relevante 3:** Cookies requieren políticas como Secure, HttpOnly y SameSite según caso.
- **Atributo relevante 4:** CORS controla lectura entre orígenes en navegadores, no reemplaza autorización de API.

### Hipótesis de causa

**Diagnóstico 1: 403 tras login: autorización fallida, no necesariamente error de contraseña.**
- Primera distinción: ¿el intercambio de HTTP empezó correctamente o ni siquiera se alcanzó el servicio?
**Diagnóstico 2: 502/504: problemas de gateway/backend y timeout.**
- Primera distinción: ¿el intercambio de HTTP empezó correctamente o ni siquiera se alcanzó el servicio?
**Diagnóstico 3: Caché devuelve versión antigua aunque origen ya fue corregido.**
- Primera distinción: ¿el intercambio de HTTP empezó correctamente o ni siquiera se alcanzó el servicio?

### Controles antes de producción

**Configuración inicial:** documentar qué sistemas del entorno deben ofrecer o consumir HTTP, y por qué es necesario.
**Puntos de red:** TCP 80 normalmente; HTTPS 443 TCP/UDP según HTTP/2 o HTTP/3. El puerto habitual describe el protocolo; las reglas efectivas deben validarse contra el diseño, porque podría haber NAT, proxy o transporte alternativo.
1. Forzar HTTPS y políticas TLS adecuadas.
2. Validar datos y autorizar cada recurso en backend.
3. Evitar logs con cookies, tokens o datos personales sin protección.

### Nota situacional

La API responde `200` para un recurso ajeno; no es éxito de seguridad: la revisión de autorización detecta exposición de información.

## 21.12 Cuaderno de operaciones de FTP

**Objetivo técnico:** Usa una conexión de control persistente y otra de datos para listados y transferencias. Los modos activo y pasivo cambian quién inicia la conexión de datos. FTP básico no cifra credenciales ni contenido.
**Documentación para revisar:** RFC 959; RFC 2428; RFC 3659.

### Diagnóstico inicial

- **Verificación 1:** `curl -v ftp://servidor-de-prueba/` únicamente sobre servidor propio y archivos inocuos.
- **Verificación 2:** Comprobar banner/control separado de conectividad del puerto de datos.
- **Verificación 3:** Analizar respuestas `150` inicio, `226` completado, `425` falla de datos, `530` no autenticado.
- **Verificación 4:** Verificar rango de puertos pasivos y NAT/firewall.
- **Atributo relevante 1:** Comando USER identifica cuenta; PASS envía contraseña en FTP sin TLS.
- **Atributo relevante 2:** `TYPE I` activa representación binaria para transferencia exacta.
- **Atributo relevante 3:** PASV devuelve IP y puerto del servidor; EPSV anuncia puerto y ayuda con IPv6/NAT.
- **Atributo relevante 4:** En modo activo el servidor inicia canal de datos hacia el cliente.

### Descartes técnicos

**Diagnóstico 1: Login funciona pero LIST cuelga: canal de datos bloqueado.**
- Primera distinción: ¿el intercambio de FTP empezó correctamente o ni siquiera se alcanzó el servicio?
**Diagnóstico 2: Servidor anuncia IP privada en PASV a cliente externo.**
- Primera distinción: ¿el intercambio de FTP empezó correctamente o ni siquiera se alcanzó el servicio?
**Diagnóstico 3: Archivos alterados por modo ASCII en contenido binario.**
- Primera distinción: ¿el intercambio de FTP empezó correctamente o ni siquiera se alcanzó el servicio?

### Operación y pruebas de regresión

**Configuración inicial:** documentar qué sistemas del entorno deben ofrecer o consumir FTP, y por qué es necesario.
**Puntos de red:** TCP 21 control; TCP 20 en escenarios activos clásicos; puerto de datos negociado. El puerto habitual describe el protocolo; las reglas efectivas deben validarse contra el diseño, porque podría haber NAT, proxy o transporte alternativo.
1. Migrar a SFTP o HTTPS cuando no se requiere FTP.
2. Si es imprescindible, usar FTPS con TLS y firewall coherente.
3. Aislar servicio y cuentas; evitar FTP anónimo salvo caso muy justificado.

### Nota situacional

La conexión de control autentica bien pero los listados no aparecen; `425` y captura muestran bloqueo del puerto pasivo. No es un problema de contraseñas.

## 21.13 Cuaderno de operaciones de FTPS

**Objetivo técnico:** Mantiene arquitectura FTP (control + datos) y añade TLS. Puede proteger tanto el canal de control como el de datos; no equivale a SFTP.
**Documentación para revisar:** RFC 4217; RFC 2228.

### Evidencias previas al cambio

- **Verificación 1:** `openssl s_client -starttls ftp -connect servidor:21` para revisar negociación autorizada.
- **Verificación 2:** Confirmar configuración `PROT P` en cliente y servidor.
- **Verificación 3:** Revisar certificado, cadena, vencimiento y hostname.
- **Verificación 4:** Probar LIST, RETR y STOR pequeños para validar canal de datos.
- **Atributo relevante 1:** En FTPS explícito se negocia TLS con `AUTH TLS` en puerto de control habitual.
- **Atributo relevante 2:** `PROT P` solicita protección de datos; `PROT C` significa datos claros.
- **Atributo relevante 3:** Los puertos de datos pasivos siguen requiriendo configuración de firewall.
- **Atributo relevante 4:** TLS exige validar identidad y certificado del servidor.

### Tres fallas a contrastar

**Diagnóstico 1: Control cifrado pero datos en claro por `PROT C`.**
- Primera distinción: ¿el intercambio de FTPS empezó correctamente o ni siquiera se alcanzó el servicio?
**Diagnóstico 2: Firewall bloquea puertos pasivos aunque AUTH TLS funciona.**
- Primera distinción: ¿el intercambio de FTPS empezó correctamente o ni siquiera se alcanzó el servicio?
**Diagnóstico 3: Certificado caducado produce rechazo de cliente seguro.**
- Primera distinción: ¿el intercambio de FTPS empezó correctamente o ni siquiera se alcanzó el servicio?

### Despliegue y verificación

**Configuración inicial:** documentar qué sistemas del entorno deben ofrecer o consumir FTPS, y por qué es necesario.
**Puntos de red:** TCP 21 explícito usual; TCP 990 implícito por convención; datos negociados. El puerto habitual describe el protocolo; las reglas efectivas deben validarse contra el diseño, porque podría haber NAT, proxy o transporte alternativo.
1. Exigir TLS de control y datos cuando se usa FTPS.
2. Restringir rango pasivo y reglas de firewall.
3. Evitar TLS obsoleto y revisar certificados durante mantenimiento.

### Nota situacional

Un proveedor informa “FTPS conecta pero no transfiere”: el problema resulta ser el rango pasivo filtrado, no la negociación TLS.

## 21.14 Cuaderno de operaciones de SMTP

**Objetivo técnico:** Transfiere mensajes de correo desde el cliente hasta servidores receptores y entre estos. MIME define contenido, SMTP el transporte; POP/IMAP recuperan mensajes.
**Documentación para revisar:** RFC 5321; RFC 6409; RFC 3207 STARTTLS; RFC 4954 AUTH.

### Inventario y línea base

- **Verificación 1:** `dig MX example.com` observa destinos declarados en DNS.
- **Verificación 2:** Revisar headers `Received` y resultados SPF/DKIM/DMARC de mensaje de prueba.
- **Verificación 3:** Consultar colas, códigos 4xx temporales y 5xx permanentes en MTA autorizado.
- **Verificación 4:** Verificar política de relay para evitar servidor abierto.
- **Atributo relevante 1:** EHLO anuncia capacidades ESMTP.
- **Atributo relevante 2:** MAIL FROM indica remitente de sobre, distinto del encabezado From visible.
- **Atributo relevante 3:** RCPT TO determina destinatario de sobre.
- **Atributo relevante 4:** DATA transmite encabezados y cuerpo hasta terminador protocolar.

### Hipótesis de causa

**Diagnóstico 1: Open relay por configuración incorrecta.**
- Primera distinción: ¿el intercambio de SMTP empezó correctamente o ni siquiera se alcanzó el servicio?
**Diagnóstico 2: Entrega diferida por DNS, TLS o rechazo remoto.**
- Primera distinción: ¿el intercambio de SMTP empezó correctamente o ni siquiera se alcanzó el servicio?
**Diagnóstico 3: Spoofing de From visible pese a autenticación de transporte.**
- Primera distinción: ¿el intercambio de SMTP empezó correctamente o ni siquiera se alcanzó el servicio?

### Controles antes de producción

**Configuración inicial:** documentar qué sistemas del entorno deben ofrecer o consumir SMTP, y por qué es necesario.
**Puntos de red:** TCP 25 entre MTAs; TCP 587 submission; TCP 465 submissions. El puerto habitual describe el protocolo; las reglas efectivas deben validarse contra el diseño, porque podría haber NAT, proxy o transporte alternativo.
1. Configurar submission autenticado con TLS y políticas anti-relay.
2. Publicar SPF, firmar DKIM y definir DMARC con monitoreo previo.
3. No confundir aceptación SMTP con entrega al buzón final.

### Nota situacional

La app indica “enviado” después de respuesta SMTP 250, pero el destinatario no lo ve: rastreo colas y servidores siguientes; 250 local no demuestra lectura.

## 21.15 Cuaderno de operaciones de POP3

**Objetivo técnico:** Permite autenticarse, enumerar y descargar mensajes, a menudo con posibilidad de borrarlos del servidor. No ofrece la misma riqueza de sincronización multidispositivo que IMAP.
**Documentación para revisar:** RFC 1939; RFC 2595 TLS; RFC 8314 recomendaciones.

### Diagnóstico inicial

- **Verificación 1:** Verificar si el cliente usa TLS en 995 o STARTTLS según soporte.
- **Verificación 2:** Comparar configuración “dejar copia en servidor” con política corporativa.
- **Verificación 3:** Revisar errores de autenticación o límites del buzón.
- **Verificación 4:** Analizar cabezales del mensaje descargado, no suponer legitimidad por POP3.
- **Atributo relevante 1:** En POP3 los estados AUTHORIZATION, TRANSACTION y UPDATE ordenan comandos válidos.
- **Atributo relevante 2:** STAT informa cantidad y tamaño del buzón.
- **Atributo relevante 3:** LIST enumera mensajes; RETR descarga uno.
- **Atributo relevante 4:** DELE marca para eliminación; QUIT suele confirmar al cerrar sesión correctamente.

### Descartes técnicos

**Diagnóstico 1: Borrado inesperado por cliente POP3 configurado para retirar mensajes.**
- Primera distinción: ¿el intercambio de POP3 empezó correctamente o ni siquiera se alcanzó el servicio?
**Diagnóstico 2: Correo aparece en un equipo y no en otro.**
- Primera distinción: ¿el intercambio de POP3 empezó correctamente o ni siquiera se alcanzó el servicio?
**Diagnóstico 3: Credenciales en claro si se usa sin TLS.**
- Primera distinción: ¿el intercambio de POP3 empezó correctamente o ni siquiera se alcanzó el servicio?

### Operación y pruebas de regresión

**Configuración inicial:** documentar qué sistemas del entorno deben ofrecer o consumir POP3, y por qué es necesario.
**Puntos de red:** TCP 110; TCP 995 con TLS implícito. El puerto habitual describe el protocolo; las reglas efectivas deben validarse contra el diseño, porque podría haber NAT, proxy o transporte alternativo.
1. Preferir IMAP o soluciones modernas según necesidad de sincronización.
2. No exponer POP3 sin cifrado.
3. Documentar políticas de retención y backups de buzones.

### Nota situacional

Una persona ve correos solo en una PC. El cliente POP3 descargó y borró copias del servidor; no hay evidencia de eliminación maliciosa.

## 21.16 Cuaderno de operaciones de IMAP

**Objetivo técnico:** Permite trabajar con carpetas, flags y estados de mensajes alojados en servidor. Es adecuado para varios dispositivos y búsquedas remotas.
**Documentación para revisar:** RFC 9051 (IMAP4rev2); RFC 3501 (histórica).

### Evidencias previas al cambio

- **Verificación 1:** Verificar conexión IMAPS y autenticación del cliente.
- **Verificación 2:** Comparar UID y flags si hay discrepancias entre dispositivos.
- **Verificación 3:** Revisar si reglas del cliente movieron correos entre carpetas.
- **Verificación 4:** Evaluar cambios recientes de retención y cuotas de buzón.
- **Atributo relevante 1:** Los comandos suelen llevar etiquetas para asociar respuestas.
- **Atributo relevante 2:** SELECT abre un buzón; EXAMINE lo consulta de modo de solo lectura cuando aplica.
- **Atributo relevante 3:** FETCH obtiene encabezados, cuerpos u otros atributos.
- **Atributo relevante 4:** STORE cambia flags como \Seen.

### Tres fallas a contrastar

**Diagnóstico 1: Sincronización parcial por conexión inestable.**
- Primera distinción: ¿el intercambio de IMAP empezó correctamente o ni siquiera se alcanzó el servicio?
**Diagnóstico 2: Clientes con caché obsoleta interpretan carpetas vacías.**
- Primera distinción: ¿el intercambio de IMAP empezó correctamente o ni siquiera se alcanzó el servicio?
**Diagnóstico 3: Cambios de flags por reglas automatizadas se perciben como lectura humana.**
- Primera distinción: ¿el intercambio de IMAP empezó correctamente o ni siquiera se alcanzó el servicio?

### Despliegue y verificación

**Configuración inicial:** documentar qué sistemas del entorno deben ofrecer o consumir IMAP, y por qué es necesario.
**Puntos de red:** TCP 143; TCP 993 con TLS implícito. El puerto habitual describe el protocolo; las reglas efectivas deben validarse contra el diseño, porque podría haber NAT, proxy o transporte alternativo.
1. Proteger IMAP con TLS y MFA/modern auth cuando el producto lo soporte.
2. Auditar acceso a buzones y delegaciones.
3. No inferir que un mensaje fue leído por una persona solo por flag \Seen.

### Nota situacional

El correo figura como leído, pero el usuario lo niega. El flag fue modificado por una automatización: no confirma que una persona haya abierto el cuerpo.

## 21.17 Cuaderno de operaciones de MIME

**Objetivo técnico:** Describe tipos de contenido, conjuntos de caracteres, codificación de transferencia y estructura multipart. No es protocolo de entrega ni reemplaza SMTP/IMAP/POP3.
**Documentación para revisar:** RFC 2045–2049; RFC 2183; RFC 2231.

### Inventario y línea base

- **Verificación 1:** Inspeccionar cabeceras de un `.eml` sintético y sus partes.
- **Verificación 2:** Decodificar base64 únicamente en herramientas seguras, sin ejecutar adjuntos.
- **Verificación 3:** Comparar Content-Type declarado con magia de archivo.
- **Verificación 4:** Revisar nombres codificados, dobles extensiones y discrepancias de parser.
- **Atributo relevante 1:** Content-Type determina tipo y parámetros como boundary.
- **Atributo relevante 2:** Content-Transfer-Encoding explica 7bit, quoted-printable o base64.
- **Atributo relevante 3:** Content-Disposition diferencia inline y attachment según contexto.
- **Atributo relevante 4:** Los límites multipart separan partes; contenido anidado es válido.

### Hipótesis de causa

**Diagnóstico 1: Adjunto `factura.pdf.exe` con Content-Type engañoso.**
- Primera distinción: ¿el intercambio de MIME empezó correctamente o ni siquiera se alcanzó el servicio?
**Diagnóstico 2: Parser defectuoso interpreta diferente multipart anidado.**
- Primera distinción: ¿el intercambio de MIME empezó correctamente o ni siquiera se alcanzó el servicio?
**Diagnóstico 3: Logs omiten nombre real de adjunto codificado.**
- Primera distinción: ¿el intercambio de MIME empezó correctamente o ni siquiera se alcanzó el servicio?

### Controles antes de producción

**Configuración inicial:** documentar qué sistemas del entorno deben ofrecer o consumir MIME, y por qué es necesario.
**Puntos de red:** No tiene puerto: se transporta dentro de correo. El puerto habitual describe el protocolo; las reglas efectivas deben validarse contra el diseño, porque podría haber NAT, proxy o transporte alternativo.
1. Rechazar tipos peligrosos según contexto y aplicar sandboxing de adjuntos.
2. Desarrollar parsers que limiten tamaño y profundidad de anidamiento.
3. Conservar mensaje bruto cuando se investiga phishing.

### Nota situacional

Un adjunto se anuncia `application/pdf`, pero la firma indica ejecutable. El control correcto inspecciona contenido, no solo la etiqueta MIME.

## 21.18 Cuaderno de operaciones de TLS

**Objetivo técnico:** Protege confidencialidad e integridad del transporte autenticado; no sustituye autorización de la aplicación ni evita datos maliciosos enviados por usuarios autorizados.
**Documentación para revisar:** RFC 8446 TLS 1.3; RFC 8996 desuso TLS 1.0/1.1.

### Diagnóstico inicial

- **Verificación 1:** `openssl s_client -connect example.com:443 -servername example.com` para revisar certificado.
- **Verificación 2:** `curl -v https://example.com` diagnostica negociación.
- **Verificación 3:** Distinguir expiración, nombre incorrecto y CA no confiable.
- **Verificación 4:** Revisar configuración de TLS en terminador y backend.
- **Atributo relevante 1:** SNI ayuda a seleccionar certificado en múltiples hosts.
- **Atributo relevante 2:** ALPN anuncia protocolos como h2/h3 en contexto TLS/QUIC.
- **Atributo relevante 3:** La cadena de certificados requiere confianza, validez y coincidencia de nombre.
- **Atributo relevante 4:** TLS 1.3 elimina varios mecanismos obsoletos.

### Descartes técnicos

**Diagnóstico 1: Certificado válido pero servidor equivocado por DNS.**
- Primera distinción: ¿el intercambio de TLS empezó correctamente o ni siquiera se alcanzó el servicio?
**Diagnóstico 2: Cadena intermedia incompleta produce errores selectivos.**
- Primera distinción: ¿el intercambio de TLS empezó correctamente o ni siquiera se alcanzó el servicio?
**Diagnóstico 3: Backend HTTP en claro dentro de red interna cuando política exige cifrado extremo a extremo.**
- Primera distinción: ¿el intercambio de TLS empezó correctamente o ni siquiera se alcanzó el servicio?

### Operación y pruebas de regresión

**Configuración inicial:** documentar qué sistemas del entorno deben ofrecer o consumir TLS, y por qué es necesario.
**Puntos de red:** Depende de aplicación; frecuente TCP 443, 993, 995, 465. El puerto habitual describe el protocolo; las reglas efectivas deben validarse contra el diseño, porque podría haber NAT, proxy o transporte alternativo.
1. Automatizar renovación de certificados con controles.
2. Definir versiones y suites aprobadas sin sacrificar compatibilidad sin análisis.
3. No interpretar “candado HTTPS” como garantía de legitimidad del sitio.

### Nota situacional

El portal ofrece HTTPS correcto, pero permite consultar datos ajenos: TLS protege la conexión; la falla real está en autorización.

## 21.19 Cuaderno de operaciones de ARP

**Objetivo técnico:** Asocia dirección IPv4 local con MAC del próximo salto en una LAN. No consulta el DNS ni atraviesa routers como una resolución global.
**Documentación para revisar:** RFC 826; comportamiento relacionado con RFC 5227.

### Evidencias previas al cambio

- **Verificación 1:** `ip neigh` (Linux) o `arp -a` (Windows) muestra asociaciones.
- **Verificación 2:** Comparar MAC del gateway con inventario autorizado.
- **Verificación 3:** Revisar Dynamic ARP Inspection si existe y depende de DHCP snooping.
- **Verificación 4:** Observar cambios masivos de MAC/IP con logs de switch.
- **Atributo relevante 1:** ARP Request suele transmitirse por broadcast.
- **Atributo relevante 2:** ARP Reply transporta asociación IP/MAC.
- **Atributo relevante 3:** La caché ARP reduce consultas repetidas.
- **Atributo relevante 4:** ARP no autentica criptográficamente las asociaciones.

### Tres fallas a contrastar

**Diagnóstico 1: ARP spoofing puede redirigir tráfico dentro de segmento L2.**
- Primera distinción: ¿el intercambio de ARP empezó correctamente o ni siquiera se alcanzó el servicio?
**Diagnóstico 2: Cambios de MAC por alta disponibilidad pueden ser legítimos.**
- Primera distinción: ¿el intercambio de ARP empezó correctamente o ni siquiera se alcanzó el servicio?
**Diagnóstico 3: Un host fuera de subred no aparece como MAC remota final en ARP.**
- Primera distinción: ¿el intercambio de ARP empezó correctamente o ni siquiera se alcanzó el servicio?

### Despliegue y verificación

**Configuración inicial:** documentar qué sistemas del entorno deben ofrecer o consumir ARP, y por qué es necesario.
**Puntos de red:** EtherType ARP 0x0806, sin puerto IP. El puerto habitual describe el protocolo; las reglas efectivas deben validarse contra el diseño, porque podría haber NAT, proxy o transporte alternativo.
1. Segmentar redes, usar DAI cuando proceda y monitorear gateway.
2. No tratar cada cambio ARP como ataque.
3. Mantener inventario de dispositivos HA y sus MAC virtuales.

### Nota situacional

La IP del gateway cambia de MAC durante failover documentado. La variación tiene explicación operacional; no es prueba suficiente de spoofing.

## 21.20 Cuaderno de operaciones de TCP

**Objetivo técnico:** Ofrece secuenciación, retransmisión, control de flujo y congestión. Un TCP establecido no demuestra que la aplicación haya autenticado al usuario.
**Documentación para revisar:** RFC 9293 (TCP consolidado).

### Inventario y línea base

- **Verificación 1:** `ss -tan` muestra estados TCP en Linux.
- **Verificación 2:** `Test-NetConnection host -Port 443` verifica conexión TCP desde Windows.
- **Verificación 3:** Interpretar SYN retransmitidos frente a rechazo RST.
- **Verificación 4:** Medir RTT y retransmisiones para explicar degradación.
- **Atributo relevante 1:** Secuencias y ACK ordenan bytes transferidos.
- **Atributo relevante 2:** Ventana anuncia capacidad de recepción.
- **Atributo relevante 3:** Retransmisión corrige pérdidas en transporte.
- **Atributo relevante 4:** RST aborta conexiones; puede surgir de múltiples causas.

### Hipótesis de causa

**Diagnóstico 1: TCP 443 abierto sin respuesta HTTP útil.**
- Primera distinción: ¿el intercambio de TCP empezó correctamente o ni siquiera se alcanzó el servicio?
**Diagnóstico 2: Firewall deja SYN sin respuesta; no implica host apagado.**
- Primera distinción: ¿el intercambio de TCP empezó correctamente o ni siquiera se alcanzó el servicio?
**Diagnóstico 3: RST inmediato puede ser servicio cerrado o política de rechazo.**
- Primera distinción: ¿el intercambio de TCP empezó correctamente o ni siquiera se alcanzó el servicio?

### Controles antes de producción

**Configuración inicial:** documentar qué sistemas del entorno deben ofrecer o consumir TCP, y por qué es necesario.
**Puntos de red:** No posee puerto fijo; utiliza puertos de aplicaciones. El puerto habitual describe el protocolo; las reglas efectivas deben validarse contra el diseño, porque podría haber NAT, proxy o transporte alternativo.
1. Baselinar latencia y errores por aplicación.
2. Filtrar puertos según mínimo necesario.
3. No confundir handshake TCP con handshake TLS o login.

### Nota situacional

El puerto 443 acepta TCP pero devuelve HTTP 503. La conectividad de transporte existe: el problema se encuentra más arriba.

## 21.21 Cuaderno de operaciones de UDP

**Objetivo técnico:** Transporta datagramas sin establecer conexión ni confirmar entrega. Las aplicaciones que lo necesitan implementan fiabilidad, reintentos o seguridad en niveles superiores.
**Documentación para revisar:** RFC 768 (UDP); RFC 8085 recomendaciones de uso.

### Diagnóstico inicial

- **Verificación 1:** `ss -uan` muestra sockets UDP locales.
- **Verificación 2:** `tcpdump -ni <if> udp port 123` revisa NTP autorizado.
- **Verificación 3:** Evaluar request/response y timeout en la aplicación concreta.
- **Verificación 4:** No interpretar puerto UDP “open|filtered” como servicio confirmado.
- **Atributo relevante 1:** UDP usa checksum; en IPv6 su uso normal requiere checksum.
- **Atributo relevante 2:** No existe handshake UDP comparable a SYN/SYN-ACK/ACK.
- **Atributo relevante 3:** Una respuesta ausente puede ser pérdida, filtro o servicio silencioso.
- **Atributo relevante 4:** QUIC construye transporte seguro y confiable sobre UDP.

### Descartes técnicos

**Diagnóstico 1: DNS UDP sin respuesta por MTU o filtros.**
- Primera distinción: ¿el intercambio de UDP empezó correctamente o ni siquiera se alcanzó el servicio?
**Diagnóstico 2: Servicio NTP no responde a fuentes no permitidas.**
- Primera distinción: ¿el intercambio de UDP empezó correctamente o ni siquiera se alcanzó el servicio?
**Diagnóstico 3: Pérdida bajo congestión sin reintento suficiente.**
- Primera distinción: ¿el intercambio de UDP empezó correctamente o ni siquiera se alcanzó el servicio?

### Operación y pruebas de regresión

**Configuración inicial:** documentar qué sistemas del entorno deben ofrecer o consumir UDP, y por qué es necesario.
**Puntos de red:** Depende de aplicación; DNS, NTP y otros. El puerto habitual describe el protocolo; las reglas efectivas deben validarse contra el diseño, porque podría haber NAT, proxy o transporte alternativo.
1. Limitar servicios UDP expuestos y potencial de amplificación.
2. Configurar tamaños de paquetes y reintentos según aplicación.
3. Monitorear pérdidas y latencia sin atribuirlas automáticamente a ataque.

### Nota situacional

Una consulta DNS no responde por UDP pero sí por TCP. Reviso fragmentación y políticas de firewall antes de culpar al nombre consultado.

## 21.22 Cuaderno de operaciones de OSPF

**Objetivo técnico:** Protocolo de estado de enlace que forma adyacencias y calcula rutas mediante SPF. Permite escalabilidad y convergencia diferentes de RIP.
**Documentación para revisar:** RFC 2328 OSPFv2; RFC 5340 OSPFv3.

### Evidencias previas al cambio

- **Verificación 1:** `show ip ospf neighbor` en router autorizado.
- **Verificación 2:** Comparar área, timers, MTU, autenticación y router ID.
- **Verificación 3:** Corroborar cambios de LSDB/ruta junto con topología.
- **Verificación 4:** Monitorear flapping de adyacencias y cambios de costo.
- **Atributo relevante 1:** Area 0 funciona como backbone en diseños OSPF clásicos.
- **Atributo relevante 2:** LSA anuncia información de estado de enlace.
- **Atributo relevante 3:** Costo no es número simple de saltos como RIP.
- **Atributo relevante 4:** Autenticación y coherencia de parámetros son relevantes para vecindad.

### Tres fallas a contrastar

**Diagnóstico 1: Vecinos no forman FULL por mismatch de área o autenticación.**
- Primera distinción: ¿el intercambio de OSPF empezó correctamente o ni siquiera se alcanzó el servicio?
**Diagnóstico 2: Rutas ausentes por redistribución incorrecta.**
- Primera distinción: ¿el intercambio de OSPF empezó correctamente o ni siquiera se alcanzó el servicio?
**Diagnóstico 3: Adyacencias inestables por pérdida de Hello.**
- Primera distinción: ¿el intercambio de OSPF empezó correctamente o ni siquiera se alcanzó el servicio?

### Despliegue y verificación

**Configuración inicial:** documentar qué sistemas del entorno deben ofrecer o consumir OSPF, y por qué es necesario.
**Puntos de red:** IP protocolo 89 (no TCP/UDP). El puerto habitual describe el protocolo; las reglas efectivas deben validarse contra el diseño, porque podría haber NAT, proxy o transporte alternativo.
1. Autenticar vecinos según plataforma y restringir interfaces.
2. Diseñar áreas y sumarización documentadas.
3. No redistribuir rutas sin filtros y control de cambios.

### Nota situacional

Dos routers ven enlace pero no forman adyacencia: sus áreas no coinciden. El problema se resuelve en configuración OSPF, no en DNS.

## 21.23 Cuaderno de operaciones de BGP

**Objetivo técnico:** Intercambia alcanzabilidad y atributos de rutas entre dominios de enrutamiento. No elige rutas solo por velocidad; las políticas son determinantes.
**Documentación para revisar:** RFC 4271 BGP-4; RFC 7454 prácticas de seguridad.

### Inventario y línea base

- **Verificación 1:** Revisar estado de vecinos, prefijos recibidos y anunciados.
- **Verificación 2:** Comparar AS_PATH con expectativa y registros externos si corresponde.
- **Verificación 3:** Controlar filtros de prefijos, maximum-prefix y políticas ROV.
- **Verificación 4:** Correlacionar incidentes BGP con pérdida de rutas y cambios de proveedor.
- **Atributo relevante 1:** AS_PATH registra secuencia de sistemas autónomos anunciados.
- **Atributo relevante 2:** LOCAL_PREF influencia rutas internas de un AS.
- **Atributo relevante 3:** MED es atributo comparativo sujeto a políticas.
- **Atributo relevante 4:** Anuncios de prefijos erróneos pueden crear secuestros o fugas de rutas.

### Hipótesis de causa

**Diagnóstico 1: Route leak accidental causa desvíos globales.**
- Primera distinción: ¿el intercambio de BGP empezó correctamente o ni siquiera se alcanzó el servicio?
**Diagnóstico 2: Sesión caída retira prefijos.**
- Primera distinción: ¿el intercambio de BGP empezó correctamente o ni siquiera se alcanzó el servicio?
**Diagnóstico 3: Prefijo anunciado por origen inesperado requiere investigación.**
- Primera distinción: ¿el intercambio de BGP empezó correctamente o ni siquiera se alcanzó el servicio?

### Controles antes de producción

**Configuración inicial:** documentar qué sistemas del entorno deben ofrecer o consumir BGP, y por qué es necesario.
**Puntos de red:** TCP 179. El puerto habitual describe el protocolo; las reglas efectivas deben validarse contra el diseño, porque podría haber NAT, proxy o transporte alternativo.
1. Aplicar filtros de ingreso/egreso y RPKI ROAs adecuados.
2. Monitorear cambios de origen y anuncios de rutas críticas.
3. Probar políticas en entorno controlado antes de producción.

### Nota situacional

Un prefijo deja de anunciarse tras mantenimiento del ISP: la web queda inaccesible desde ciertas regiones, aunque el servidor funciona.

## 21.24 Cuaderno de operaciones de Syslog

**Objetivo técnico:** Envía eventos de dispositivos hacia colectores. Formato, transporte y autenticidad son decisiones separadas: UDP puede perder mensajes; TLS protege el canal.
**Documentación para revisar:** RFC 5424 formato; RFC 5425 TLS; RFC 5426 UDP.

### Diagnóstico inicial

- **Verificación 1:** Verificar escucha del collector y reglas de red.
- **Verificación 2:** Comparar contador de eventos del originador con los recibidos.
- **Verificación 3:** Analizar timestamps y timezone de ambos extremos.
- **Verificación 4:** Generar evento de prueba benigno en entorno autorizado y observar end-to-end.
- **Atributo relevante 1:** PRI codifica facility y severity.
- **Atributo relevante 2:** Timestamp del evento puede diferir del momento de ingesta.
- **Atributo relevante 3:** Los campos estructurados requieren parsing cuidadoso.
- **Atributo relevante 4:** Transporte sin confirmación puede perder logs durante congestión.

### Descartes técnicos

**Diagnóstico 1: Colector caído deja punto ciego durante un incidente.**
- Primera distinción: ¿el intercambio de Syslog empezó correctamente o ni siquiera se alcanzó el servicio?
**Diagnóstico 2: Parser interpreta facility como otra columna.**
- Primera distinción: ¿el intercambio de Syslog empezó correctamente o ni siquiera se alcanzó el servicio?
**Diagnóstico 3: Eventos llegan duplicados por dos relays.**
- Primera distinción: ¿el intercambio de Syslog empezó correctamente o ni siquiera se alcanzó el servicio?

### Operación y pruebas de regresión

**Configuración inicial:** documentar qué sistemas del entorno deben ofrecer o consumir Syslog, y por qué es necesario.
**Puntos de red:** UDP 514; TCP 6514 con TLS típico. El puerto habitual describe el protocolo; las reglas efectivas deben validarse contra el diseño, porque podría haber NAT, proxy o transporte alternativo.
1. Usar transporte autenticado y confiable según requisitos.
2. Supervisar lag, pérdidas y salud de pipeline.
3. Minimizar secretos en logs y aplicar retención y ACL.

### Nota situacional

Un firewall dejó de enviar logs a las 11:00; la ausencia de alertas después de esa hora no prueba ausencia de tráfico sospechoso.

## 21.25 Cuaderno de operaciones de SMB

**Objetivo técnico:** Permite acceso a recursos de archivos y otros servicios de Windows en red. SMB moderno puede firmar y cifrar según configuración; SMBv1 es heredado e inseguro.
**Documentación para revisar:** SMB 3.x Microsoft Open Specifications.

### Evidencias previas al cambio

- **Verificación 1:** `Get-SmbConnection` en Windows muestra sesiones cliente.
- **Verificación 2:** `Get-SmbShare` consulta recursos del servidor autorizado.
- **Verificación 3:** Revisar eventos de acceso y cuentas utilizadas.
- **Verificación 4:** Comparar ACL share y NTFS si falla acceso.
- **Atributo relevante 1:** Negociación de dialecto define capacidades.
- **Atributo relevante 2:** SMB signing protege integridad de mensajes contra ciertos ataques.
- **Atributo relevante 3:** SMB encryption protege datos del recurso si está habilitado.
- **Atributo relevante 4:** Autenticación puede apoyarse en Kerberos o NTLM según entorno.

### Tres fallas a contrastar

**Diagnóstico 1: Credenciales correctas pero ACL deniega lectura.**
- Primera distinción: ¿el intercambio de SMB empezó correctamente o ni siquiera se alcanzó el servicio?
**Diagnóstico 2: Movimientos masivos de archivos tras compromiso.**
- Primera distinción: ¿el intercambio de SMB empezó correctamente o ni siquiera se alcanzó el servicio?
**Diagnóstico 3: SMBv1 habilitado por compatibilidad con equipo antiguo.**
- Primera distinción: ¿el intercambio de SMB empezó correctamente o ni siquiera se alcanzó el servicio?

### Despliegue y verificación

**Configuración inicial:** documentar qué sistemas del entorno deben ofrecer o consumir SMB, y por qué es necesario.
**Puntos de red:** TCP 445 normalmente. El puerto habitual describe el protocolo; las reglas efectivas deben validarse contra el diseño, porque podría haber NAT, proxy o transporte alternativo.
1. Deshabilitar SMBv1 y aplicar firma/cifrado según política.
2. Restringir TCP 445 entre segmentos.
3. Revisar cuentas de servicio y permisos mínimos de recursos.

### Nota situacional

Una cuenta de servicio copia cientos de archivos a un share habitual. Se investiga horario, volumen y autorización, no se confirma exfiltración solo por conteo.

## 21.26 Cuaderno de operaciones de LDAP

**Objetivo técnico:** Consulta y modifica entradas de directorio organizadas en DN, atributos y esquemas. LDAP no es Kerberos: uno accede a información de directorio; el otro maneja autenticación por tickets.
**Documentación para revisar:** RFC 4511; RFC 4513 autenticación.

### Inventario y línea base

- **Verificación 1:** `ldapsearch` sobre directorio de prueba autorizado.
- **Verificación 2:** Verificar bind, base DN, filtro y scope.
- **Verificación 3:** Revisar logs de intentos fallidos y operaciones de escritura.
- **Verificación 4:** Comparar permisos de lectura anónima con política.
- **Atributo relevante 1:** DN identifica una entrada en árbol.
- **Atributo relevante 2:** Filter define criterios de búsqueda; se debe escapar de forma segura.
- **Atributo relevante 3:** Bind puede ser simple o mecanismos SASL.
- **Atributo relevante 4:** LDAP signing/channel binding pueden ser relevantes en entornos AD.

### Hipótesis de causa

**Diagnóstico 1: Consulta devuelve cero por base DN incorrecta.**
- Primera distinción: ¿el intercambio de LDAP empezó correctamente o ni siquiera se alcanzó el servicio?
**Diagnóstico 2: Bind funciona pero operación MODIFY es denegada.**
- Primera distinción: ¿el intercambio de LDAP empezó correctamente o ni siquiera se alcanzó el servicio?
**Diagnóstico 3: Simple bind sin cifrado expone credenciales.**
- Primera distinción: ¿el intercambio de LDAP empezó correctamente o ni siquiera se alcanzó el servicio?

### Controles antes de producción

**Configuración inicial:** documentar qué sistemas del entorno deben ofrecer o consumir LDAP, y por qué es necesario.
**Puntos de red:** TCP 389; LDAPS TCP 636 habitual. El puerto habitual describe el protocolo; las reglas efectivas deben validarse contra el diseño, porque podría haber NAT, proxy o transporte alternativo.
1. Exigir cifrado y controles de firma según plataforma.
2. Usar cuentas de lectura limitada para integraciones.
3. Validar filtros y tamaños de resultados para evitar abuso.

### Nota situacional

Una aplicación autentica pero no encuentra grupos: LDAP busca bajo OU incorrecta. La falla es de consulta, no del password.

## 21.27 Cuaderno de operaciones de RADIUS

**Objetivo técnico:** Centraliza Authentication, Authorization y Accounting para acceso a Wi-Fi empresarial, VPN y dispositivos. No equivale a DHCP ni a Kerberos, aunque puede integrarse con identidades.
**Documentación para revisar:** RFC 2865; RFC 2866 accounting; RFC 6614 RADIUS/TLS.

### Diagnóstico inicial

- **Verificación 1:** Consultar logs del servidor RADIUS y del NAS autorizado.
- **Verificación 2:** Correlacionar usuario, NAS-IP, MAC y hora.
- **Verificación 3:** Revisar certificado EAP-TLS y cadena de confianza donde corresponda.
- **Verificación 4:** Distinguir problema de Wi-Fi radio de rechazo AAA.
- **Atributo relevante 1:** Access-Request transporta atributos del acceso.
- **Atributo relevante 2:** Access-Challenge permite métodos con interacción adicional.
- **Atributo relevante 3:** Access-Accept no configura por sí solo los servicios de aplicación.
- **Atributo relevante 4:** Accounting registra inicio, actualización y fin de sesión.

### Descartes técnicos

**Diagnóstico 1: Contraseña correcta pero grupo sin permisos para VLAN.**
- Primera distinción: ¿el intercambio de RADIUS empezó correctamente o ni siquiera se alcanzó el servicio?
**Diagnóstico 2: Certificado de servidor RADIUS no confiable para supplicant.**
- Primera distinción: ¿el intercambio de RADIUS empezó correctamente o ni siquiera se alcanzó el servicio?
**Diagnóstico 3: Accounting ausente pese a acceso concedido.**
- Primera distinción: ¿el intercambio de RADIUS empezó correctamente o ni siquiera se alcanzó el servicio?

### Operación y pruebas de regresión

**Configuración inicial:** documentar qué sistemas del entorno deben ofrecer o consumir RADIUS, y por qué es necesario.
**Puntos de red:** UDP 1812 auth; UDP 1813 accounting; TLS depende despliegue. El puerto habitual describe el protocolo; las reglas efectivas deben validarse contra el diseño, porque podría haber NAT, proxy o transporte alternativo.
1. Preferir EAP-TLS cuando sea apropiado, con validación de certificados.
2. Segmentar y limitar clientes RADIUS autorizados.
3. Monitorear Access-Reject anómalos sin confundirlos con ataques automáticamente.

### Nota situacional

Un equipo conecta al SSID pero no recibe IP. RADIUS autorizó; el siguiente paso es revisar DHCP en VLAN asignada.

## 21.28 Cuaderno de operaciones de TFTP

**Objetivo técnico:** Transfiere archivos mediante bloques y ACK simples, con mínimo estado y sin cifrado ni autenticación. Se utiliza en algunos procesos de arranque o firmware dentro de redes controladas.
**Documentación para revisar:** RFC 1350.

### Evidencias previas al cambio

- **Verificación 1:** Revisar que el servidor solo exponga directorio autorizado.
- **Verificación 2:** Comparar hash de firmware entregado con valor oficial fuera de banda.
- **Verificación 3:** Capturar RRQ/WRQ de prueba en red aislada.
- **Verificación 4:** Verificar si arranque PXE o equipo legado realmente lo requiere.
- **Atributo relevante 1:** El primer intercambio usa puerto 69; luego aparecen identificadores de transferencia.
- **Atributo relevante 2:** Cada bloque requiere confirmación.
- **Atributo relevante 3:** No ofrece cuentas ni confidencialidad.
- **Atributo relevante 4:** Errores se comunican con paquetes ERROR.

### Tres fallas a contrastar

**Diagnóstico 1: Transferencia falla en firewall que solo permite UDP 69.**
- Primera distinción: ¿el intercambio de TFTP empezó correctamente o ni siquiera se alcanzó el servicio?
**Diagnóstico 2: Firmware incorrecto por versión mal nombrada.**
- Primera distinción: ¿el intercambio de TFTP empezó correctamente o ni siquiera se alcanzó el servicio?
**Diagnóstico 3: Servidor expuesto permite descarga de configuraciones.**
- Primera distinción: ¿el intercambio de TFTP empezó correctamente o ni siquiera se alcanzó el servicio?

### Despliegue y verificación

**Configuración inicial:** documentar qué sistemas del entorno deben ofrecer o consumir TFTP, y por qué es necesario.
**Puntos de red:** UDP 69 inicial; transferencias usan TID negociados. El puerto habitual describe el protocolo; las reglas efectivas deben validarse contra el diseño, porque podría haber NAT, proxy o transporte alternativo.
1. No publicar TFTP en Internet.
2. Restringir por VLAN y ventana operativa.
3. Verificar firma/hash de imágenes antes de instalar.

### Nota situacional

Una actualización falla aunque UDP 69 está abierto: los puertos de transferencia posteriores no pasan el firewall.

## 21.29 Cuaderno de operaciones de NDP/RA

**Objetivo técnico:** Permite descubrir routers y vecinos, resolver direcciones L2 y autoconfigurar IPv6. No utiliza ARP y algunas funciones se complementan con DHCPv6.
**Documentación para revisar:** RFC 4861 Neighbor Discovery; RFC 4862 SLAAC; RFC 6106/8106 RDNSS.

### Inventario y línea base

- **Verificación 1:** `ip -6 addr`, `ip -6 route` y `ip -6 neigh` en Linux.
- **Verificación 2:** Revisar anuncios RA desde routers autorizados.
- **Verificación 3:** Verificar RA Guard en switches cuando corresponda.
- **Verificación 4:** Comprobar DHCPv6 y RDNSS según política.
- **Atributo relevante 1:** RA puede anunciar prefijos y parámetros.
- **Atributo relevante 2:** RS solicita anuncios en lugar de esperar intervalos.
- **Atributo relevante 3:** NS/NA reemplazan resolución ARP.
- **Atributo relevante 4:** DAD busca duplicados de dirección IPv6.

### Hipótesis de causa

**Diagnóstico 1: Router Advertisement falso altera gateway en segmento.**
- Primera distinción: ¿el intercambio de NDP/RA empezó correctamente o ni siquiera se alcanzó el servicio?
**Diagnóstico 2: Host IPv6 obtiene ruta pero no DNS esperado.**
- Primera distinción: ¿el intercambio de NDP/RA empezó correctamente o ni siquiera se alcanzó el servicio?
**Diagnóstico 3: Reglas bloquean ICMPv6 Neighbor Solicitation.**
- Primera distinción: ¿el intercambio de NDP/RA empezó correctamente o ni siquiera se alcanzó el servicio?

### Controles antes de producción

**Configuración inicial:** documentar qué sistemas del entorno deben ofrecer o consumir NDP/RA, y por qué es necesario.
**Puntos de red:** ICMPv6 tipos 133–137 y otros; no TCP/UDP. El puerto habitual describe el protocolo; las reglas efectivas deben validarse contra el diseño, porque podría haber NAT, proxy o transporte alternativo.
1. Controlar quién puede enviar RA en accesos.
2. Mantener inventario IPv6 real, incluso si se prioriza IPv4.
3. No asumir que apagar DHCPv6 desactiva IPv6.

### Nota situacional

Un equipo navega por IPv4 pero no por IPv6. Un firewall bloquea Neighbor Advertisement; el problema no está en DNS.

# 22. Taller de razonamiento: 90 señales y decisiones de diagnóstico
Las situaciones siguientes están pensadas para no quedarse en “el servicio está caído”. Cada una parte de una señal técnica concreta y obliga a verificar una hipótesis distinta. Son escenarios de referencia, no eventos reales.

### 22.1 DHCP: Servidor DHCP falso en puerto de acceso

**Señal inicial:** Servidor DHCP falso en puerto de acceso: gateway y DNS inesperados.
**Lo primero que separaría:** configuración y disponibilidad del protocolo DHCP, salud del transporte y permisos del actor.
**Dónde miraría:** `ipconfig /all` (Windows): dirección, DHCP server y lease.
**Qué dato adicional pediría:** DISCOVER puede originarse con IP 0.0.0.0 y destino broadcast.
**Control que ayuda a evitarlo:** No habilitar otro DHCP en la misma VLAN sin coordinación.

### 22.2 DHCP: Pool agotado

**Señal inicial:** Pool agotado: clientes con direcciones APIPA o sin ruta.
**Lo primero que separaría:** configuración y disponibilidad del protocolo DHCP, salud del transporte y permisos del actor.
**Dónde miraría:** `nmcli device show` o `networkctl status` (Linux, según gestor): configuración efectiva.
**Qué dato adicional pediría:** OFFER no significa concesión definitiva.
**Control que ayuda a evitarlo:** Reservas, exclusiones y tiempos de lease deben estar documentados.

### 22.3 DHCP: Relay omitido

**Señal inicial:** Relay omitido: cliente y servidor en VLAN diferentes no se encuentran.
**Lo primero que separaría:** configuración y disponibilidad del protocolo DHCP, salud del transporte y permisos del actor.
**Dónde miraría:** `tcpdump -ni <interfaz> "udp port 67 or udp port 68"` en entorno autorizado.
**Qué dato adicional pediría:** REQUEST anuncia el servidor elegido y la dirección solicitada.
**Control que ayuda a evitarlo:** DHCP snooping protege frente a respuestas de servidores no confiables, no corrige DNS comprometido.

### 22.4 DNS: Split-horizon

**Señal inicial:** Split-horizon: nombre interno resuelve distinto fuera de la VPN.
**Lo primero que separaría:** configuración y disponibilidad del protocolo DNS, salud del transporte y permisos del actor.
**Dónde miraría:** `dig A example.com` consulta un tipo concreto.
**Qué dato adicional pediría:** El cliente puede usar un resolver recursivo; no suele preguntar a raíces directamente.
**Control que ayuda a evitarlo:** No publicar registros internos innecesarios en zonas públicas.

### 22.5 DNS: Registro obsoleto

**Señal inicial:** Registro obsoleto: el TTL prolonga la dirección antigua.
**Lo primero que separaría:** configuración y disponibilidad del protocolo DNS, salud del transporte y permisos del actor.
**Dónde miraría:** `dig +trace example.com` muestra delegaciones y no reemplaza el resultado del resolver corporativo.
**Qué dato adicional pediría:** Los TTL gobiernan la vigencia de las respuestas en caché.
**Control que ayuda a evitarlo:** Mantener delegación, registros y permisos DNS bajo control de cambios.

### 22.6 DNS: DNS tunneling sospechado

**Señal inicial:** DNS tunneling sospechado: analizar frecuencia, longitud, entropía y contexto antes de concluir.
**Lo primero que separaría:** configuración y disponibilidad del protocolo DNS, salud del transporte y permisos del actor.
**Dónde miraría:** `resolvectl status` identifica DNS configurado si systemd-resolved está presente.
**Qué dato adicional pediría:** NXDOMAIN significa nombre inexistente, no necesariamente caída de Internet.
**Control que ayuda a evitarlo:** Registrar consultas con límites de privacidad y retención documentada.

### 22.7 ICMP: Ping bloqueado pero HTTPS funciona

**Señal inicial:** Ping bloqueado pero HTTPS funciona: política legítima posible.
**Lo primero que separaría:** configuración y disponibilidad del protocolo ICMP, salud del transporte y permisos del actor.
**Dónde miraría:** `ping -c 4 192.0.2.1` en Linux o `ping -n 4 192.0.2.1` en Windows.
**Qué dato adicional pediría:** Echo Request y Echo Reply permiten comprobar una respuesta, no la disponibilidad de un servicio web.
**Control que ayuda a evitarlo:** Limitar abusos y tasas sin bloquear todo el tráfico ICMP esencial.

### 22.8 ICMP: PMTU black hole

**Señal inicial:** PMTU black hole: conexiones pequeñas funcionan, grandes fallan.
**Lo primero que separaría:** configuración y disponibilidad del protocolo ICMP, salud del transporte y permisos del actor.
**Dónde miraría:** `traceroute example.com` o `tracert example.com`: la ruta puede variar por balanceo.
**Qué dato adicional pediría:** Destination Unreachable puede indicar causas distintas según el código.
**Control que ayuda a evitarlo:** No confundir ausencia de respuesta ICMP con host apagado.

### 22.9 ICMP: ICMPv6 filtrado de forma excesiva

**Señal inicial:** ICMPv6 filtrado de forma excesiva: falla descubrimiento de vecinos o IPv6.
**Lo primero que separaría:** configuración y disponibilidad del protocolo ICMP, salud del transporte y permisos del actor.
**Dónde miraría:** `tracepath example.com` estima PMTU donde esté instalado.
**Qué dato adicional pediría:** Time Exceeded permite inferir saltos con traceroute.
**Control que ayuda a evitarlo:** Tratar tipo, código y contexto de ruta como evidencia.

### 22.10 RIP: Métrica de 16

**Señal inicial:** Métrica de 16: ruta inválida.
**Lo primero que separaría:** configuración y disponibilidad del protocolo RIP, salud del transporte y permisos del actor.
**Dónde miraría:** Consultar `show ip route rip` en router autorizado.
**Qué dato adicional pediría:** RIPv2 soporta CIDR y máscaras, a diferencia de RIPv1.
**Control que ayuda a evitarlo:** Restringir anuncios a vecinos previstos y autenticar cuando aplique.

### 22.11 RIP: Actualizaciones desde vecino no previsto

**Señal inicial:** Actualizaciones desde vecino no previsto: riesgo de desvío.
**Lo primero que separaría:** configuración y disponibilidad del protocolo RIP, salud del transporte y permisos del actor.
**Dónde miraría:** Verificar interfaces anunciadas y redes permitidas.
**Qué dato adicional pediría:** Hop count no mide latencia ni ancho de banda.
**Control que ayuda a evitarlo:** Preferir OSPF/IS-IS en diseños que exijan mayor escalabilidad.

### 22.12 RIP: Convergencia lenta después de corte de enlace.

**Señal inicial:** Convergencia lenta después de corte de enlace.
**Lo primero que separaría:** configuración y disponibilidad del protocolo RIP, salud del transporte y permisos del actor.
**Dónde miraría:** Corroborar que el siguiente salto coincida con topología esperada.
**Qué dato adicional pediría:** Split horizon, poison reverse y hold-down ayudan con bucles de rutas.
**Control que ayuda a evitarlo:** No usar RIP como solución automática ante toda necesidad de routing.

### 22.13 NTP: Servidor de tiempo incorrecto

**Señal inicial:** Servidor de tiempo incorrecto: divergencia en registros.
**Lo primero que separaría:** configuración y disponibilidad del protocolo NTP, salud del transporte y permisos del actor.
**Dónde miraría:** `timedatectl status` muestra sincronización en sistemas compatibles.
**Qué dato adicional pediría:** NTP usa cuatro marcas temporales clásicas para estimar retraso y offset.
**Control que ayuda a evitarlo:** Mantener jerarquía de tiempo autorizada y monitorear offset.

### 22.14 NTP: Máquinas virtuales con fuentes de tiempo en conflicto.

**Señal inicial:** Máquinas virtuales con fuentes de tiempo en conflicto.
**Lo primero que separaría:** configuración y disponibilidad del protocolo NTP, salud del transporte y permisos del actor.
**Dónde miraría:** `chronyc tracking` y `chronyc sources -v` si se usa chrony.
**Qué dato adicional pediría:** Stratum describe distancia lógica a una referencia, no calidad absoluta.
**Control que ayuda a evitarlo:** Restringir servidores de NTP expuestos para evitar abuso.

### 22.15 NTP: Desfase en DC

**Señal inicial:** Desfase en DC: problemas Kerberos por tolerancias temporales.
**Lo primero que separaría:** configuración y disponibilidad del protocolo NTP, salud del transporte y permisos del actor.
**Dónde miraría:** `w32tm /query /status` en Windows.
**Qué dato adicional pediría:** Un offset grande puede invalidar correlaciones y autenticaciones.
**Control que ayuda a evitarlo:** Guardar timestamps originales además de su versión normalizada a UTC.

### 22.16 Telnet: Credenciales capturables en red local comprometida.

**Señal inicial:** Credenciales capturables en red local comprometida.
**Lo primero que separaría:** configuración y disponibilidad del protocolo Telnet, salud del transporte y permisos del actor.
**Dónde miraría:** Comprobar inventario y puertos heredados mediante configuración autorizada.
**Qué dato adicional pediría:** El tráfico es legible por observadores de red.
**Control que ayuda a evitarlo:** Deshabilitar por defecto y sustituir por SSH o consola fuera de banda segura.

### 22.17 Telnet: Equipos antiguos que no soportan SSH.

**Señal inicial:** Equipos antiguos que no soportan SSH.
**Lo primero que separaría:** configuración y disponibilidad del protocolo Telnet, salud del transporte y permisos del actor.
**Dónde miraría:** Identificar si existe dependencia industrial o equipos antiguos antes de deshabilitarlo.
**Qué dato adicional pediría:** Telnet no autentica criptográficamente al servidor.
**Control que ayuda a evitarlo:** Si un equipo heredado depende de Telnet, aislar red y controlar acceso mediante salto autorizado.

### 22.18 Telnet: Cambios sin plan de migración pueden interrumpir mantenimiento.

**Señal inicial:** Cambios sin plan de migración pueden interrumpir mantenimiento.
**Lo primero que separaría:** configuración y disponibilidad del protocolo Telnet, salud del transporte y permisos del actor.
**Dónde miraría:** Probar acceso alternativo SSH con control de claves.
**Qué dato adicional pediría:** La negociación de opciones IAC no es cifrado.
**Control que ayuda a evitarlo:** Nunca afirmar que Telnet es seguro por estar en VLAN privada.

### 22.19 SSH: Host key changed

**Señal inicial:** Host key changed: reinstalación legítima o posible intermediario; verificar por canal independiente.
**Lo primero que separaría:** configuración y disponibilidad del protocolo SSH, salud del transporte y permisos del actor.
**Dónde miraría:** `ssh -v usuario@host` ayuda a diagnosticar negociación sin exponer secretos.
**Qué dato adicional pediría:** El intercambio de claves establece material para cifrado y autenticación.
**Control que ayuda a evitarlo:** Autenticación con claves y MFA según criticidad.

### 22.20 SSH: Intentos masivos

**Señal inicial:** Intentos masivos: revisar IP, usuarios, métodos y resultados.
**Lo primero que separaría:** configuración y disponibilidad del protocolo SSH, salud del transporte y permisos del actor.
**Dónde miraría:** `sshd -T` muestra configuración efectiva en OpenSSH server.
**Qué dato adicional pediría:** La clave de host identifica al servidor; no es la clave privada del usuario.
**Control que ayuda a evitarlo:** Deshabilitar algoritmos obsoletos y limitar cuentas con acceso.

### 22.21 SSH: Clave privada con permisos inseguros o compartida entre personas.

**Señal inicial:** Clave privada con permisos inseguros o compartida entre personas.
**Lo primero que separaría:** configuración y disponibilidad del protocolo SSH, salud del transporte y permisos del actor.
**Dónde miraría:** `ssh-keygen -lf ~/.ssh/known_hosts` requiere revisar formato y ruta concreta.
**Qué dato adicional pediría:** Autenticación pública evita enviar una contraseña como secreto principal.
**Control que ayuda a evitarlo:** Registrar comandos administrativos por mecanismos autorizados sin capturar secretos innecesarios.

### 22.22 SCP: Transferencia falla por permisos aun cuando SSH autentica.

**Señal inicial:** Transferencia falla por permisos aun cuando SSH autentica.
**Lo primero que separaría:** configuración y disponibilidad del protocolo SCP, salud del transporte y permisos del actor.
**Dónde miraría:** `scp informe.txt usuario@servidor:/ruta/autorizada/` con archivos no sensibles de prueba.
**Qué dato adicional pediría:** SCP no debe confundirse con FTP.
**Control que ayuda a evitarlo:** Crear cuentas y directorios de transferencia con permisos mínimos.

### 22.23 SCP: Compatibilidad entre clientes antiguos y servidores SFTP modernos.

**Señal inicial:** Compatibilidad entre clientes antiguos y servidores SFTP modernos.
**Lo primero que separaría:** configuración y disponibilidad del protocolo SCP, salud del transporte y permisos del actor.
**Dónde miraría:** `ssh usuario@servidor "sha256sum /ruta/autorizada/informe.txt"` para validar contenido si corresponde.
**Qué dato adicional pediría:** En OpenSSH moderno `scp` usa SFTP por defecto; `-O` puede solicitar protocolo SCP heredado.
**Control que ayuda a evitarlo:** No guardar claves privadas sin protección en scripts.

### 22.24 SCP: Sobrescritura accidental por ruta de destino mal especificada.

**Señal inicial:** Sobrescritura accidental por ruta de destino mal especificada.
**Lo primero que separaría:** configuración y disponibilidad del protocolo SCP, salud del transporte y permisos del actor.
**Dónde miraría:** `scp -v` permite observar diagnóstico de transporte.
**Qué dato adicional pediría:** Seguridad del transporte no reemplaza permisos de destino ni control de integridad externo.
**Control que ayuda a evitarlo:** Controlar que el directorio temporal y los archivos finales tengan política de retención.

### 22.25 SFTP: Autenticación exitosa pero directorio chroot con permisos incompatibles.

**Señal inicial:** Autenticación exitosa pero directorio chroot con permisos incompatibles.
**Lo primero que separaría:** configuración y disponibilidad del protocolo SFTP, salud del transporte y permisos del actor.
**Dónde miraría:** `sftp usuario@servidor` con cuenta de prueba.
**Qué dato adicional pediría:** SFTP viaja sobre SSH y usa habitualmente un canal.
**Control que ayuda a evitarlo:** Aplicar cuentas SFTP-only cuando no se necesita shell.

### 22.26 SFTP: Archivo cargado parcialmente antes de corte de red.

**Señal inicial:** Archivo cargado parcialmente antes de corte de red.
**Lo primero que separaría:** configuración y disponibilidad del protocolo SFTP, salud del transporte y permisos del actor.
**Dónde miraría:** Dentro de la sesión: `pwd`, `ls`, `put archivo-prueba.txt`, `get archivo-prueba.txt`.
**Qué dato adicional pediría:** Permite operaciones de archivo más ricas que una copia puntual.
**Control que ayuda a evitarlo:** Usar nombres temporales y rename atómico si el flujo lo permite.

### 22.27 SFTP: Directorio compartido por cuentas con demasiados permisos.

**Señal inicial:** Directorio compartido por cuentas con demasiados permisos.
**Lo primero que separaría:** configuración y disponibilidad del protocolo SFTP, salud del transporte y permisos del actor.
**Dónde miraría:** Verificar el subsistema habilitado y directorios restringidos.
**Qué dato adicional pediría:** En servidores puede configurarse SFTP-only con chroot y restricciones.
**Control que ayuda a evitarlo:** Monitorear transferencias excepcionales y errores de permisos.

### 22.28 SNMP: Contadores reiniciados tras reboot interpretados como tráfico negativo.

**Señal inicial:** Contadores reiniciados tras reboot interpretados como tráfico negativo.
**Lo primero que separaría:** configuración y disponibilidad del protocolo SNMP, salud del transporte y permisos del actor.
**Dónde miraría:** `snmpwalk -v3 -l authPriv ...` solo contra equipos autorizados, con credenciales protegidas.
**Qué dato adicional pediría:** GET consulta variable; GETNEXT/GETBULK recorren tablas.
**Control que ayuda a evitarlo:** Preferir SNMPv3 authPriv y cuentas de solo lectura para monitoreo.

### 22.29 SNMP: Comunidad v2c filtrada por error en logs de configuración.

**Señal inicial:** Comunidad v2c filtrada por error en logs de configuración.
**Lo primero que separaría:** configuración y disponibilidad del protocolo SNMP, salud del transporte y permisos del actor.
**Dónde miraría:** Consultar `ifOperStatus`, `ifInErrors`, `ifOutOctets` según MIB.
**Qué dato adicional pediría:** SET modifica valores cuando el agente y permisos lo permiten.
**Control que ayuda a evitarlo:** No habilitar SET sin necesidad concreta.

### 22.30 SNMP: Traps perdidos por UDP sin confirmación.

**Señal inicial:** Traps perdidos por UDP sin confirmación.
**Lo primero que separaría:** configuración y disponibilidad del protocolo SNMP, salud del transporte y permisos del actor.
**Dónde miraría:** Validar eventos de pérdida de polling frente a caída real de enlace.
**Qué dato adicional pediría:** Trap es notificación sin confirmación; inform permite confirmación.
**Control que ayuda a evitarlo:** Segmentar gestión, filtrar origen y auditar cambios de comunidades/usuarios.

### 22.31 HTTP: 403 tras login

**Señal inicial:** 403 tras login: autorización fallida, no necesariamente error de contraseña.
**Lo primero que separaría:** configuración y disponibilidad del protocolo HTTP, salud del transporte y permisos del actor.
**Dónde miraría:** `curl -I https://example.com` consulta cabeceras cuando el servidor admite HEAD.
**Qué dato adicional pediría:** GET solicita representación; POST suele enviar datos; PUT suele reemplazar recurso; PATCH modifica parcialmente.
**Control que ayuda a evitarlo:** Forzar HTTPS y políticas TLS adecuadas.

### 22.32 HTTP: 502/504

**Señal inicial:** 502/504: problemas de gateway/backend y timeout.
**Lo primero que separaría:** configuración y disponibilidad del protocolo HTTP, salud del transporte y permisos del actor.
**Dónde miraría:** `curl -v https://example.com` muestra negociación sin exponer credenciales.
**Qué dato adicional pediría:** Un 401 suele pedir autenticación; 403 suele indicar denegación; 404 puede proteger existencia según diseño.
**Control que ayuda a evitarlo:** Validar datos y autorizar cada recurso en backend.

### 22.33 HTTP: Caché devuelve versión antigua aunque origen ya fue corregido.

**Señal inicial:** Caché devuelve versión antigua aunque origen ya fue corregido.
**Lo primero que separaría:** configuración y disponibilidad del protocolo HTTP, salud del transporte y permisos del actor.
**Dónde miraría:** En proxy/logs revisar method, path, status, bytes, user y request-id.
**Qué dato adicional pediría:** Cookies requieren políticas como Secure, HttpOnly y SameSite según caso.
**Control que ayuda a evitarlo:** Evitar logs con cookies, tokens o datos personales sin protección.

### 22.34 FTP: Login funciona pero LIST cuelga

**Señal inicial:** Login funciona pero LIST cuelga: canal de datos bloqueado.
**Lo primero que separaría:** configuración y disponibilidad del protocolo FTP, salud del transporte y permisos del actor.
**Dónde miraría:** `curl -v ftp://servidor-de-prueba/` únicamente sobre servidor propio y archivos inocuos.
**Qué dato adicional pediría:** Comando USER identifica cuenta; PASS envía contraseña en FTP sin TLS.
**Control que ayuda a evitarlo:** Migrar a SFTP o HTTPS cuando no se requiere FTP.

### 22.35 FTP: Servidor anuncia IP privada en PASV a cliente externo.

**Señal inicial:** Servidor anuncia IP privada en PASV a cliente externo.
**Lo primero que separaría:** configuración y disponibilidad del protocolo FTP, salud del transporte y permisos del actor.
**Dónde miraría:** Comprobar banner/control separado de conectividad del puerto de datos.
**Qué dato adicional pediría:** `TYPE I` activa representación binaria para transferencia exacta.
**Control que ayuda a evitarlo:** Si es imprescindible, usar FTPS con TLS y firewall coherente.

### 22.36 FTP: Archivos alterados por modo ASCII en contenido binario.

**Señal inicial:** Archivos alterados por modo ASCII en contenido binario.
**Lo primero que separaría:** configuración y disponibilidad del protocolo FTP, salud del transporte y permisos del actor.
**Dónde miraría:** Analizar respuestas `150` inicio, `226` completado, `425` falla de datos, `530` no autenticado.
**Qué dato adicional pediría:** PASV devuelve IP y puerto del servidor; EPSV anuncia puerto y ayuda con IPv6/NAT.
**Control que ayuda a evitarlo:** Aislar servicio y cuentas; evitar FTP anónimo salvo caso muy justificado.

### 22.37 FTPS: Control cifrado pero datos en claro por `PROT C`.

**Señal inicial:** Control cifrado pero datos en claro por `PROT C`.
**Lo primero que separaría:** configuración y disponibilidad del protocolo FTPS, salud del transporte y permisos del actor.
**Dónde miraría:** `openssl s_client -starttls ftp -connect servidor:21` para revisar negociación autorizada.
**Qué dato adicional pediría:** En FTPS explícito se negocia TLS con `AUTH TLS` en puerto de control habitual.
**Control que ayuda a evitarlo:** Exigir TLS de control y datos cuando se usa FTPS.

### 22.38 FTPS: Firewall bloquea puertos pasivos aunque AUTH TLS funciona.

**Señal inicial:** Firewall bloquea puertos pasivos aunque AUTH TLS funciona.
**Lo primero que separaría:** configuración y disponibilidad del protocolo FTPS, salud del transporte y permisos del actor.
**Dónde miraría:** Confirmar configuración `PROT P` en cliente y servidor.
**Qué dato adicional pediría:** `PROT P` solicita protección de datos; `PROT C` significa datos claros.
**Control que ayuda a evitarlo:** Restringir rango pasivo y reglas de firewall.

### 22.39 FTPS: Certificado caducado produce rechazo de cliente seguro.

**Señal inicial:** Certificado caducado produce rechazo de cliente seguro.
**Lo primero que separaría:** configuración y disponibilidad del protocolo FTPS, salud del transporte y permisos del actor.
**Dónde miraría:** Revisar certificado, cadena, vencimiento y hostname.
**Qué dato adicional pediría:** Los puertos de datos pasivos siguen requiriendo configuración de firewall.
**Control que ayuda a evitarlo:** Evitar TLS obsoleto y revisar certificados durante mantenimiento.

### 22.40 SMTP: Open relay por configuración incorrecta.

**Señal inicial:** Open relay por configuración incorrecta.
**Lo primero que separaría:** configuración y disponibilidad del protocolo SMTP, salud del transporte y permisos del actor.
**Dónde miraría:** `dig MX example.com` observa destinos declarados en DNS.
**Qué dato adicional pediría:** EHLO anuncia capacidades ESMTP.
**Control que ayuda a evitarlo:** Configurar submission autenticado con TLS y políticas anti-relay.

### 22.41 SMTP: Entrega diferida por DNS, TLS o rechazo remoto.

**Señal inicial:** Entrega diferida por DNS, TLS o rechazo remoto.
**Lo primero que separaría:** configuración y disponibilidad del protocolo SMTP, salud del transporte y permisos del actor.
**Dónde miraría:** Revisar headers `Received` y resultados SPF/DKIM/DMARC de mensaje de prueba.
**Qué dato adicional pediría:** MAIL FROM indica remitente de sobre, distinto del encabezado From visible.
**Control que ayuda a evitarlo:** Publicar SPF, firmar DKIM y definir DMARC con monitoreo previo.

### 22.42 SMTP: Spoofing de From visible pese a autenticación de transporte.

**Señal inicial:** Spoofing de From visible pese a autenticación de transporte.
**Lo primero que separaría:** configuración y disponibilidad del protocolo SMTP, salud del transporte y permisos del actor.
**Dónde miraría:** Consultar colas, códigos 4xx temporales y 5xx permanentes en MTA autorizado.
**Qué dato adicional pediría:** RCPT TO determina destinatario de sobre.
**Control que ayuda a evitarlo:** No confundir aceptación SMTP con entrega al buzón final.

### 22.43 POP3: Borrado inesperado por cliente POP3 configurado para retirar mensajes.

**Señal inicial:** Borrado inesperado por cliente POP3 configurado para retirar mensajes.
**Lo primero que separaría:** configuración y disponibilidad del protocolo POP3, salud del transporte y permisos del actor.
**Dónde miraría:** Verificar si el cliente usa TLS en 995 o STARTTLS según soporte.
**Qué dato adicional pediría:** En POP3 los estados AUTHORIZATION, TRANSACTION y UPDATE ordenan comandos válidos.
**Control que ayuda a evitarlo:** Preferir IMAP o soluciones modernas según necesidad de sincronización.

### 22.44 POP3: Correo aparece en un equipo y no en otro.

**Señal inicial:** Correo aparece en un equipo y no en otro.
**Lo primero que separaría:** configuración y disponibilidad del protocolo POP3, salud del transporte y permisos del actor.
**Dónde miraría:** Comparar configuración “dejar copia en servidor” con política corporativa.
**Qué dato adicional pediría:** STAT informa cantidad y tamaño del buzón.
**Control que ayuda a evitarlo:** No exponer POP3 sin cifrado.

### 22.45 POP3: Credenciales en claro si se usa sin TLS.

**Señal inicial:** Credenciales en claro si se usa sin TLS.
**Lo primero que separaría:** configuración y disponibilidad del protocolo POP3, salud del transporte y permisos del actor.
**Dónde miraría:** Revisar errores de autenticación o límites del buzón.
**Qué dato adicional pediría:** LIST enumera mensajes; RETR descarga uno.
**Control que ayuda a evitarlo:** Documentar políticas de retención y backups de buzones.

### 22.46 IMAP: Sincronización parcial por conexión inestable.

**Señal inicial:** Sincronización parcial por conexión inestable.
**Lo primero que separaría:** configuración y disponibilidad del protocolo IMAP, salud del transporte y permisos del actor.
**Dónde miraría:** Verificar conexión IMAPS y autenticación del cliente.
**Qué dato adicional pediría:** Los comandos suelen llevar etiquetas para asociar respuestas.
**Control que ayuda a evitarlo:** Proteger IMAP con TLS y MFA/modern auth cuando el producto lo soporte.

### 22.47 IMAP: Clientes con caché obsoleta interpretan carpetas vacías.

**Señal inicial:** Clientes con caché obsoleta interpretan carpetas vacías.
**Lo primero que separaría:** configuración y disponibilidad del protocolo IMAP, salud del transporte y permisos del actor.
**Dónde miraría:** Comparar UID y flags si hay discrepancias entre dispositivos.
**Qué dato adicional pediría:** SELECT abre un buzón; EXAMINE lo consulta de modo de solo lectura cuando aplica.
**Control que ayuda a evitarlo:** Auditar acceso a buzones y delegaciones.

### 22.48 IMAP: Cambios de flags por reglas automatizadas se perciben como lectura humana.

**Señal inicial:** Cambios de flags por reglas automatizadas se perciben como lectura humana.
**Lo primero que separaría:** configuración y disponibilidad del protocolo IMAP, salud del transporte y permisos del actor.
**Dónde miraría:** Revisar si reglas del cliente movieron correos entre carpetas.
**Qué dato adicional pediría:** FETCH obtiene encabezados, cuerpos u otros atributos.
**Control que ayuda a evitarlo:** No inferir que un mensaje fue leído por una persona solo por flag \Seen.

### 22.49 MIME: Adjunto `factura.pdf.exe` con Content-Type engañoso.

**Señal inicial:** Adjunto `factura.pdf.exe` con Content-Type engañoso.
**Lo primero que separaría:** configuración y disponibilidad del protocolo MIME, salud del transporte y permisos del actor.
**Dónde miraría:** Inspeccionar cabeceras de un `.eml` sintético y sus partes.
**Qué dato adicional pediría:** Content-Type determina tipo y parámetros como boundary.
**Control que ayuda a evitarlo:** Rechazar tipos peligrosos según contexto y aplicar sandboxing de adjuntos.

### 22.50 MIME: Parser defectuoso interpreta diferente multipart anidado.

**Señal inicial:** Parser defectuoso interpreta diferente multipart anidado.
**Lo primero que separaría:** configuración y disponibilidad del protocolo MIME, salud del transporte y permisos del actor.
**Dónde miraría:** Decodificar base64 únicamente en herramientas seguras, sin ejecutar adjuntos.
**Qué dato adicional pediría:** Content-Transfer-Encoding explica 7bit, quoted-printable o base64.
**Control que ayuda a evitarlo:** Desarrollar parsers que limiten tamaño y profundidad de anidamiento.

### 22.51 MIME: Logs omiten nombre real de adjunto codificado.

**Señal inicial:** Logs omiten nombre real de adjunto codificado.
**Lo primero que separaría:** configuración y disponibilidad del protocolo MIME, salud del transporte y permisos del actor.
**Dónde miraría:** Comparar Content-Type declarado con magia de archivo.
**Qué dato adicional pediría:** Content-Disposition diferencia inline y attachment según contexto.
**Control que ayuda a evitarlo:** Conservar mensaje bruto cuando se investiga phishing.

### 22.52 TLS: Certificado válido pero servidor equivocado por DNS.

**Señal inicial:** Certificado válido pero servidor equivocado por DNS.
**Lo primero que separaría:** configuración y disponibilidad del protocolo TLS, salud del transporte y permisos del actor.
**Dónde miraría:** `openssl s_client -connect example.com:443 -servername example.com` para revisar certificado.
**Qué dato adicional pediría:** SNI ayuda a seleccionar certificado en múltiples hosts.
**Control que ayuda a evitarlo:** Automatizar renovación de certificados con controles.

### 22.53 TLS: Cadena intermedia incompleta produce errores selectivos.

**Señal inicial:** Cadena intermedia incompleta produce errores selectivos.
**Lo primero que separaría:** configuración y disponibilidad del protocolo TLS, salud del transporte y permisos del actor.
**Dónde miraría:** `curl -v https://example.com` diagnostica negociación.
**Qué dato adicional pediría:** ALPN anuncia protocolos como h2/h3 en contexto TLS/QUIC.
**Control que ayuda a evitarlo:** Definir versiones y suites aprobadas sin sacrificar compatibilidad sin análisis.

### 22.54 TLS: Backend HTTP en claro dentro de red interna cuando política exige cifrado extremo a extremo.

**Señal inicial:** Backend HTTP en claro dentro de red interna cuando política exige cifrado extremo a extremo.
**Lo primero que separaría:** configuración y disponibilidad del protocolo TLS, salud del transporte y permisos del actor.
**Dónde miraría:** Distinguir expiración, nombre incorrecto y CA no confiable.
**Qué dato adicional pediría:** La cadena de certificados requiere confianza, validez y coincidencia de nombre.
**Control que ayuda a evitarlo:** No interpretar “candado HTTPS” como garantía de legitimidad del sitio.

### 22.55 ARP: ARP spoofing puede redirigir tráfico dentro de segmento L2.

**Señal inicial:** ARP spoofing puede redirigir tráfico dentro de segmento L2.
**Lo primero que separaría:** configuración y disponibilidad del protocolo ARP, salud del transporte y permisos del actor.
**Dónde miraría:** `ip neigh` (Linux) o `arp -a` (Windows) muestra asociaciones.
**Qué dato adicional pediría:** ARP Request suele transmitirse por broadcast.
**Control que ayuda a evitarlo:** Segmentar redes, usar DAI cuando proceda y monitorear gateway.

### 22.56 ARP: Cambios de MAC por alta disponibilidad pueden ser legítimos.

**Señal inicial:** Cambios de MAC por alta disponibilidad pueden ser legítimos.
**Lo primero que separaría:** configuración y disponibilidad del protocolo ARP, salud del transporte y permisos del actor.
**Dónde miraría:** Comparar MAC del gateway con inventario autorizado.
**Qué dato adicional pediría:** ARP Reply transporta asociación IP/MAC.
**Control que ayuda a evitarlo:** No tratar cada cambio ARP como ataque.

### 22.57 ARP: Un host fuera de subred no aparece como MAC remota final en ARP.

**Señal inicial:** Un host fuera de subred no aparece como MAC remota final en ARP.
**Lo primero que separaría:** configuración y disponibilidad del protocolo ARP, salud del transporte y permisos del actor.
**Dónde miraría:** Revisar Dynamic ARP Inspection si existe y depende de DHCP snooping.
**Qué dato adicional pediría:** La caché ARP reduce consultas repetidas.
**Control que ayuda a evitarlo:** Mantener inventario de dispositivos HA y sus MAC virtuales.

### 22.58 TCP: TCP 443 abierto sin respuesta HTTP útil.

**Señal inicial:** TCP 443 abierto sin respuesta HTTP útil.
**Lo primero que separaría:** configuración y disponibilidad del protocolo TCP, salud del transporte y permisos del actor.
**Dónde miraría:** `ss -tan` muestra estados TCP en Linux.
**Qué dato adicional pediría:** Secuencias y ACK ordenan bytes transferidos.
**Control que ayuda a evitarlo:** Baselinar latencia y errores por aplicación.

### 22.59 TCP: Firewall deja SYN sin respuesta; no implica host apagado.

**Señal inicial:** Firewall deja SYN sin respuesta; no implica host apagado.
**Lo primero que separaría:** configuración y disponibilidad del protocolo TCP, salud del transporte y permisos del actor.
**Dónde miraría:** `Test-NetConnection host -Port 443` verifica conexión TCP desde Windows.
**Qué dato adicional pediría:** Ventana anuncia capacidad de recepción.
**Control que ayuda a evitarlo:** Filtrar puertos según mínimo necesario.

### 22.60 TCP: RST inmediato puede ser servicio cerrado o política de rechazo.

**Señal inicial:** RST inmediato puede ser servicio cerrado o política de rechazo.
**Lo primero que separaría:** configuración y disponibilidad del protocolo TCP, salud del transporte y permisos del actor.
**Dónde miraría:** Interpretar SYN retransmitidos frente a rechazo RST.
**Qué dato adicional pediría:** Retransmisión corrige pérdidas en transporte.
**Control que ayuda a evitarlo:** No confundir handshake TCP con handshake TLS o login.

### 22.61 UDP: DNS UDP sin respuesta por MTU o filtros.

**Señal inicial:** DNS UDP sin respuesta por MTU o filtros.
**Lo primero que separaría:** configuración y disponibilidad del protocolo UDP, salud del transporte y permisos del actor.
**Dónde miraría:** `ss -uan` muestra sockets UDP locales.
**Qué dato adicional pediría:** UDP usa checksum; en IPv6 su uso normal requiere checksum.
**Control que ayuda a evitarlo:** Limitar servicios UDP expuestos y potencial de amplificación.

### 22.62 UDP: Servicio NTP no responde a fuentes no permitidas.

**Señal inicial:** Servicio NTP no responde a fuentes no permitidas.
**Lo primero que separaría:** configuración y disponibilidad del protocolo UDP, salud del transporte y permisos del actor.
**Dónde miraría:** `tcpdump -ni <if> udp port 123` revisa NTP autorizado.
**Qué dato adicional pediría:** No existe handshake UDP comparable a SYN/SYN-ACK/ACK.
**Control que ayuda a evitarlo:** Configurar tamaños de paquetes y reintentos según aplicación.

### 22.63 UDP: Pérdida bajo congestión sin reintento suficiente.

**Señal inicial:** Pérdida bajo congestión sin reintento suficiente.
**Lo primero que separaría:** configuración y disponibilidad del protocolo UDP, salud del transporte y permisos del actor.
**Dónde miraría:** Evaluar request/response y timeout en la aplicación concreta.
**Qué dato adicional pediría:** Una respuesta ausente puede ser pérdida, filtro o servicio silencioso.
**Control que ayuda a evitarlo:** Monitorear pérdidas y latencia sin atribuirlas automáticamente a ataque.

### 22.64 OSPF: Vecinos no forman FULL por mismatch de área o autenticación.

**Señal inicial:** Vecinos no forman FULL por mismatch de área o autenticación.
**Lo primero que separaría:** configuración y disponibilidad del protocolo OSPF, salud del transporte y permisos del actor.
**Dónde miraría:** `show ip ospf neighbor` en router autorizado.
**Qué dato adicional pediría:** Area 0 funciona como backbone en diseños OSPF clásicos.
**Control que ayuda a evitarlo:** Autenticar vecinos según plataforma y restringir interfaces.

### 22.65 OSPF: Rutas ausentes por redistribución incorrecta.

**Señal inicial:** Rutas ausentes por redistribución incorrecta.
**Lo primero que separaría:** configuración y disponibilidad del protocolo OSPF, salud del transporte y permisos del actor.
**Dónde miraría:** Comparar área, timers, MTU, autenticación y router ID.
**Qué dato adicional pediría:** LSA anuncia información de estado de enlace.
**Control que ayuda a evitarlo:** Diseñar áreas y sumarización documentadas.

### 22.66 OSPF: Adyacencias inestables por pérdida de Hello.

**Señal inicial:** Adyacencias inestables por pérdida de Hello.
**Lo primero que separaría:** configuración y disponibilidad del protocolo OSPF, salud del transporte y permisos del actor.
**Dónde miraría:** Corroborar cambios de LSDB/ruta junto con topología.
**Qué dato adicional pediría:** Costo no es número simple de saltos como RIP.
**Control que ayuda a evitarlo:** No redistribuir rutas sin filtros y control de cambios.

### 22.67 BGP: Route leak accidental causa desvíos globales.

**Señal inicial:** Route leak accidental causa desvíos globales.
**Lo primero que separaría:** configuración y disponibilidad del protocolo BGP, salud del transporte y permisos del actor.
**Dónde miraría:** Revisar estado de vecinos, prefijos recibidos y anunciados.
**Qué dato adicional pediría:** AS_PATH registra secuencia de sistemas autónomos anunciados.
**Control que ayuda a evitarlo:** Aplicar filtros de ingreso/egreso y RPKI ROAs adecuados.

### 22.68 BGP: Sesión caída retira prefijos.

**Señal inicial:** Sesión caída retira prefijos.
**Lo primero que separaría:** configuración y disponibilidad del protocolo BGP, salud del transporte y permisos del actor.
**Dónde miraría:** Comparar AS_PATH con expectativa y registros externos si corresponde.
**Qué dato adicional pediría:** LOCAL_PREF influencia rutas internas de un AS.
**Control que ayuda a evitarlo:** Monitorear cambios de origen y anuncios de rutas críticas.

### 22.69 BGP: Prefijo anunciado por origen inesperado requiere investigación.

**Señal inicial:** Prefijo anunciado por origen inesperado requiere investigación.
**Lo primero que separaría:** configuración y disponibilidad del protocolo BGP, salud del transporte y permisos del actor.
**Dónde miraría:** Controlar filtros de prefijos, maximum-prefix y políticas ROV.
**Qué dato adicional pediría:** MED es atributo comparativo sujeto a políticas.
**Control que ayuda a evitarlo:** Probar políticas en entorno controlado antes de producción.

### 22.70 Syslog: Colector caído deja punto ciego durante un incidente.

**Señal inicial:** Colector caído deja punto ciego durante un incidente.
**Lo primero que separaría:** configuración y disponibilidad del protocolo Syslog, salud del transporte y permisos del actor.
**Dónde miraría:** Verificar escucha del collector y reglas de red.
**Qué dato adicional pediría:** PRI codifica facility y severity.
**Control que ayuda a evitarlo:** Usar transporte autenticado y confiable según requisitos.

### 22.71 Syslog: Parser interpreta facility como otra columna.

**Señal inicial:** Parser interpreta facility como otra columna.
**Lo primero que separaría:** configuración y disponibilidad del protocolo Syslog, salud del transporte y permisos del actor.
**Dónde miraría:** Comparar contador de eventos del originador con los recibidos.
**Qué dato adicional pediría:** Timestamp del evento puede diferir del momento de ingesta.
**Control que ayuda a evitarlo:** Supervisar lag, pérdidas y salud de pipeline.

### 22.72 Syslog: Eventos llegan duplicados por dos relays.

**Señal inicial:** Eventos llegan duplicados por dos relays.
**Lo primero que separaría:** configuración y disponibilidad del protocolo Syslog, salud del transporte y permisos del actor.
**Dónde miraría:** Analizar timestamps y timezone de ambos extremos.
**Qué dato adicional pediría:** Los campos estructurados requieren parsing cuidadoso.
**Control que ayuda a evitarlo:** Minimizar secretos en logs y aplicar retención y ACL.

### 22.73 SMB: Credenciales correctas pero ACL deniega lectura.

**Señal inicial:** Credenciales correctas pero ACL deniega lectura.
**Lo primero que separaría:** configuración y disponibilidad del protocolo SMB, salud del transporte y permisos del actor.
**Dónde miraría:** `Get-SmbConnection` en Windows muestra sesiones cliente.
**Qué dato adicional pediría:** Negociación de dialecto define capacidades.
**Control que ayuda a evitarlo:** Deshabilitar SMBv1 y aplicar firma/cifrado según política.

### 22.74 SMB: Movimientos masivos de archivos tras compromiso.

**Señal inicial:** Movimientos masivos de archivos tras compromiso.
**Lo primero que separaría:** configuración y disponibilidad del protocolo SMB, salud del transporte y permisos del actor.
**Dónde miraría:** `Get-SmbShare` consulta recursos del servidor autorizado.
**Qué dato adicional pediría:** SMB signing protege integridad de mensajes contra ciertos ataques.
**Control que ayuda a evitarlo:** Restringir TCP 445 entre segmentos.

### 22.75 SMB: SMBv1 habilitado por compatibilidad con equipo antiguo.

**Señal inicial:** SMBv1 habilitado por compatibilidad con equipo antiguo.
**Lo primero que separaría:** configuración y disponibilidad del protocolo SMB, salud del transporte y permisos del actor.
**Dónde miraría:** Revisar eventos de acceso y cuentas utilizadas.
**Qué dato adicional pediría:** SMB encryption protege datos del recurso si está habilitado.
**Control que ayuda a evitarlo:** Revisar cuentas de servicio y permisos mínimos de recursos.

### 22.76 LDAP: Consulta devuelve cero por base DN incorrecta.

**Señal inicial:** Consulta devuelve cero por base DN incorrecta.
**Lo primero que separaría:** configuración y disponibilidad del protocolo LDAP, salud del transporte y permisos del actor.
**Dónde miraría:** `ldapsearch` sobre directorio de prueba autorizado.
**Qué dato adicional pediría:** DN identifica una entrada en árbol.
**Control que ayuda a evitarlo:** Exigir cifrado y controles de firma según plataforma.

### 22.77 LDAP: Bind funciona pero operación MODIFY es denegada.

**Señal inicial:** Bind funciona pero operación MODIFY es denegada.
**Lo primero que separaría:** configuración y disponibilidad del protocolo LDAP, salud del transporte y permisos del actor.
**Dónde miraría:** Verificar bind, base DN, filtro y scope.
**Qué dato adicional pediría:** Filter define criterios de búsqueda; se debe escapar de forma segura.
**Control que ayuda a evitarlo:** Usar cuentas de lectura limitada para integraciones.

### 22.78 LDAP: Simple bind sin cifrado expone credenciales.

**Señal inicial:** Simple bind sin cifrado expone credenciales.
**Lo primero que separaría:** configuración y disponibilidad del protocolo LDAP, salud del transporte y permisos del actor.
**Dónde miraría:** Revisar logs de intentos fallidos y operaciones de escritura.
**Qué dato adicional pediría:** Bind puede ser simple o mecanismos SASL.
**Control que ayuda a evitarlo:** Validar filtros y tamaños de resultados para evitar abuso.

### 22.79 RADIUS: Contraseña correcta pero grupo sin permisos para VLAN.

**Señal inicial:** Contraseña correcta pero grupo sin permisos para VLAN.
**Lo primero que separaría:** configuración y disponibilidad del protocolo RADIUS, salud del transporte y permisos del actor.
**Dónde miraría:** Consultar logs del servidor RADIUS y del NAS autorizado.
**Qué dato adicional pediría:** Access-Request transporta atributos del acceso.
**Control que ayuda a evitarlo:** Preferir EAP-TLS cuando sea apropiado, con validación de certificados.

### 22.80 RADIUS: Certificado de servidor RADIUS no confiable para supplicant.

**Señal inicial:** Certificado de servidor RADIUS no confiable para supplicant.
**Lo primero que separaría:** configuración y disponibilidad del protocolo RADIUS, salud del transporte y permisos del actor.
**Dónde miraría:** Correlacionar usuario, NAS-IP, MAC y hora.
**Qué dato adicional pediría:** Access-Challenge permite métodos con interacción adicional.
**Control que ayuda a evitarlo:** Segmentar y limitar clientes RADIUS autorizados.

### 22.81 RADIUS: Accounting ausente pese a acceso concedido.

**Señal inicial:** Accounting ausente pese a acceso concedido.
**Lo primero que separaría:** configuración y disponibilidad del protocolo RADIUS, salud del transporte y permisos del actor.
**Dónde miraría:** Revisar certificado EAP-TLS y cadena de confianza donde corresponda.
**Qué dato adicional pediría:** Access-Accept no configura por sí solo los servicios de aplicación.
**Control que ayuda a evitarlo:** Monitorear Access-Reject anómalos sin confundirlos con ataques automáticamente.

### 22.82 TFTP: Transferencia falla en firewall que solo permite UDP 69.

**Señal inicial:** Transferencia falla en firewall que solo permite UDP 69.
**Lo primero que separaría:** configuración y disponibilidad del protocolo TFTP, salud del transporte y permisos del actor.
**Dónde miraría:** Revisar que el servidor solo exponga directorio autorizado.
**Qué dato adicional pediría:** El primer intercambio usa puerto 69; luego aparecen identificadores de transferencia.
**Control que ayuda a evitarlo:** No publicar TFTP en Internet.

### 22.83 TFTP: Firmware incorrecto por versión mal nombrada.

**Señal inicial:** Firmware incorrecto por versión mal nombrada.
**Lo primero que separaría:** configuración y disponibilidad del protocolo TFTP, salud del transporte y permisos del actor.
**Dónde miraría:** Comparar hash de firmware entregado con valor oficial fuera de banda.
**Qué dato adicional pediría:** Cada bloque requiere confirmación.
**Control que ayuda a evitarlo:** Restringir por VLAN y ventana operativa.

### 22.84 TFTP: Servidor expuesto permite descarga de configuraciones.

**Señal inicial:** Servidor expuesto permite descarga de configuraciones.
**Lo primero que separaría:** configuración y disponibilidad del protocolo TFTP, salud del transporte y permisos del actor.
**Dónde miraría:** Capturar RRQ/WRQ de prueba en red aislada.
**Qué dato adicional pediría:** No ofrece cuentas ni confidencialidad.
**Control que ayuda a evitarlo:** Verificar firma/hash de imágenes antes de instalar.

### 22.85 NDP/RA: Router Advertisement falso altera gateway en segmento.

**Señal inicial:** Router Advertisement falso altera gateway en segmento.
**Lo primero que separaría:** configuración y disponibilidad del protocolo NDP/RA, salud del transporte y permisos del actor.
**Dónde miraría:** `ip -6 addr`, `ip -6 route` y `ip -6 neigh` en Linux.
**Qué dato adicional pediría:** RA puede anunciar prefijos y parámetros.
**Control que ayuda a evitarlo:** Controlar quién puede enviar RA en accesos.

### 22.86 NDP/RA: Host IPv6 obtiene ruta pero no DNS esperado.

**Señal inicial:** Host IPv6 obtiene ruta pero no DNS esperado.
**Lo primero que separaría:** configuración y disponibilidad del protocolo NDP/RA, salud del transporte y permisos del actor.
**Dónde miraría:** Revisar anuncios RA desde routers autorizados.
**Qué dato adicional pediría:** RS solicita anuncios en lugar de esperar intervalos.
**Control que ayuda a evitarlo:** Mantener inventario IPv6 real, incluso si se prioriza IPv4.

### 22.87 NDP/RA: Reglas bloquean ICMPv6 Neighbor Solicitation.

**Señal inicial:** Reglas bloquean ICMPv6 Neighbor Solicitation.
**Lo primero que separaría:** configuración y disponibilidad del protocolo NDP/RA, salud del transporte y permisos del actor.
**Dónde miraría:** Verificar RA Guard en switches cuando corresponda.
**Qué dato adicional pediría:** NS/NA reemplazan resolución ARP.
**Control que ayuda a evitarlo:** No asumir que apagar DHCPv6 desactiva IPv6.

# 23. Implementaciones comentadas de servicios y codificación segura

## 23.1 DNS corporativo dividido

**Contexto:** Zona pública `example.com` y zona interna `corp.example.com`.
**Diseño operativo:** Un resolver interno permite consultar registros internos solo desde la VPN; el público no publica hosts administrativos.
**Verificación en entorno de prueba:** El administrador valida que `corp.example.com` responda desde VPN y no exponga direcciones privadas desde una red pública.
**Error que evitaría:** Evitar split-horizon accidental que genere resultados inconsistentes en aplicaciones híbridas.


## 23.2 DHCP por VLAN

**Contexto:** VLAN 10 usuarios, VLAN 20 impresoras, VLAN 30 IoT.
**Diseño operativo:** Cada ámbito tiene gateway, reservas y DNS adecuados; el relay apunta a DHCP aprobado.
**Verificación en entorno de prueba:** Una prueba en cada VLAN registra OFFER/ACK, lease, ruta y nombres; se comprueba snooping.
**Error que evitaría:** Evitar que un dispositivo doméstico con DHCP activo entregue configuración en VLAN corporativa.


## 23.3 NTP y dominio Windows

**Contexto:** Controladores de dominio y estaciones necesitan hora coherente.
**Diseño operativo:** Definir jerarquía de fuentes, monitoreo de offset y ruta de actualización de servidores de tiempo.
**Verificación en entorno de prueba:** Comparar `w32tm /query /status` o chrony con logs de autenticación.
**Error que evitaría:** No corregir horas de manera indiscriminada durante una investigación forense.


## 23.4 SSH con bastión

**Contexto:** Solo el bastión puede acceder a SSH en servidores productivos.
**Diseño operativo:** Definir grupo de administradores, MFA en bastión, claves individuales y auditoría de sesiones.
**Verificación en entorno de prueba:** El equipo de usuario no conecta directo; bastión sí; logs registran actor.
**Error que evitaría:** No compartir una misma clave privada entre todos los operadores.


## 23.5 SFTP de proveedor

**Contexto:** Proveedor sube reportes una vez por día.
**Diseño operativo:** Cuenta SFTP-only, directorio chroot, permisos de escritura mínima y cuarentena de archivos.
**Verificación en entorno de prueba:** La subida de prueba termina con hash coincidente y archivo escaneado antes del consumo.
**Error que evitaría:** No dar shell completo solo para transferir un CSV.


## 23.6 FTP pasivo detrás de NAT

**Contexto:** Un sistema heredado exige FTP y se ubica detrás de firewall.
**Diseño operativo:** Definir rango de puertos pasivos explícito y dirección externa coherente en respuesta PASV/EPSV.
**Verificación en entorno de prueba:** Un LIST y un RETR pequeños completan tanto desde adentro como desde origen autorizado.
**Error que evitaría:** No abrir un rango indiscriminado de puertos altos por comodidad.


## 23.7 FTPS con protección de datos

**Contexto:** Proveedor exige FTPS explícito.
**Diseño operativo:** Certificado válido, AUTH TLS obligatorio y PROT P sobre transferencia; puertos pasivos restringidos.
**Verificación en entorno de prueba:** Captura muestra handshake TLS y ausencia de datos en claro de contenido.
**Error que evitaría:** No confundir TLS en control con cifrado efectivo de datos.


## 23.8 SNMPv3 para switches

**Contexto:** NOC consulta estado de puertos y temperatura.
**Diseño operativo:** Usuario SNMPv3 authPriv de solo lectura, ACL a colector y MIBs inventariadas.
**Verificación en entorno de prueba:** Consultas a OID aprobados funcionan; SET no autorizado se rechaza.
**Error que evitaría:** No publicar comunidades v2c como reemplazo improvisado.


## 23.9 Syslog con TLS

**Contexto:** Firewalls envían eventos de seguridad a SIEM.
**Diseño operativo:** Collector redundante, TLS con identidades válidas, colas y monitoreo de entrega.
**Verificación en entorno de prueba:** Evento benigno de prueba aparece con hora original y hora de ingesta.
**Error que evitaría:** No considerar la ausencia de logs evidencia de ausencia de incidentes.


## 23.10 HTTP y autorización de objetos

**Contexto:** API consulta pedidos mediante `/orders/{id}`.
**Diseño operativo:** Usuario autenticado y validación ownership por registro; claves y scopes limitados.
**Verificación en entorno de prueba:** Dos cuentas de prueba: A ve pedido A y B no puede leerlo.
**Error que evitaría:** No autorizar por simple presencia del token.


## 23.11 SMTP de aplicación

**Contexto:** Servicio emite notificaciones transaccionales.
**Diseño operativo:** Puerto de submission autenticado, TLS, límites de tasa, cola con reintentos y dominio autenticado.
**Verificación en entorno de prueba:** Verificar código de aceptación local, salida del MTA y entrega a buzón de prueba.
**Error que evitaría:** No exponer open relay ni guardar secretos en logs.


## 23.12 IMAP con múltiples dispositivos

**Contexto:** La misma cuenta revisa mensajes desde celular y escritorio.
**Diseño operativo:** IMAPS, OAuth/MFA cuando esté disponible, retención y auditoría de sesiones.
**Verificación en entorno de prueba:** Flags y carpetas se sincronizan entre clientes de prueba.
**Error que evitaría:** No explicar falta de mensajes con SMTP si el problema es política POP3 heredada.


## 23.13 Correo MIME seguro

**Contexto:** Gateway recibe PDF y contenido HTML con imágenes remotas.
**Diseño operativo:** Parser robusto, límite de anidamiento, validación de adjuntos y políticas de links.
**Verificación en entorno de prueba:** Mensaje sintético multipart se interpreta correctamente y adjunto falso es rechazado.
**Error que evitaría:** No confiar en nombres ni Content-Type declarados por remitente.


## 23.14 OSPF entre edificios

**Contexto:** Tres sedes internas comparten rutas.
**Diseño operativo:** Áreas, costos, vecinos autenticados y rutas permitidas documentadas.
**Verificación en entorno de prueba:** Corte simulado de enlace produce convergencia dentro de tolerancia esperada.
**Error que evitaría:** No redistribuir rutas estáticas de forma indiscriminada.


## 23.15 BGP y prefijos autorizados

**Contexto:** Organización anuncia prefijos propios mediante ISP.
**Diseño operativo:** ROAs correctos, filtros de prefijos y máximo de rutas, monitoreo externo.
**Verificación en entorno de prueba:** Prueba de configuración revisa rutas anunciadas y prefijos recibidos antes del cambio.
**Error que evitaría:** No atribuir todo desvío de ruta a secuestro malicioso.


## 23.16 TCP y health check

**Contexto:** Balanceador monitorea aplicación web.
**Diseño operativo:** Definir salud de aplicación HTTP, no solo socket TCP abierto.
**Verificación en entorno de prueba:** El health check falla cuando backend devuelve error de negocio crítico.
**Error que evitaría:** No concluir que API está bien únicamente por SYN-ACK.


## 23.17 IPv6 RA Guard

**Contexto:** Red de usuarios tiene IPv6 habilitado y routers autorizados.
**Diseño operativo:** Configurar RA Guard en puertos de acceso y permitir ICMPv6 necesario.
**Verificación en entorno de prueba:** Host recibe RA del router legítimo; un RA de laboratorio no autorizado se descarta.
**Error que evitaría:** No bloquear indiscriminadamente ICMPv6.


## 23.18 RADIUS y 802.1X

**Contexto:** Switch de acceso autentica estaciones corporativas.
**Diseño operativo:** Certificados validados, políticas por identidad, VLAN y accounting.
**Verificación en entorno de prueba:** Estación administrada recibe VLAN autorizada y la desconocida queda aislada.
**Error que evitaría:** No asociar MAC aleatoria con identidad segura por sí sola.


## 23.19 TFTP en mantenimiento

**Contexto:** Un equipo requiere transferencia legacy durante arranque.
**Diseño operativo:** Servicio en VLAN aislada por ventana temporal, archivos firmados y logs de transferencias.
**Verificación en entorno de prueba:** Firmware de prueba coincide en firma antes de aplicarse.
**Error que evitaría:** No instalar imágenes solo porque TFTP completó transferencia.


## 23.20 Control de versiones de API

**Contexto:** Clientes actualizan recursos en paralelo.
**Diseño operativo:** Guardar versión del recurso y exigir If-Match para operaciones sensibles.
**Verificación en entorno de prueba:** La actualización con ETag viejo devuelve precondición fallida.
**Error que evitaría:** No resolver conflictos de escritura ocultándolos al usuario.


## 23.21 Stored procedure de pedidos

**Contexto:** Backend escribe una orden con varias líneas y descuentos.
**Diseño operativo:** Parámetros tipados, permisos EXECUTE limitados, transacción y constraints de inventario.
**Verificación en entorno de prueba:** Dato inválido no produce escritura parcial ni ejecución de SQL arbitrario.
**Error que evitaría:** No concatenar SQL dinámico dentro de procedimiento.


## 23.22 SDK de terceros

**Contexto:** Aplicación integra SDK de almacenamiento cloud.
**Diseño operativo:** Dependencias fijadas y actualizadas, credenciales de alcance mínimo y revisión de permisos.
**Verificación en entorno de prueba:** Las pruebas detectan token vencido, timeout y operación prohibida.
**Error que evitaría:** No tratar código de proveedor como automáticamente seguro.


## 23.23 Ofuscación de frontend

**Contexto:** Equipo quiere dificultar copia del código JavaScript.
**Diseño operativo:** Minificación/ofuscación opcional junto con controles backend de autorización y secretos.
**Verificación en entorno de prueba:** Inspección del bundle no contiene claves privadas ni tokens persistentes.
**Error que evitaría:** No presentar la ofuscación como barrera de confidencialidad.


## 23.24 Camuflaje de backend

**Contexto:** Administración decide cambiar ruta de un panel de operaciones.
**Diseño operativo:** Ruta nueva debe coexistir con MFA, segmentación y auditoría.
**Verificación en entorno de prueba:** Un usuario sin rol obtiene denegación también al conocer la URL exacta.
**Error que evitaría:** No usar un nombre oculto como único control de seguridad.


## 23.25 Respaldo y hash

**Contexto:** Servicio mantiene archivos que deben recuperarse en 24 h.
**Diseño operativo:** Backup cifrado, política de versiones, manifiesto firmado y restauración periódica.
**Verificación en entorno de prueba:** Un archivo restaurado coincide en contenido y la aplicación arranca correctamente.
**Error que evitaría:** No asumir que backup exitoso en consola equivale a recuperación utilizable.


## 23.26 Integridad de base por constraints

**Contexto:** Sistema de inventario vincula órdenes y productos.
**Diseño operativo:** FOREIGN KEY, UNIQUE, CHECK, restricciones NOT NULL y transacciones probadas.
**Verificación en entorno de prueba:** Insertar pedido con producto inexistente provoca rollback consistente.
**Error que evitaría:** No descansar solo en validación del formulario.


## 23.27 HMAC de integraciones

**Contexto:** Proveedor llama webhook firmado de notificaciones.
**Diseño operativo:** Validar HMAC sobre payload bruto, identidad, timestamp y protección anti replay.
**Verificación en entorno de prueba:** Payload modificado, repetido o fuera de ventana se rechaza.
**Error que evitaría:** No confundir HMAC con hash sin clave.


## 23.28 Respuesta a caída de DNS

**Contexto:** Resolver corporativo deja de responder.
**Diseño operativo:** Failover probado, monitoreo y límites de caché; DNS TCP/UDP permitido según política.
**Verificación en entorno de prueba:** La recuperación mantiene consultas internas sin exponerlas al exterior.
**Error que evitaría:** No cambiar a DNS público para resolver nombres internos indiscriminadamente.


## 23.29 Escaneo de puertos desde red interna

**Contexto:** IDS alerta barrido limitado a segmento de inventario.
**Diseño operativo:** Correlacionar origen, usuario, ticket, ventana y resultados contra baseline.
**Verificación en entorno de prueba:** Se confirma que la herramienta de gestión estaba autorizada para ese rango.
**Error que evitaría:** No eliminar toda alerta de escaneo por existir un escáner corporativo.


## 23.30 Integridad en subida de archivos

**Contexto:** API recibe un documento de un tercero.
**Diseño operativo:** Límite, validación de tipo, hash al ingreso, almacenamiento inmutable y antivirus/sandbox.
**Verificación en entorno de prueba:** El documento descargado conserva SHA-256 y metadatos de auditoría.
**Error que evitaría:** No afirmar que hash correcto implica que el contenido sea benigno.



# 24. Atlas de campos de diagnóstico por protocolo


### 24.1 DHCP: campos, registros y puntos de control
En DHCP, el tipo de prueba depende de la implementación: El cliente obtiene dirección, máscara, gateway, DNS y duración de concesión sin configurarlos manualmente. En IPv6, DHCPv6 y SLAAC cumplen funciones parcialmente distintas.
Los siguientes campos son **nombres conceptuales** utilizados en protocolos, capturas o logs. No todos aparecen con esta grafía en todos los productos: las herramientas pueden llamarlos de otra forma.
| Campo o concepto | Qué representa | Cómo usarlo al investigar |
| --- | --- | --- |
| `xid` | ID de transacción que correlaciona DORA | Comparar su valor con el flujo y la configuración aprobada de DHCP. |
| `yiaddr` | Dirección ofrecida/concedida | Comparar su valor con el flujo y la configuración aprobada de DHCP. |
| `chaddr` | Identidad hardware asociada al cliente según formato | Comparar su valor con el flujo y la configuración aprobada de DHCP. |
| `option 3` | Gateway suministrado | Comparar su valor con el flujo y la configuración aprobada de DHCP. |
| `option 6` | Servidores DNS | Comparar su valor con el flujo y la configuración aprobada de DHCP. |
| `option 51` | Tiempo de concesión | Comparar su valor con el flujo y la configuración aprobada de DHCP. |
| `option 54` | Identificador de servidor DHCP | Comparar su valor con el flujo y la configuración aprobada de DHCP. |

**Lectura guiada:**
1. **xid:** ID de transacción que correlaciona DORA.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `yiaddr` puede evitar atribuciones precipitadas.
2. **yiaddr:** Dirección ofrecida/concedida.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `chaddr` puede evitar atribuciones precipitadas.
3. **chaddr:** Identidad hardware asociada al cliente según formato.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `option 3` puede evitar atribuciones precipitadas.
4. **option 3:** Gateway suministrado.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `option 6` puede evitar atribuciones precipitadas.
5. **option 6:** Servidores DNS.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `option 51` puede evitar atribuciones precipitadas.
6. **option 51:** Tiempo de concesión.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `option 54` puede evitar atribuciones precipitadas.
7. **option 54:** Identificador de servidor DHCP.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `xid` puede evitar atribuciones precipitadas.

**Preguntas técnicas que cambian la interpretación:**
- Si aparece «Servidor DHCP falso en puerto de acceso: gateway y DNS inesperados.», ¿el campo `yiaddr` permitiría localizar el punto donde empezó?
- Si la configuración coincide con lo esperado, ¿qué otro elemento de servidor de direcciones, relay y cliente podría explicar el mismo síntoma?
- Si aparece «Pool agotado: clientes con direcciones APIPA o sin ruta.», ¿el campo `chaddr` permitiría localizar el punto donde empezó?
- Si la configuración coincide con lo esperado, ¿qué otro elemento de servidor de direcciones, relay y cliente podría explicar el mismo síntoma?
- Si aparece «Relay omitido: cliente y servidor en VLAN diferentes no se encuentran.», ¿el campo `option 3` permitiría localizar el punto donde empezó?
- Si la configuración coincide con lo esperado, ¿qué otro elemento de servidor de direcciones, relay y cliente podría explicar el mismo síntoma?

**Decisiones de operación aplicables:**
- No habilitar otro DHCP en la misma VLAN sin coordinación.
- Reservas, exclusiones y tiempos de lease deben estar documentados.
- DHCP snooping protege frente a respuestas de servidores no confiables, no corrige DNS comprometido.

**Comprobación práctica sin actividad intrusiva:**
- `ipconfig /all` (Windows): dirección, DHCP server y lease.
- `nmcli device show` o `networkctl status` (Linux, según gestor): configuración efectiva.
- `tcpdump -ni <interfaz> "udp port 67 or udp port 68"` en entorno autorizado.
- Verificar configuración de DHCP snooping por VLAN y puertos confiables.

**Lectura del caso contextual:** Una notebook recibe `192.0.2.48/24`, gateway `192.0.2.1`, DNS `192.0.2.53`; si obtiene `192.0.2.254` como gateway, comparo OFFER y la configuración aprobada antes de atribuir un incidente.
**Nota de alcance:** los campos de una captura pueden demostrar que un mensaje circuló, pero no que un usuario tuvo permiso, que el contenido fue seguro o que se completó toda la operación de negocio.


### 24.2 DNS: campos, registros y puntos de control
En DNS, el tipo de prueba depende de la implementación: Convierte nombres en RR como A, AAAA, MX, TXT, NS, CNAME o SRV; también permite delegar zonas. No asigna direcciones a los equipos, y DNSSEC autentica datos DNS sin cifrar la consulta.
Los siguientes campos son **nombres conceptuales** utilizados en protocolos, capturas o logs. No todos aparecen con esta grafía en todos los productos: las herramientas pueden llamarlos de otra forma.
| Campo o concepto | Qué representa | Cómo usarlo al investigar |
| --- | --- | --- |
| `qname` | Nombre consultado | Comparar su valor con el flujo y la configuración aprobada de DNS. |
| `qtype` | Tipo A/AAAA/MX/TXT/SRV | Comparar su valor con el flujo y la configuración aprobada de DNS. |
| `rcode` | Resultado NOERROR/NXDOMAIN/SERVFAIL | Comparar su valor con el flujo y la configuración aprobada de DNS. |
| `answer` | Registros devueltos | Comparar su valor con el flujo y la configuración aprobada de DNS. |
| `TTL` | Caché en segundos | Comparar su valor con el flujo y la configuración aprobada de DNS. |
| `resolver` | Servidor que contesta | Comparar su valor con el flujo y la configuración aprobada de DNS. |
| `flags` | RA, AD, TC y otras banderas según caso | Comparar su valor con el flujo y la configuración aprobada de DNS. |

**Lectura guiada:**
1. **qname:** Nombre consultado.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `qtype` puede evitar atribuciones precipitadas.
2. **qtype:** Tipo A/AAAA/MX/TXT/SRV.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `rcode` puede evitar atribuciones precipitadas.
3. **rcode:** Resultado NOERROR/NXDOMAIN/SERVFAIL.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `answer` puede evitar atribuciones precipitadas.
4. **answer:** Registros devueltos.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `TTL` puede evitar atribuciones precipitadas.
5. **TTL:** Caché en segundos.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `resolver` puede evitar atribuciones precipitadas.
6. **resolver:** Servidor que contesta.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `flags` puede evitar atribuciones precipitadas.
7. **flags:** RA, AD, TC y otras banderas según caso.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `qname` puede evitar atribuciones precipitadas.

**Preguntas técnicas que cambian la interpretación:**
- Si aparece «Split-horizon: nombre interno resuelve distinto fuera de la VPN.», ¿el campo `qtype` permitiría localizar el punto donde empezó?
- Si la configuración coincide con lo esperado, ¿qué otro elemento de resolver recursivo, autoridad, stub, caché podría explicar el mismo síntoma?
- Si aparece «Registro obsoleto: el TTL prolonga la dirección antigua.», ¿el campo `rcode` permitiría localizar el punto donde empezó?
- Si la configuración coincide con lo esperado, ¿qué otro elemento de resolver recursivo, autoridad, stub, caché podría explicar el mismo síntoma?
- Si aparece «DNS tunneling sospechado: analizar frecuencia, longitud, entropía y contexto antes de concluir.», ¿el campo `answer` permitiría localizar el punto donde empezó?
- Si la configuración coincide con lo esperado, ¿qué otro elemento de resolver recursivo, autoridad, stub, caché podría explicar el mismo síntoma?

**Decisiones de operación aplicables:**
- No publicar registros internos innecesarios en zonas públicas.
- Mantener delegación, registros y permisos DNS bajo control de cambios.
- Registrar consultas con límites de privacidad y retención documentada.

**Comprobación práctica sin actividad intrusiva:**
- `dig A example.com` consulta un tipo concreto.
- `dig +trace example.com` muestra delegaciones y no reemplaza el resultado del resolver corporativo.
- `resolvectl status` identifica DNS configurado si systemd-resolved está presente.
- `Resolve-DnsName example.com -Type MX` en Windows.

**Lectura del caso contextual:** La aplicación no abre porque `intranet.example.com` responde NXDOMAIN: compruebo zona interna, servidor consultado y conexión VPN; no asumo que el servidor web está caído.
**Nota de alcance:** los campos de una captura pueden demostrar que un mensaje circuló, pero no que un usuario tuvo permiso, que el contenido fue seguro o que se completó toda la operación de negocio.


### 24.3 ICMP: campos, registros y puntos de control
En ICMP, el tipo de prueba depende de la implementación: Transporta mensajes de control, diagnósticos y errores de entrega. Echo Request/Reply es solo una familia de mensajes; IPv6 depende de ICMPv6 para funciones fundamentales.
Los siguientes campos son **nombres conceptuales** utilizados en protocolos, capturas o logs. No todos aparecen con esta grafía en todos los productos: las herramientas pueden llamarlos de otra forma.
| Campo o concepto | Qué representa | Cómo usarlo al investigar |
| --- | --- | --- |
| `type` | Tipo Echo/Unreachable/Time Exceeded | Comparar su valor con el flujo y la configuración aprobada de ICMP. |
| `code` | Subtipo del mensaje | Comparar su valor con el flujo y la configuración aprobada de ICMP. |
| `id` | ID de eco cuando existe | Comparar su valor con el flujo y la configuración aprobada de ICMP. |
| `sequence` | Secuencia cuando existe | Comparar su valor con el flujo y la configuración aprobada de ICMP. |
| `TTL/hop limit` | Límite de saltos | Comparar su valor con el flujo y la configuración aprobada de ICMP. |
| `quoted header` | Cabecera del paquete que causó error | Comparar su valor con el flujo y la configuración aprobada de ICMP. |
| `RTT` | Tiempo medido por herramienta | Comparar su valor con el flujo y la configuración aprobada de ICMP. |

**Lectura guiada:**
1. **type:** Tipo Echo/Unreachable/Time Exceeded.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `code` puede evitar atribuciones precipitadas.
2. **code:** Subtipo del mensaje.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `id` puede evitar atribuciones precipitadas.
3. **id:** ID de eco cuando existe.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `sequence` puede evitar atribuciones precipitadas.
4. **sequence:** Secuencia cuando existe.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `TTL/hop limit` puede evitar atribuciones precipitadas.
5. **TTL/hop limit:** Límite de saltos.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `quoted header` puede evitar atribuciones precipitadas.
6. **quoted header:** Cabecera del paquete que causó error.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `RTT` puede evitar atribuciones precipitadas.
7. **RTT:** Tiempo medido por herramienta.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `type` puede evitar atribuciones precipitadas.

**Preguntas técnicas que cambian la interpretación:**
- Si aparece «Ping bloqueado pero HTTPS funciona: política legítima posible.», ¿el campo `code` permitiría localizar el punto donde empezó?
- Si la configuración coincide con lo esperado, ¿qué otro elemento de equipo origen, routers, destino podría explicar el mismo síntoma?
- Si aparece «PMTU black hole: conexiones pequeñas funcionan, grandes fallan.», ¿el campo `id` permitiría localizar el punto donde empezó?
- Si la configuración coincide con lo esperado, ¿qué otro elemento de equipo origen, routers, destino podría explicar el mismo síntoma?
- Si aparece «ICMPv6 filtrado de forma excesiva: falla descubrimiento de vecinos o IPv6.», ¿el campo `sequence` permitiría localizar el punto donde empezó?
- Si la configuración coincide con lo esperado, ¿qué otro elemento de equipo origen, routers, destino podría explicar el mismo síntoma?

**Decisiones de operación aplicables:**
- Limitar abusos y tasas sin bloquear todo el tráfico ICMP esencial.
- No confundir ausencia de respuesta ICMP con host apagado.
- Tratar tipo, código y contexto de ruta como evidencia.

**Comprobación práctica sin actividad intrusiva:**
- `ping -c 4 192.0.2.1` en Linux o `ping -n 4 192.0.2.1` en Windows.
- `traceroute example.com` o `tracert example.com`: la ruta puede variar por balanceo.
- `tracepath example.com` estima PMTU donde esté instalado.
- Capturar `icmp or icmp6` para verificar tipo/código, no solo contar paquetes.

**Lectura del caso contextual:** Un host responde por TCP 443 pero no a ping. El incidente no es una caída confirmada: verifico HTTP/TLS y regla de firewall que puede bloquear Echo.
**Nota de alcance:** los campos de una captura pueden demostrar que un mensaje circuló, pero no que un usuario tuvo permiso, que el contenido fue seguro o que se completó toda la operación de negocio.


### 24.4 RIP: campos, registros y puntos de control
En RIP, el tipo de prueba depende de la implementación: Intercambia rutas mediante una métrica de saltos. Es simple, pero converge lentamente y limita el alcance: 16 saltos equivale a destino inalcanzable.
Los siguientes campos son **nombres conceptuales** utilizados en protocolos, capturas o logs. No todos aparecen con esta grafía en todos los productos: las herramientas pueden llamarlos de otra forma.
| Campo o concepto | Qué representa | Cómo usarlo al investigar |
| --- | --- | --- |
| `command` | Request/Response | Comparar su valor con el flujo y la configuración aprobada de RIP. |
| `version` | RIP v1/v2 o RIPng | Comparar su valor con el flujo y la configuración aprobada de RIP. |
| `address family` | Familia de destino | Comparar su valor con el flujo y la configuración aprobada de RIP. |
| `route tag` | Información de ruta | Comparar su valor con el flujo y la configuración aprobada de RIP. |
| `metric` | Saltos hacia prefijo | Comparar su valor con el flujo y la configuración aprobada de RIP. |
| `next hop` | Siguiente salto anunciado | Comparar su valor con el flujo y la configuración aprobada de RIP. |
| `mask` | Longitud/máscara anunciada | Comparar su valor con el flujo y la configuración aprobada de RIP. |

**Lectura guiada:**
1. **command:** Request/Response.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `version` puede evitar atribuciones precipitadas.
2. **version:** RIP v1/v2 o RIPng.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `address family` puede evitar atribuciones precipitadas.
3. **address family:** Familia de destino.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `route tag` puede evitar atribuciones precipitadas.
4. **route tag:** Información de ruta.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `metric` puede evitar atribuciones precipitadas.
5. **metric:** Saltos hacia prefijo.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `next hop` puede evitar atribuciones precipitadas.
6. **next hop:** Siguiente salto anunciado.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `mask` puede evitar atribuciones precipitadas.
7. **mask:** Longitud/máscara anunciada.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `command` puede evitar atribuciones precipitadas.

**Preguntas técnicas que cambian la interpretación:**
- Si aparece «Métrica de 16: ruta inválida.», ¿el campo `version` permitiría localizar el punto donde empezó?
- Si la configuración coincide con lo esperado, ¿qué otro elemento de routers vecinos; vectores de distancia podría explicar el mismo síntoma?
- Si aparece «Actualizaciones desde vecino no previsto: riesgo de desvío.», ¿el campo `address family` permitiría localizar el punto donde empezó?
- Si la configuración coincide con lo esperado, ¿qué otro elemento de routers vecinos; vectores de distancia podría explicar el mismo síntoma?
- Si aparece «Convergencia lenta después de corte de enlace.», ¿el campo `route tag` permitiría localizar el punto donde empezó?
- Si la configuración coincide con lo esperado, ¿qué otro elemento de routers vecinos; vectores de distancia podría explicar el mismo síntoma?

**Decisiones de operación aplicables:**
- Restringir anuncios a vecinos previstos y autenticar cuando aplique.
- Preferir OSPF/IS-IS en diseños que exijan mayor escalabilidad.
- No usar RIP como solución automática ante toda necesidad de routing.

**Comprobación práctica sin actividad intrusiva:**
- Consultar `show ip route rip` en router autorizado.
- Verificar interfaces anunciadas y redes permitidas.
- Corroborar que el siguiente salto coincida con topología esperada.
- Revisar temporizadores y rutas fluctuantes mediante logs del router.

**Lectura del caso contextual:** Entre dos routers de laboratorio una ruta toma 3 saltos; al fallar un enlace llega a 16. La tabla revela retiro de la ruta, no necesariamente un ataque.
**Nota de alcance:** los campos de una captura pueden demostrar que un mensaje circuló, pero no que un usuario tuvo permiso, que el contenido fue seguro o que se completó toda la operación de negocio.


### 24.5 NTP: campos, registros y puntos de control
En NTP, el tipo de prueba depende de la implementación: Ajusta y estima el desfase del reloj con referencias de tiempo. Es fundamental para logs, Kerberos, certificados y secuencias forenses; no garantiza por sí solo que un evento sea auténtico.
Los siguientes campos son **nombres conceptuales** utilizados en protocolos, capturas o logs. No todos aparecen con esta grafía en todos los productos: las herramientas pueden llamarlos de otra forma.
| Campo o concepto | Qué representa | Cómo usarlo al investigar |
| --- | --- | --- |
| `origin timestamp` | Marca de salida del cliente | Comparar su valor con el flujo y la configuración aprobada de NTP. |
| `receive timestamp` | Recepción en servidor | Comparar su valor con el flujo y la configuración aprobada de NTP. |
| `transmit timestamp` | Salida del servidor | Comparar su valor con el flujo y la configuración aprobada de NTP. |
| `reference timestamp` | Referencia de reloj del servidor | Comparar su valor con el flujo y la configuración aprobada de NTP. |
| `stratum` | Distancia lógica a referencia | Comparar su valor con el flujo y la configuración aprobada de NTP. |
| `offset` | Diferencia estimada de reloj | Comparar su valor con el flujo y la configuración aprobada de NTP. |
| `root dispersion` | Incertidumbre acumulada | Comparar su valor con el flujo y la configuración aprobada de NTP. |

**Lectura guiada:**
1. **origin timestamp:** Marca de salida del cliente.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `receive timestamp` puede evitar atribuciones precipitadas.
2. **receive timestamp:** Recepción en servidor.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `transmit timestamp` puede evitar atribuciones precipitadas.
3. **transmit timestamp:** Salida del servidor.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `reference timestamp` puede evitar atribuciones precipitadas.
4. **reference timestamp:** Referencia de reloj del servidor.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `stratum` puede evitar atribuciones precipitadas.
5. **stratum:** Distancia lógica a referencia.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `offset` puede evitar atribuciones precipitadas.
6. **offset:** Diferencia estimada de reloj.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `root dispersion` puede evitar atribuciones precipitadas.
7. **root dispersion:** Incertidumbre acumulada.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `origin timestamp` puede evitar atribuciones precipitadas.

**Preguntas técnicas que cambian la interpretación:**
- Si aparece «Servidor de tiempo incorrecto: divergencia en registros.», ¿el campo `receive timestamp` permitiría localizar el punto donde empezó?
- Si la configuración coincide con lo esperado, ¿qué otro elemento de cliente, servidor, fuentes de tiempo podría explicar el mismo síntoma?
- Si aparece «Máquinas virtuales con fuentes de tiempo en conflicto.», ¿el campo `transmit timestamp` permitiría localizar el punto donde empezó?
- Si la configuración coincide con lo esperado, ¿qué otro elemento de cliente, servidor, fuentes de tiempo podría explicar el mismo síntoma?
- Si aparece «Desfase en DC: problemas Kerberos por tolerancias temporales.», ¿el campo `reference timestamp` permitiría localizar el punto donde empezó?
- Si la configuración coincide con lo esperado, ¿qué otro elemento de cliente, servidor, fuentes de tiempo podría explicar el mismo síntoma?

**Decisiones de operación aplicables:**
- Mantener jerarquía de tiempo autorizada y monitorear offset.
- Restringir servidores de NTP expuestos para evitar abuso.
- Guardar timestamps originales además de su versión normalizada a UTC.

**Comprobación práctica sin actividad intrusiva:**
- `timedatectl status` muestra sincronización en sistemas compatibles.
- `chronyc tracking` y `chronyc sources -v` si se usa chrony.
- `w32tm /query /status` en Windows.
- Comparar hora local, UTC, offset y origen de sincronización antes de correlacionar.

**Lectura del caso contextual:** Dos logs se contradicen por cinco minutos; al revisar NTP se confirma que uno tiene offset +300 s. Reconstruyo la línea temporal sin alterar el registro original.
**Nota de alcance:** los campos de una captura pueden demostrar que un mensaje circuló, pero no que un usuario tuvo permiso, que el contenido fue seguro o que se completó toda la operación de negocio.


### 24.6 Telnet: campos, registros y puntos de control
En Telnet, el tipo de prueba depende de la implementación: Ofrece una sesión de texto remota sin cifrado de contenido ni credenciales. Puede resultar útil para entender protocolos históricos, pero no debe usarse para administración sobre redes no confiables.
Los siguientes campos son **nombres conceptuales** utilizados en protocolos, capturas o logs. No todos aparecen con esta grafía en todos los productos: las herramientas pueden llamarlos de otra forma.
| Campo o concepto | Qué representa | Cómo usarlo al investigar |
| --- | --- | --- |
| `TCP state` | Estado de conexión | Comparar su valor con el flujo y la configuración aprobada de Telnet. |
| `IAC` | Negociación de opciones Telnet | Comparar su valor con el flujo y la configuración aprobada de Telnet. |
| `WILL/WONT` | Opciones que ofrece/rechaza extremo | Comparar su valor con el flujo y la configuración aprobada de Telnet. |
| `DO/DONT` | Opciones solicitadas/denegadas | Comparar su valor con el flujo y la configuración aprobada de Telnet. |
| `terminal type` | Tipo de terminal negociado | Comparar su valor con el flujo y la configuración aprobada de Telnet. |
| `login` | Autenticación de servicio | Comparar su valor con el flujo y la configuración aprobada de Telnet. |
| `cleartext` | Contenido sin protección criptográfica | Comparar su valor con el flujo y la configuración aprobada de Telnet. |

**Lectura guiada:**
1. **TCP state:** Estado de conexión.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `IAC` puede evitar atribuciones precipitadas.
2. **IAC:** Negociación de opciones Telnet.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `WILL/WONT` puede evitar atribuciones precipitadas.
3. **WILL/WONT:** Opciones que ofrece/rechaza extremo.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `DO/DONT` puede evitar atribuciones precipitadas.
4. **DO/DONT:** Opciones solicitadas/denegadas.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `terminal type` puede evitar atribuciones precipitadas.
5. **terminal type:** Tipo de terminal negociado.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `login` puede evitar atribuciones precipitadas.
6. **login:** Autenticación de servicio.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `cleartext` puede evitar atribuciones precipitadas.
7. **cleartext:** Contenido sin protección criptográfica.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `TCP state` puede evitar atribuciones precipitadas.

**Preguntas técnicas que cambian la interpretación:**
- Si aparece «Credenciales capturables en red local comprometida.», ¿el campo `IAC` permitiría localizar el punto donde empezó?
- Si la configuración coincide con lo esperado, ¿qué otro elemento de cliente terminal y servidor podría explicar el mismo síntoma?
- Si aparece «Equipos antiguos que no soportan SSH.», ¿el campo `WILL/WONT` permitiría localizar el punto donde empezó?
- Si la configuración coincide con lo esperado, ¿qué otro elemento de cliente terminal y servidor podría explicar el mismo síntoma?
- Si aparece «Cambios sin plan de migración pueden interrumpir mantenimiento.», ¿el campo `DO/DONT` permitiría localizar el punto donde empezó?
- Si la configuración coincide con lo esperado, ¿qué otro elemento de cliente terminal y servidor podría explicar el mismo síntoma?

**Decisiones de operación aplicables:**
- Deshabilitar por defecto y sustituir por SSH o consola fuera de banda segura.
- Si un equipo heredado depende de Telnet, aislar red y controlar acceso mediante salto autorizado.
- Nunca afirmar que Telnet es seguro por estar en VLAN privada.

**Comprobación práctica sin actividad intrusiva:**
- Comprobar inventario y puertos heredados mediante configuración autorizada.
- Identificar si existe dependencia industrial o equipos antiguos antes de deshabilitarlo.
- Probar acceso alternativo SSH con control de claves.
- Registrar plan de retiro de credenciales y sesiones Telnet.

**Lectura del caso contextual:** Un switch antiguo presenta Telnet activo. La respuesta defensiva es registrar dependencia, segmentar y planificar sustitución; no usarlo como canal habitual de administración.
**Nota de alcance:** los campos de una captura pueden demostrar que un mensaje circuló, pero no que un usuario tuvo permiso, que el contenido fue seguro o que se completó toda la operación de negocio.


### 24.7 SSH: campos, registros y puntos de control
En SSH, el tipo de prueba depende de la implementación: Proporciona transporte cifrado, autenticación de host y usuario y canales multiplexados para shell, port forwarding y transferencia. La huella de clave del host ayuda a detectar suplantación.
Los siguientes campos son **nombres conceptuales** utilizados en protocolos, capturas o logs. No todos aparecen con esta grafía en todos los productos: las herramientas pueden llamarlos de otra forma.
| Campo o concepto | Qué representa | Cómo usarlo al investigar |
| --- | --- | --- |
| `banner` | Versión del protocolo | Comparar su valor con el flujo y la configuración aprobada de SSH. |
| `kex` | Algoritmo de intercambio | Comparar su valor con el flujo y la configuración aprobada de SSH. |
| `host fingerprint` | Identificador verificado del servidor | Comparar su valor con el flujo y la configuración aprobada de SSH. |
| `auth method` | publickey/password/etc. | Comparar su valor con el flujo y la configuración aprobada de SSH. |
| `remote user` | Identidad que inicia sesión | Comparar su valor con el flujo y la configuración aprobada de SSH. |
| `session channel` | Canal interactivo/transferencia | Comparar su valor con el flujo y la configuración aprobada de SSH. |
| `source address` | IP del cliente | Comparar su valor con el flujo y la configuración aprobada de SSH. |

**Lectura guiada:**
1. **banner:** Versión del protocolo.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `kex` puede evitar atribuciones precipitadas.
2. **kex:** Algoritmo de intercambio.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `host fingerprint` puede evitar atribuciones precipitadas.
3. **host fingerprint:** Identificador verificado del servidor.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `auth method` puede evitar atribuciones precipitadas.
4. **auth method:** publickey/password/etc..
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `remote user` puede evitar atribuciones precipitadas.
5. **remote user:** Identidad que inicia sesión.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `session channel` puede evitar atribuciones precipitadas.
6. **session channel:** Canal interactivo/transferencia.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `source address` puede evitar atribuciones precipitadas.
7. **source address:** IP del cliente.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `banner` puede evitar atribuciones precipitadas.

**Preguntas técnicas que cambian la interpretación:**
- Si aparece «Host key changed: reinstalación legítima o posible intermediario; verificar por canal independiente.», ¿el campo `kex` permitiría localizar el punto donde empezó?
- Si la configuración coincide con lo esperado, ¿qué otro elemento de cliente, servidor sshd, identidad de usuario podría explicar el mismo síntoma?
- Si aparece «Intentos masivos: revisar IP, usuarios, métodos y resultados.», ¿el campo `host fingerprint` permitiría localizar el punto donde empezó?
- Si la configuración coincide con lo esperado, ¿qué otro elemento de cliente, servidor sshd, identidad de usuario podría explicar el mismo síntoma?
- Si aparece «Clave privada con permisos inseguros o compartida entre personas.», ¿el campo `auth method` permitiría localizar el punto donde empezó?
- Si la configuración coincide con lo esperado, ¿qué otro elemento de cliente, servidor sshd, identidad de usuario podría explicar el mismo síntoma?

**Decisiones de operación aplicables:**
- Autenticación con claves y MFA según criticidad.
- Deshabilitar algoritmos obsoletos y limitar cuentas con acceso.
- Registrar comandos administrativos por mecanismos autorizados sin capturar secretos innecesarios.

**Comprobación práctica sin actividad intrusiva:**
- `ssh -v usuario@host` ayuda a diagnosticar negociación sin exponer secretos.
- `sshd -T` muestra configuración efectiva en OpenSSH server.
- `ssh-keygen -lf ~/.ssh/known_hosts` requiere revisar formato y ruta concreta.
- `journalctl -u ssh --since today` o `-u sshd`, según distribución.

**Lectura del caso contextual:** Un administrador ve advertencia de cambio de clave de host. No borra `known_hosts` a ciegas: verifica la nueva huella con infraestructura.
**Nota de alcance:** los campos de una captura pueden demostrar que un mensaje circuló, pero no que un usuario tuvo permiso, que el contenido fue seguro o que se completó toda la operación de negocio.


### 24.8 SCP: campos, registros y puntos de control
En SCP, el tipo de prueba depende de la implementación: Copia archivos entre hosts usando transporte seguro. OpenSSH moderno utiliza SFTP como protocolo subyacente por defecto en `scp`, por lo que conviene conocer compatibilidades y opciones.
Los siguientes campos son **nombres conceptuales** utilizados en protocolos, capturas o logs. No todos aparecen con esta grafía en todos los productos: las herramientas pueden llamarlos de otra forma.
| Campo o concepto | Qué representa | Cómo usarlo al investigar |
| --- | --- | --- |
| `remote path` | Destino final | Comparar su valor con el flujo y la configuración aprobada de SCP. |
| `local path` | Origen que se copia | Comparar su valor con el flujo y la configuración aprobada de SCP. |
| `SSH auth` | Credenciales que habilitan transporte | Comparar su valor con el flujo y la configuración aprobada de SCP. |
| `SFTP backend` | Subprotocolo usado por scp moderno | Comparar su valor con el flujo y la configuración aprobada de SCP. |
| `bytes transferred` | Volumen esperado | Comparar su valor con el flujo y la configuración aprobada de SCP. |
| `exit status` | Resultado reportado | Comparar su valor con el flujo y la configuración aprobada de SCP. |
| `SHA-256` | Huella usada para cotejo externo | Comparar su valor con el flujo y la configuración aprobada de SCP. |

**Lectura guiada:**
1. **remote path:** Destino final.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `local path` puede evitar atribuciones precipitadas.
2. **local path:** Origen que se copia.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `SSH auth` puede evitar atribuciones precipitadas.
3. **SSH auth:** Credenciales que habilitan transporte.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `SFTP backend` puede evitar atribuciones precipitadas.
4. **SFTP backend:** Subprotocolo usado por scp moderno.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `bytes transferred` puede evitar atribuciones precipitadas.
5. **bytes transferred:** Volumen esperado.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `exit status` puede evitar atribuciones precipitadas.
6. **exit status:** Resultado reportado.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `SHA-256` puede evitar atribuciones precipitadas.
7. **SHA-256:** Huella usada para cotejo externo.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `remote path` puede evitar atribuciones precipitadas.

**Preguntas técnicas que cambian la interpretación:**
- Si aparece «Transferencia falla por permisos aun cuando SSH autentica.», ¿el campo `local path` permitiría localizar el punto donde empezó?
- Si la configuración coincide con lo esperado, ¿qué otro elemento de cliente y servidor con acceso ssh/sftp podría explicar el mismo síntoma?
- Si aparece «Compatibilidad entre clientes antiguos y servidores SFTP modernos.», ¿el campo `SSH auth` permitiría localizar el punto donde empezó?
- Si la configuración coincide con lo esperado, ¿qué otro elemento de cliente y servidor con acceso ssh/sftp podría explicar el mismo síntoma?
- Si aparece «Sobrescritura accidental por ruta de destino mal especificada.», ¿el campo `SFTP backend` permitiría localizar el punto donde empezó?
- Si la configuración coincide con lo esperado, ¿qué otro elemento de cliente y servidor con acceso ssh/sftp podría explicar el mismo síntoma?

**Decisiones de operación aplicables:**
- Crear cuentas y directorios de transferencia con permisos mínimos.
- No guardar claves privadas sin protección en scripts.
- Controlar que el directorio temporal y los archivos finales tengan política de retención.

**Comprobación práctica sin actividad intrusiva:**
- `scp informe.txt usuario@servidor:/ruta/autorizada/` con archivos no sensibles de prueba.
- `ssh usuario@servidor "sha256sum /ruta/autorizada/informe.txt"` para validar contenido si corresponde.
- `scp -v` permite observar diagnóstico de transporte.
- Verificar propietarios y ACL del directorio de destino.

**Lectura del caso contextual:** Un reporte llega al servidor pero el proceso posterior no lo lee. El hash coincide: el problema es propietario/ACL, no corrupción de transferencia.
**Nota de alcance:** los campos de una captura pueden demostrar que un mensaje circuló, pero no que un usuario tuvo permiso, que el contenido fue seguro o que se completó toda la operación de negocio.


### 24.9 SFTP: campos, registros y puntos de control
En SFTP, el tipo de prueba depende de la implementación: Administra archivos sobre un canal SSH mediante operaciones como listar, leer, escribir, renombrar y gestionar atributos. No es FTP con SSL.
Los siguientes campos son **nombres conceptuales** utilizados en protocolos, capturas o logs. No todos aparecen con esta grafía en todos los productos: las herramientas pueden llamarlos de otra forma.
| Campo o concepto | Qué representa | Cómo usarlo al investigar |
| --- | --- | --- |
| `SSH subsystem` | Subsistema seleccionado | Comparar su valor con el flujo y la configuración aprobada de SFTP. |
| `operation` | OPEN/READ/WRITE/RENAME | Comparar su valor con el flujo y la configuración aprobada de SFTP. |
| `path` | Ruta relativa a raíz autorizada | Comparar su valor con el flujo y la configuración aprobada de SFTP. |
| `offset` | Desplazamiento de lectura/escritura | Comparar su valor con el flujo y la configuración aprobada de SFTP. |
| `permissions` | Permisos efectivos | Comparar su valor con el flujo y la configuración aprobada de SFTP. |
| `status` | Código de éxito/error SFTP | Comparar su valor con el flujo y la configuración aprobada de SFTP. |
| `size` | Tamaño final de archivo | Comparar su valor con el flujo y la configuración aprobada de SFTP. |

**Lectura guiada:**
1. **SSH subsystem:** Subsistema seleccionado.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `operation` puede evitar atribuciones precipitadas.
2. **operation:** OPEN/READ/WRITE/RENAME.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `path` puede evitar atribuciones precipitadas.
3. **path:** Ruta relativa a raíz autorizada.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `offset` puede evitar atribuciones precipitadas.
4. **offset:** Desplazamiento de lectura/escritura.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `permissions` puede evitar atribuciones precipitadas.
5. **permissions:** Permisos efectivos.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `status` puede evitar atribuciones precipitadas.
6. **status:** Código de éxito/error SFTP.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `size` puede evitar atribuciones precipitadas.
7. **size:** Tamaño final de archivo.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `SSH subsystem` puede evitar atribuciones precipitadas.

**Preguntas técnicas que cambian la interpretación:**
- Si aparece «Autenticación exitosa pero directorio chroot con permisos incompatibles.», ¿el campo `operation` permitiría localizar el punto donde empezó?
- Si la configuración coincide con lo esperado, ¿qué otro elemento de cliente sftp y subsistema del servidor ssh podría explicar el mismo síntoma?
- Si aparece «Archivo cargado parcialmente antes de corte de red.», ¿el campo `path` permitiría localizar el punto donde empezó?
- Si la configuración coincide con lo esperado, ¿qué otro elemento de cliente sftp y subsistema del servidor ssh podría explicar el mismo síntoma?
- Si aparece «Directorio compartido por cuentas con demasiados permisos.», ¿el campo `offset` permitiría localizar el punto donde empezó?
- Si la configuración coincide con lo esperado, ¿qué otro elemento de cliente sftp y subsistema del servidor ssh podría explicar el mismo síntoma?

**Decisiones de operación aplicables:**
- Aplicar cuentas SFTP-only cuando no se necesita shell.
- Usar nombres temporales y rename atómico si el flujo lo permite.
- Monitorear transferencias excepcionales y errores de permisos.

**Comprobación práctica sin actividad intrusiva:**
- `sftp usuario@servidor` con cuenta de prueba.
- Dentro de la sesión: `pwd`, `ls`, `put archivo-prueba.txt`, `get archivo-prueba.txt`.
- Verificar el subsistema habilitado y directorios restringidos.
- Comparar huella del archivo fuente y destino cuando integridad sea requerida.

**Lectura del caso contextual:** Un proveedor necesita subir facturas. Se le habilita usuario SFTP-only restringido al directorio de entrada, no acceso SSH completo.
**Nota de alcance:** los campos de una captura pueden demostrar que un mensaje circuló, pero no que un usuario tuvo permiso, que el contenido fue seguro o que se completó toda la operación de negocio.


### 24.10 SNMP: campos, registros y puntos de control
En SNMP, el tipo de prueba depende de la implementación: Recupera estados y contadores de routers, switches, UPS y otros equipos. También puede emitir notificaciones. SNMPv3 con authPriv ofrece autenticación y privacidad; v1/v2c dependen de comunidades.
Los siguientes campos son **nombres conceptuales** utilizados en protocolos, capturas o logs. No todos aparecen con esta grafía en todos los productos: las herramientas pueden llamarlos de otra forma.
| Campo o concepto | Qué representa | Cómo usarlo al investigar |
| --- | --- | --- |
| `version` | v1/v2c/v3 | Comparar su valor con el flujo y la configuración aprobada de SNMP. |
| `security level` | noAuthNoPriv/authNoPriv/authPriv | Comparar su valor con el flujo y la configuración aprobada de SNMP. |
| `engineID` | Identidad SNMPv3 del agente | Comparar su valor con el flujo y la configuración aprobada de SNMP. |
| `OID` | Objeto consultado | Comparar su valor con el flujo y la configuración aprobada de SNMP. |
| `syntax` | Counter64/Gauge/OctetString | Comparar su valor con el flujo y la configuración aprobada de SNMP. |
| `value` | Lectura de objeto | Comparar su valor con el flujo y la configuración aprobada de SNMP. |
| `sysUpTime` | Tiempo desde reinicio de gestión | Comparar su valor con el flujo y la configuración aprobada de SNMP. |

**Lectura guiada:**
1. **version:** v1/v2c/v3.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `security level` puede evitar atribuciones precipitadas.
2. **security level:** noAuthNoPriv/authNoPriv/authPriv.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `engineID` puede evitar atribuciones precipitadas.
3. **engineID:** Identidad SNMPv3 del agente.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `OID` puede evitar atribuciones precipitadas.
4. **OID:** Objeto consultado.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `syntax` puede evitar atribuciones precipitadas.
5. **syntax:** Counter64/Gauge/OctetString.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `value` puede evitar atribuciones precipitadas.
6. **value:** Lectura de objeto.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `sysUpTime` puede evitar atribuciones precipitadas.
7. **sysUpTime:** Tiempo desde reinicio de gestión.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `version` puede evitar atribuciones precipitadas.

**Preguntas técnicas que cambian la interpretación:**
- Si aparece «Contadores reiniciados tras reboot interpretados como tráfico negativo.», ¿el campo `security level` permitiría localizar el punto donde empezó?
- Si la configuración coincide con lo esperado, ¿qué otro elemento de manager, agent, mib, oid podría explicar el mismo síntoma?
- Si aparece «Comunidad v2c filtrada por error en logs de configuración.», ¿el campo `engineID` permitiría localizar el punto donde empezó?
- Si la configuración coincide con lo esperado, ¿qué otro elemento de manager, agent, mib, oid podría explicar el mismo síntoma?
- Si aparece «Traps perdidos por UDP sin confirmación.», ¿el campo `OID` permitiría localizar el punto donde empezó?
- Si la configuración coincide con lo esperado, ¿qué otro elemento de manager, agent, mib, oid podría explicar el mismo síntoma?

**Decisiones de operación aplicables:**
- Preferir SNMPv3 authPriv y cuentas de solo lectura para monitoreo.
- No habilitar SET sin necesidad concreta.
- Segmentar gestión, filtrar origen y auditar cambios de comunidades/usuarios.

**Comprobación práctica sin actividad intrusiva:**
- `snmpwalk -v3 -l authPriv ...` solo contra equipos autorizados, con credenciales protegidas.
- Consultar `ifOperStatus`, `ifInErrors`, `ifOutOctets` según MIB.
- Validar eventos de pérdida de polling frente a caída real de enlace.
- Comprobar ACL, vistas SNMPv3 y destino de traps.

**Lectura del caso contextual:** Una interfaz muestra un pico de errores; comparo delta de contadores, uptime y cambios de enlace antes de declarar saturación.
**Nota de alcance:** los campos de una captura pueden demostrar que un mensaje circuló, pero no que un usuario tuvo permiso, que el contenido fue seguro o que se completó toda la operación de negocio.


### 24.11 HTTP: campos, registros y puntos de control
En HTTP, el tipo de prueba depende de la implementación: Define métodos, recursos, cabeceras y respuestas para intercambio de representaciones web. HTTPS utiliza protección de transporte; HTTP por sí solo no aporta cifrado.
Los siguientes campos son **nombres conceptuales** utilizados en protocolos, capturas o logs. No todos aparecen con esta grafía en todos los productos: las herramientas pueden llamarlos de otra forma.
| Campo o concepto | Qué representa | Cómo usarlo al investigar |
| --- | --- | --- |
| `method` | GET/POST/PUT/PATCH/DELETE | Comparar su valor con el flujo y la configuración aprobada de HTTP. |
| `path` | Recurso solicitado | Comparar su valor con el flujo y la configuración aprobada de HTTP. |
| `status` | Código HTTP | Comparar su valor con el flujo y la configuración aprobada de HTTP. |
| `request-id` | Identificador para correlación | Comparar su valor con el flujo y la configuración aprobada de HTTP. |
| `user/subject` | Identidad autenticada | Comparar su valor con el flujo y la configuración aprobada de HTTP. |
| `content-length` | Tamaño declarado | Comparar su valor con el flujo y la configuración aprobada de HTTP. |
| `duration` | Latencia de respuesta | Comparar su valor con el flujo y la configuración aprobada de HTTP. |

**Lectura guiada:**
1. **method:** GET/POST/PUT/PATCH/DELETE.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `path` puede evitar atribuciones precipitadas.
2. **path:** Recurso solicitado.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `status` puede evitar atribuciones precipitadas.
3. **status:** Código HTTP.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `request-id` puede evitar atribuciones precipitadas.
4. **request-id:** Identificador para correlación.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `user/subject` puede evitar atribuciones precipitadas.
5. **user/subject:** Identidad autenticada.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `content-length` puede evitar atribuciones precipitadas.
6. **content-length:** Tamaño declarado.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `duration` puede evitar atribuciones precipitadas.
7. **duration:** Latencia de respuesta.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `method` puede evitar atribuciones precipitadas.

**Preguntas técnicas que cambian la interpretación:**
- Si aparece «403 tras login: autorización fallida, no necesariamente error de contraseña.», ¿el campo `path` permitiría localizar el punto donde empezó?
- Si la configuración coincide con lo esperado, ¿qué otro elemento de cliente, servidor, proxies, caches, aplicaciones podría explicar el mismo síntoma?
- Si aparece «502/504: problemas de gateway/backend y timeout.», ¿el campo `status` permitiría localizar el punto donde empezó?
- Si la configuración coincide con lo esperado, ¿qué otro elemento de cliente, servidor, proxies, caches, aplicaciones podría explicar el mismo síntoma?
- Si aparece «Caché devuelve versión antigua aunque origen ya fue corregido.», ¿el campo `request-id` permitiría localizar el punto donde empezó?
- Si la configuración coincide con lo esperado, ¿qué otro elemento de cliente, servidor, proxies, caches, aplicaciones podría explicar el mismo síntoma?

**Decisiones de operación aplicables:**
- Forzar HTTPS y políticas TLS adecuadas.
- Validar datos y autorizar cada recurso en backend.
- Evitar logs con cookies, tokens o datos personales sin protección.

**Comprobación práctica sin actividad intrusiva:**
- `curl -I https://example.com` consulta cabeceras cuando el servidor admite HEAD.
- `curl -v https://example.com` muestra negociación sin exponer credenciales.
- En proxy/logs revisar method, path, status, bytes, user y request-id.
- Correlacionar 4xx/5xx con cambios y latencia de backend.

**Lectura del caso contextual:** La API responde `200` para un recurso ajeno; no es éxito de seguridad: la revisión de autorización detecta exposición de información.
**Nota de alcance:** los campos de una captura pueden demostrar que un mensaje circuló, pero no que un usuario tuvo permiso, que el contenido fue seguro o que se completó toda la operación de negocio.


### 24.12 FTP: campos, registros y puntos de control
En FTP, el tipo de prueba depende de la implementación: Usa una conexión de control persistente y otra de datos para listados y transferencias. Los modos activo y pasivo cambian quién inicia la conexión de datos. FTP básico no cifra credenciales ni contenido.
Los siguientes campos son **nombres conceptuales** utilizados en protocolos, capturas o logs. No todos aparecen con esta grafía en todos los productos: las herramientas pueden llamarlos de otra forma.
| Campo o concepto | Qué representa | Cómo usarlo al investigar |
| --- | --- | --- |
| `reply code` | 220/230/150/226/425/530 | Comparar su valor con el flujo y la configuración aprobada de FTP. |
| `USER` | Identidad de login | Comparar su valor con el flujo y la configuración aprobada de FTP. |
| `TYPE` | Modo ASCII/binario | Comparar su valor con el flujo y la configuración aprobada de FTP. |
| `PASV/EPSV` | Negociación pasiva | Comparar su valor con el flujo y la configuración aprobada de FTP. |
| `data port` | Puerto de conexión de datos | Comparar su valor con el flujo y la configuración aprobada de FTP. |
| `RETR/STOR` | Dirección funcional de transferencia | Comparar su valor con el flujo y la configuración aprobada de FTP. |
| `transfer bytes` | Volumen de fichero | Comparar su valor con el flujo y la configuración aprobada de FTP. |

**Lectura guiada:**
1. **reply code:** 220/230/150/226/425/530.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `USER` puede evitar atribuciones precipitadas.
2. **USER:** Identidad de login.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `TYPE` puede evitar atribuciones precipitadas.
3. **TYPE:** Modo ASCII/binario.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `PASV/EPSV` puede evitar atribuciones precipitadas.
4. **PASV/EPSV:** Negociación pasiva.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `data port` puede evitar atribuciones precipitadas.
5. **data port:** Puerto de conexión de datos.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `RETR/STOR` puede evitar atribuciones precipitadas.
6. **RETR/STOR:** Dirección funcional de transferencia.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `transfer bytes` puede evitar atribuciones precipitadas.
7. **transfer bytes:** Volumen de fichero.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `reply code` puede evitar atribuciones precipitadas.

**Preguntas técnicas que cambian la interpretación:**
- Si aparece «Login funciona pero LIST cuelga: canal de datos bloqueado.», ¿el campo `USER` permitiría localizar el punto donde empezó?
- Si la configuración coincide con lo esperado, ¿qué otro elemento de cliente, servidor, canal de control y canal de datos podría explicar el mismo síntoma?
- Si aparece «Servidor anuncia IP privada en PASV a cliente externo.», ¿el campo `TYPE` permitiría localizar el punto donde empezó?
- Si la configuración coincide con lo esperado, ¿qué otro elemento de cliente, servidor, canal de control y canal de datos podría explicar el mismo síntoma?
- Si aparece «Archivos alterados por modo ASCII en contenido binario.», ¿el campo `PASV/EPSV` permitiría localizar el punto donde empezó?
- Si la configuración coincide con lo esperado, ¿qué otro elemento de cliente, servidor, canal de control y canal de datos podría explicar el mismo síntoma?

**Decisiones de operación aplicables:**
- Migrar a SFTP o HTTPS cuando no se requiere FTP.
- Si es imprescindible, usar FTPS con TLS y firewall coherente.
- Aislar servicio y cuentas; evitar FTP anónimo salvo caso muy justificado.

**Comprobación práctica sin actividad intrusiva:**
- `curl -v ftp://servidor-de-prueba/` únicamente sobre servidor propio y archivos inocuos.
- Comprobar banner/control separado de conectividad del puerto de datos.
- Analizar respuestas `150` inicio, `226` completado, `425` falla de datos, `530` no autenticado.
- Verificar rango de puertos pasivos y NAT/firewall.

**Lectura del caso contextual:** La conexión de control autentica bien pero los listados no aparecen; `425` y captura muestran bloqueo del puerto pasivo. No es un problema de contraseñas.
**Nota de alcance:** los campos de una captura pueden demostrar que un mensaje circuló, pero no que un usuario tuvo permiso, que el contenido fue seguro o que se completó toda la operación de negocio.


### 24.13 FTPS: campos, registros y puntos de control
En FTPS, el tipo de prueba depende de la implementación: Mantiene arquitectura FTP (control + datos) y añade TLS. Puede proteger tanto el canal de control como el de datos; no equivale a SFTP.
Los siguientes campos son **nombres conceptuales** utilizados en protocolos, capturas o logs. No todos aparecen con esta grafía en todos los productos: las herramientas pueden llamarlos de otra forma.
| Campo o concepto | Qué representa | Cómo usarlo al investigar |
| --- | --- | --- |
| `AUTH TLS` | Negociación del control | Comparar su valor con el flujo y la configuración aprobada de FTPS. |
| `TLS version` | Versión negociada | Comparar su valor con el flujo y la configuración aprobada de FTPS. |
| `certificate CN/SAN` | Identidad de servidor | Comparar su valor con el flujo y la configuración aprobada de FTPS. |
| `PBSZ` | Buffer de protección | Comparar su valor con el flujo y la configuración aprobada de FTPS. |
| `PROT` | P o C para canal de datos | Comparar su valor con el flujo y la configuración aprobada de FTPS. |
| `PASV/EPSV` | Puerto de transferencia | Comparar su valor con el flujo y la configuración aprobada de FTPS. |
| `transfer status` | Fin de operación | Comparar su valor con el flujo y la configuración aprobada de FTPS. |

**Lectura guiada:**
1. **AUTH TLS:** Negociación del control.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `TLS version` puede evitar atribuciones precipitadas.
2. **TLS version:** Versión negociada.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `certificate CN/SAN` puede evitar atribuciones precipitadas.
3. **certificate CN/SAN:** Identidad de servidor.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `PBSZ` puede evitar atribuciones precipitadas.
4. **PBSZ:** Buffer de protección.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `PROT` puede evitar atribuciones precipitadas.
5. **PROT:** P o C para canal de datos.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `PASV/EPSV` puede evitar atribuciones precipitadas.
6. **PASV/EPSV:** Puerto de transferencia.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `transfer status` puede evitar atribuciones precipitadas.
7. **transfer status:** Fin de operación.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `AUTH TLS` puede evitar atribuciones precipitadas.

**Preguntas técnicas que cambian la interpretación:**
- Si aparece «Control cifrado pero datos en claro por `PROT C`.», ¿el campo `TLS version` permitiría localizar el punto donde empezó?
- Si la configuración coincide con lo esperado, ¿qué otro elemento de cliente ftp, servidor ftp y tls podría explicar el mismo síntoma?
- Si aparece «Firewall bloquea puertos pasivos aunque AUTH TLS funciona.», ¿el campo `certificate CN/SAN` permitiría localizar el punto donde empezó?
- Si la configuración coincide con lo esperado, ¿qué otro elemento de cliente ftp, servidor ftp y tls podría explicar el mismo síntoma?
- Si aparece «Certificado caducado produce rechazo de cliente seguro.», ¿el campo `PBSZ` permitiría localizar el punto donde empezó?
- Si la configuración coincide con lo esperado, ¿qué otro elemento de cliente ftp, servidor ftp y tls podría explicar el mismo síntoma?

**Decisiones de operación aplicables:**
- Exigir TLS de control y datos cuando se usa FTPS.
- Restringir rango pasivo y reglas de firewall.
- Evitar TLS obsoleto y revisar certificados durante mantenimiento.

**Comprobación práctica sin actividad intrusiva:**
- `openssl s_client -starttls ftp -connect servidor:21` para revisar negociación autorizada.
- Confirmar configuración `PROT P` en cliente y servidor.
- Revisar certificado, cadena, vencimiento y hostname.
- Probar LIST, RETR y STOR pequeños para validar canal de datos.

**Lectura del caso contextual:** Un proveedor informa “FTPS conecta pero no transfiere”: el problema resulta ser el rango pasivo filtrado, no la negociación TLS.
**Nota de alcance:** los campos de una captura pueden demostrar que un mensaje circuló, pero no que un usuario tuvo permiso, que el contenido fue seguro o que se completó toda la operación de negocio.


### 24.14 SMTP: campos, registros y puntos de control
En SMTP, el tipo de prueba depende de la implementación: Transfiere mensajes de correo desde el cliente hasta servidores receptores y entre estos. MIME define contenido, SMTP el transporte; POP/IMAP recuperan mensajes.
Los siguientes campos son **nombres conceptuales** utilizados en protocolos, capturas o logs. No todos aparecen con esta grafía en todos los productos: las herramientas pueden llamarlos de otra forma.
| Campo o concepto | Qué representa | Cómo usarlo al investigar |
| --- | --- | --- |
| `EHLO` | Identidad/capacidades | Comparar su valor con el flujo y la configuración aprobada de SMTP. |
| `MAIL FROM` | Remitente de sobre | Comparar su valor con el flujo y la configuración aprobada de SMTP. |
| `RCPT TO` | Destinatario de sobre | Comparar su valor con el flujo y la configuración aprobada de SMTP. |
| `DATA` | Contenido del mensaje | Comparar su valor con el flujo y la configuración aprobada de SMTP. |
| `queue ID` | Identificador de cola | Comparar su valor con el flujo y la configuración aprobada de SMTP. |
| `reply 4xx` | Error transitorio | Comparar su valor con el flujo y la configuración aprobada de SMTP. |
| `reply 5xx` | Error permanente | Comparar su valor con el flujo y la configuración aprobada de SMTP. |

**Lectura guiada:**
1. **EHLO:** Identidad/capacidades.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `MAIL FROM` puede evitar atribuciones precipitadas.
2. **MAIL FROM:** Remitente de sobre.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `RCPT TO` puede evitar atribuciones precipitadas.
3. **RCPT TO:** Destinatario de sobre.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `DATA` puede evitar atribuciones precipitadas.
4. **DATA:** Contenido del mensaje.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `queue ID` puede evitar atribuciones precipitadas.
5. **queue ID:** Identificador de cola.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `reply 4xx` puede evitar atribuciones precipitadas.
6. **reply 4xx:** Error transitorio.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `reply 5xx` puede evitar atribuciones precipitadas.
7. **reply 5xx:** Error permanente.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `EHLO` puede evitar atribuciones precipitadas.

**Preguntas técnicas que cambian la interpretación:**
- Si aparece «Open relay por configuración incorrecta.», ¿el campo `MAIL FROM` permitiría localizar el punto donde empezó?
- Si la configuración coincide con lo esperado, ¿qué otro elemento de mua, msa, mta, servidores de destino podría explicar el mismo síntoma?
- Si aparece «Entrega diferida por DNS, TLS o rechazo remoto.», ¿el campo `RCPT TO` permitiría localizar el punto donde empezó?
- Si la configuración coincide con lo esperado, ¿qué otro elemento de mua, msa, mta, servidores de destino podría explicar el mismo síntoma?
- Si aparece «Spoofing de From visible pese a autenticación de transporte.», ¿el campo `DATA` permitiría localizar el punto donde empezó?
- Si la configuración coincide con lo esperado, ¿qué otro elemento de mua, msa, mta, servidores de destino podría explicar el mismo síntoma?

**Decisiones de operación aplicables:**
- Configurar submission autenticado con TLS y políticas anti-relay.
- Publicar SPF, firmar DKIM y definir DMARC con monitoreo previo.
- No confundir aceptación SMTP con entrega al buzón final.

**Comprobación práctica sin actividad intrusiva:**
- `dig MX example.com` observa destinos declarados en DNS.
- Revisar headers `Received` y resultados SPF/DKIM/DMARC de mensaje de prueba.
- Consultar colas, códigos 4xx temporales y 5xx permanentes en MTA autorizado.
- Verificar política de relay para evitar servidor abierto.

**Lectura del caso contextual:** La app indica “enviado” después de respuesta SMTP 250, pero el destinatario no lo ve: rastreo colas y servidores siguientes; 250 local no demuestra lectura.
**Nota de alcance:** los campos de una captura pueden demostrar que un mensaje circuló, pero no que un usuario tuvo permiso, que el contenido fue seguro o que se completó toda la operación de negocio.


### 24.15 POP3: campos, registros y puntos de control
En POP3, el tipo de prueba depende de la implementación: Permite autenticarse, enumerar y descargar mensajes, a menudo con posibilidad de borrarlos del servidor. No ofrece la misma riqueza de sincronización multidispositivo que IMAP.
Los siguientes campos son **nombres conceptuales** utilizados en protocolos, capturas o logs. No todos aparecen con esta grafía en todos los productos: las herramientas pueden llamarlos de otra forma.
| Campo o concepto | Qué representa | Cómo usarlo al investigar |
| --- | --- | --- |
| `phase` | AUTHORIZATION/TRANSACTION/UPDATE | Comparar su valor con el flujo y la configuración aprobada de POP3. |
| `STAT` | Cuenta y tamaño de mensajes | Comparar su valor con el flujo y la configuración aprobada de POP3. |
| `LIST` | Índices disponibles | Comparar su valor con el flujo y la configuración aprobada de POP3. |
| `UIDL` | Identificadores estables de cliente | Comparar su valor con el flujo y la configuración aprobada de POP3. |
| `RETR` | Descarga | Comparar su valor con el flujo y la configuración aprobada de POP3. |
| `DELE` | Marca de borrado | Comparar su valor con el flujo y la configuración aprobada de POP3. |
| `QUIT` | Cierre y actualización | Comparar su valor con el flujo y la configuración aprobada de POP3. |

**Lectura guiada:**
1. **phase:** AUTHORIZATION/TRANSACTION/UPDATE.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `STAT` puede evitar atribuciones precipitadas.
2. **STAT:** Cuenta y tamaño de mensajes.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `LIST` puede evitar atribuciones precipitadas.
3. **LIST:** Índices disponibles.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `UIDL` puede evitar atribuciones precipitadas.
4. **UIDL:** Identificadores estables de cliente.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `RETR` puede evitar atribuciones precipitadas.
5. **RETR:** Descarga.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `DELE` puede evitar atribuciones precipitadas.
6. **DELE:** Marca de borrado.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `QUIT` puede evitar atribuciones precipitadas.
7. **QUIT:** Cierre y actualización.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `phase` puede evitar atribuciones precipitadas.

**Preguntas técnicas que cambian la interpretación:**
- Si aparece «Borrado inesperado por cliente POP3 configurado para retirar mensajes.», ¿el campo `STAT` permitiría localizar el punto donde empezó?
- Si la configuración coincide con lo esperado, ¿qué otro elemento de cliente y almacén de buzón podría explicar el mismo síntoma?
- Si aparece «Correo aparece en un equipo y no en otro.», ¿el campo `LIST` permitiría localizar el punto donde empezó?
- Si la configuración coincide con lo esperado, ¿qué otro elemento de cliente y almacén de buzón podría explicar el mismo síntoma?
- Si aparece «Credenciales en claro si se usa sin TLS.», ¿el campo `UIDL` permitiría localizar el punto donde empezó?
- Si la configuración coincide con lo esperado, ¿qué otro elemento de cliente y almacén de buzón podría explicar el mismo síntoma?

**Decisiones de operación aplicables:**
- Preferir IMAP o soluciones modernas según necesidad de sincronización.
- No exponer POP3 sin cifrado.
- Documentar políticas de retención y backups de buzones.

**Comprobación práctica sin actividad intrusiva:**
- Verificar si el cliente usa TLS en 995 o STARTTLS según soporte.
- Comparar configuración “dejar copia en servidor” con política corporativa.
- Revisar errores de autenticación o límites del buzón.
- Analizar cabezales del mensaje descargado, no suponer legitimidad por POP3.

**Lectura del caso contextual:** Una persona ve correos solo en una PC. El cliente POP3 descargó y borró copias del servidor; no hay evidencia de eliminación maliciosa.
**Nota de alcance:** los campos de una captura pueden demostrar que un mensaje circuló, pero no que un usuario tuvo permiso, que el contenido fue seguro o que se completó toda la operación de negocio.


### 24.16 IMAP: campos, registros y puntos de control
En IMAP, el tipo de prueba depende de la implementación: Permite trabajar con carpetas, flags y estados de mensajes alojados en servidor. Es adecuado para varios dispositivos y búsquedas remotas.
Los siguientes campos son **nombres conceptuales** utilizados en protocolos, capturas o logs. No todos aparecen con esta grafía en todos los productos: las herramientas pueden llamarlos de otra forma.
| Campo o concepto | Qué representa | Cómo usarlo al investigar |
| --- | --- | --- |
| `tag` | Etiqueta de petición | Comparar su valor con el flujo y la configuración aprobada de IMAP. |
| `mailbox` | Buzón seleccionado | Comparar su valor con el flujo y la configuración aprobada de IMAP. |
| `UID` | Identificador dentro de UIDVALIDITY | Comparar su valor con el flujo y la configuración aprobada de IMAP. |
| `FLAGS` | Estado leído/respondido | Comparar su valor con el flujo y la configuración aprobada de IMAP. |
| `FETCH` | Datos solicitados | Comparar su valor con el flujo y la configuración aprobada de IMAP. |
| `STORE` | Modificación de flags | Comparar su valor con el flujo y la configuración aprobada de IMAP. |
| `IDLE` | Notificaciones de cambio | Comparar su valor con el flujo y la configuración aprobada de IMAP. |

**Lectura guiada:**
1. **tag:** Etiqueta de petición.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `mailbox` puede evitar atribuciones precipitadas.
2. **mailbox:** Buzón seleccionado.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `UID` puede evitar atribuciones precipitadas.
3. **UID:** Identificador dentro de UIDVALIDITY.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `FLAGS` puede evitar atribuciones precipitadas.
4. **FLAGS:** Estado leído/respondido.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `FETCH` puede evitar atribuciones precipitadas.
5. **FETCH:** Datos solicitados.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `STORE` puede evitar atribuciones precipitadas.
6. **STORE:** Modificación de flags.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `IDLE` puede evitar atribuciones precipitadas.
7. **IDLE:** Notificaciones de cambio.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `tag` puede evitar atribuciones precipitadas.

**Preguntas técnicas que cambian la interpretación:**
- Si aparece «Sincronización parcial por conexión inestable.», ¿el campo `mailbox` permitiría localizar el punto donde empezó?
- Si la configuración coincide con lo esperado, ¿qué otro elemento de cliente imap y servidor de mensajes podría explicar el mismo síntoma?
- Si aparece «Clientes con caché obsoleta interpretan carpetas vacías.», ¿el campo `UID` permitiría localizar el punto donde empezó?
- Si la configuración coincide con lo esperado, ¿qué otro elemento de cliente imap y servidor de mensajes podría explicar el mismo síntoma?
- Si aparece «Cambios de flags por reglas automatizadas se perciben como lectura humana.», ¿el campo `FLAGS` permitiría localizar el punto donde empezó?
- Si la configuración coincide con lo esperado, ¿qué otro elemento de cliente imap y servidor de mensajes podría explicar el mismo síntoma?

**Decisiones de operación aplicables:**
- Proteger IMAP con TLS y MFA/modern auth cuando el producto lo soporte.
- Auditar acceso a buzones y delegaciones.
- No inferir que un mensaje fue leído por una persona solo por flag \Seen.

**Comprobación práctica sin actividad intrusiva:**
- Verificar conexión IMAPS y autenticación del cliente.
- Comparar UID y flags si hay discrepancias entre dispositivos.
- Revisar si reglas del cliente movieron correos entre carpetas.
- Evaluar cambios recientes de retención y cuotas de buzón.

**Lectura del caso contextual:** El correo figura como leído, pero el usuario lo niega. El flag fue modificado por una automatización: no confirma que una persona haya abierto el cuerpo.
**Nota de alcance:** los campos de una captura pueden demostrar que un mensaje circuló, pero no que un usuario tuvo permiso, que el contenido fue seguro o que se completó toda la operación de negocio.


### 24.17 MIME: campos, registros y puntos de control
En MIME, el tipo de prueba depende de la implementación: Describe tipos de contenido, conjuntos de caracteres, codificación de transferencia y estructura multipart. No es protocolo de entrega ni reemplaza SMTP/IMAP/POP3.
Los siguientes campos son **nombres conceptuales** utilizados en protocolos, capturas o logs. No todos aparecen con esta grafía en todos los productos: las herramientas pueden llamarlos de otra forma.
| Campo o concepto | Qué representa | Cómo usarlo al investigar |
| --- | --- | --- |
| `MIME-Version` | Versión de formato | Comparar su valor con el flujo y la configuración aprobada de MIME. |
| `Content-Type` | Tipo y parámetros | Comparar su valor con el flujo y la configuración aprobada de MIME. |
| `boundary` | Separador multipart | Comparar su valor con el flujo y la configuración aprobada de MIME. |
| `Content-Disposition` | Adjunto/inline | Comparar su valor con el flujo y la configuración aprobada de MIME. |
| `charset` | Codificación de caracteres | Comparar su valor con el flujo y la configuración aprobada de MIME. |
| `Content-Transfer-Encoding` | Base64/quoted-printable | Comparar su valor con el flujo y la configuración aprobada de MIME. |
| `filename` | Nombre declarado de parte | Comparar su valor con el flujo y la configuración aprobada de MIME. |

**Lectura guiada:**
1. **MIME-Version:** Versión de formato.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `Content-Type` puede evitar atribuciones precipitadas.
2. **Content-Type:** Tipo y parámetros.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `boundary` puede evitar atribuciones precipitadas.
3. **boundary:** Separador multipart.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `Content-Disposition` puede evitar atribuciones precipitadas.
4. **Content-Disposition:** Adjunto/inline.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `charset` puede evitar atribuciones precipitadas.
5. **charset:** Codificación de caracteres.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `Content-Transfer-Encoding` puede evitar atribuciones precipitadas.
6. **Content-Transfer-Encoding:** Base64/quoted-printable.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `filename` puede evitar atribuciones precipitadas.
7. **filename:** Nombre declarado de parte.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `MIME-Version` puede evitar atribuciones precipitadas.

**Preguntas técnicas que cambian la interpretación:**
- Si aparece «Adjunto `factura.pdf.exe` con Content-Type engañoso.», ¿el campo `Content-Type` permitiría localizar el punto donde empezó?
- Si la configuración coincide con lo esperado, ¿qué otro elemento de mua, mta, parser mime y antivirus podría explicar el mismo síntoma?
- Si aparece «Parser defectuoso interpreta diferente multipart anidado.», ¿el campo `boundary` permitiría localizar el punto donde empezó?
- Si la configuración coincide con lo esperado, ¿qué otro elemento de mua, mta, parser mime y antivirus podría explicar el mismo síntoma?
- Si aparece «Logs omiten nombre real de adjunto codificado.», ¿el campo `Content-Disposition` permitiría localizar el punto donde empezó?
- Si la configuración coincide con lo esperado, ¿qué otro elemento de mua, mta, parser mime y antivirus podría explicar el mismo síntoma?

**Decisiones de operación aplicables:**
- Rechazar tipos peligrosos según contexto y aplicar sandboxing de adjuntos.
- Desarrollar parsers que limiten tamaño y profundidad de anidamiento.
- Conservar mensaje bruto cuando se investiga phishing.

**Comprobación práctica sin actividad intrusiva:**
- Inspeccionar cabeceras de un `.eml` sintético y sus partes.
- Decodificar base64 únicamente en herramientas seguras, sin ejecutar adjuntos.
- Comparar Content-Type declarado con magia de archivo.
- Revisar nombres codificados, dobles extensiones y discrepancias de parser.

**Lectura del caso contextual:** Un adjunto se anuncia `application/pdf`, pero la firma indica ejecutable. El control correcto inspecciona contenido, no solo la etiqueta MIME.
**Nota de alcance:** los campos de una captura pueden demostrar que un mensaje circuló, pero no que un usuario tuvo permiso, que el contenido fue seguro o que se completó toda la operación de negocio.


### 24.18 TLS: campos, registros y puntos de control
En TLS, el tipo de prueba depende de la implementación: Protege confidencialidad e integridad del transporte autenticado; no sustituye autorización de la aplicación ni evita datos maliciosos enviados por usuarios autorizados.
Los siguientes campos son **nombres conceptuales** utilizados en protocolos, capturas o logs. No todos aparecen con esta grafía en todos los productos: las herramientas pueden llamarlos de otra forma.
| Campo o concepto | Qué representa | Cómo usarlo al investigar |
| --- | --- | --- |
| `SNI` | Nombre de servidor indicado | Comparar su valor con el flujo y la configuración aprobada de TLS. |
| `ALPN` | Protocolo de aplicación | Comparar su valor con el flujo y la configuración aprobada de TLS. |
| `cipher suite` | Conjunto criptográfico | Comparar su valor con el flujo y la configuración aprobada de TLS. |
| `certificate chain` | Certificados presentados | Comparar su valor con el flujo y la configuración aprobada de TLS. |
| `SAN` | Nombres de host válidos | Comparar su valor con el flujo y la configuración aprobada de TLS. |
| `TLS version` | Versión efectiva | Comparar su valor con el flujo y la configuración aprobada de TLS. |
| `handshake alert` | Motivo del rechazo TLS | Comparar su valor con el flujo y la configuración aprobada de TLS. |

**Lectura guiada:**
1. **SNI:** Nombre de servidor indicado.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `ALPN` puede evitar atribuciones precipitadas.
2. **ALPN:** Protocolo de aplicación.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `cipher suite` puede evitar atribuciones precipitadas.
3. **cipher suite:** Conjunto criptográfico.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `certificate chain` puede evitar atribuciones precipitadas.
4. **certificate chain:** Certificados presentados.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `SAN` puede evitar atribuciones precipitadas.
5. **SAN:** Nombres de host válidos.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `TLS version` puede evitar atribuciones precipitadas.
6. **TLS version:** Versión efectiva.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `handshake alert` puede evitar atribuciones precipitadas.
7. **handshake alert:** Motivo del rechazo TLS.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `SNI` puede evitar atribuciones precipitadas.

**Preguntas técnicas que cambian la interpretación:**
- Si aparece «Certificado válido pero servidor equivocado por DNS.», ¿el campo `ALPN` permitiría localizar el punto donde empezó?
- Si la configuración coincide con lo esperado, ¿qué otro elemento de cliente, servidor, autoridades de certificación podría explicar el mismo síntoma?
- Si aparece «Cadena intermedia incompleta produce errores selectivos.», ¿el campo `cipher suite` permitiría localizar el punto donde empezó?
- Si la configuración coincide con lo esperado, ¿qué otro elemento de cliente, servidor, autoridades de certificación podría explicar el mismo síntoma?
- Si aparece «Backend HTTP en claro dentro de red interna cuando política exige cifrado extremo a extremo.», ¿el campo `certificate chain` permitiría localizar el punto donde empezó?
- Si la configuración coincide con lo esperado, ¿qué otro elemento de cliente, servidor, autoridades de certificación podría explicar el mismo síntoma?

**Decisiones de operación aplicables:**
- Automatizar renovación de certificados con controles.
- Definir versiones y suites aprobadas sin sacrificar compatibilidad sin análisis.
- No interpretar “candado HTTPS” como garantía de legitimidad del sitio.

**Comprobación práctica sin actividad intrusiva:**
- `openssl s_client -connect example.com:443 -servername example.com` para revisar certificado.
- `curl -v https://example.com` diagnostica negociación.
- Distinguir expiración, nombre incorrecto y CA no confiable.
- Revisar configuración de TLS en terminador y backend.

**Lectura del caso contextual:** El portal ofrece HTTPS correcto, pero permite consultar datos ajenos: TLS protege la conexión; la falla real está en autorización.
**Nota de alcance:** los campos de una captura pueden demostrar que un mensaje circuló, pero no que un usuario tuvo permiso, que el contenido fue seguro o que se completó toda la operación de negocio.


### 24.19 ARP: campos, registros y puntos de control
En ARP, el tipo de prueba depende de la implementación: Asocia dirección IPv4 local con MAC del próximo salto en una LAN. No consulta el DNS ni atraviesa routers como una resolución global.
Los siguientes campos son **nombres conceptuales** utilizados en protocolos, capturas o logs. No todos aparecen con esta grafía en todos los productos: las herramientas pueden llamarlos de otra forma.
| Campo o concepto | Qué representa | Cómo usarlo al investigar |
| --- | --- | --- |
| `sender IP` | IPv4 que anuncia | Comparar su valor con el flujo y la configuración aprobada de ARP. |
| `sender MAC` | MAC que anuncia | Comparar su valor con el flujo y la configuración aprobada de ARP. |
| `target IP` | IPv4 buscada | Comparar su valor con el flujo y la configuración aprobada de ARP. |
| `opcode` | Request/Reply | Comparar su valor con el flujo y la configuración aprobada de ARP. |
| `VLAN` | Dominio L2 asociado | Comparar su valor con el flujo y la configuración aprobada de ARP. |
| `switchport` | Puerto físico observado | Comparar su valor con el flujo y la configuración aprobada de ARP. |
| `MAC history` | Cambios de asociaciones | Comparar su valor con el flujo y la configuración aprobada de ARP. |

**Lectura guiada:**
1. **sender IP:** IPv4 que anuncia.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `sender MAC` puede evitar atribuciones precipitadas.
2. **sender MAC:** MAC que anuncia.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `target IP` puede evitar atribuciones precipitadas.
3. **target IP:** IPv4 buscada.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `opcode` puede evitar atribuciones precipitadas.
4. **opcode:** Request/Reply.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `VLAN` puede evitar atribuciones precipitadas.
5. **VLAN:** Dominio L2 asociado.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `switchport` puede evitar atribuciones precipitadas.
6. **switchport:** Puerto físico observado.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `MAC history` puede evitar atribuciones precipitadas.
7. **MAC history:** Cambios de asociaciones.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `sender IP` puede evitar atribuciones precipitadas.

**Preguntas técnicas que cambian la interpretación:**
- Si aparece «ARP spoofing puede redirigir tráfico dentro de segmento L2.», ¿el campo `sender MAC` permitiría localizar el punto donde empezó?
- Si la configuración coincide con lo esperado, ¿qué otro elemento de hosts y switches en segmento l2 podría explicar el mismo síntoma?
- Si aparece «Cambios de MAC por alta disponibilidad pueden ser legítimos.», ¿el campo `target IP` permitiría localizar el punto donde empezó?
- Si la configuración coincide con lo esperado, ¿qué otro elemento de hosts y switches en segmento l2 podría explicar el mismo síntoma?
- Si aparece «Un host fuera de subred no aparece como MAC remota final en ARP.», ¿el campo `opcode` permitiría localizar el punto donde empezó?
- Si la configuración coincide con lo esperado, ¿qué otro elemento de hosts y switches en segmento l2 podría explicar el mismo síntoma?

**Decisiones de operación aplicables:**
- Segmentar redes, usar DAI cuando proceda y monitorear gateway.
- No tratar cada cambio ARP como ataque.
- Mantener inventario de dispositivos HA y sus MAC virtuales.

**Comprobación práctica sin actividad intrusiva:**
- `ip neigh` (Linux) o `arp -a` (Windows) muestra asociaciones.
- Comparar MAC del gateway con inventario autorizado.
- Revisar Dynamic ARP Inspection si existe y depende de DHCP snooping.
- Observar cambios masivos de MAC/IP con logs de switch.

**Lectura del caso contextual:** La IP del gateway cambia de MAC durante failover documentado. La variación tiene explicación operacional; no es prueba suficiente de spoofing.
**Nota de alcance:** los campos de una captura pueden demostrar que un mensaje circuló, pero no que un usuario tuvo permiso, que el contenido fue seguro o que se completó toda la operación de negocio.


### 24.20 TCP: campos, registros y puntos de control
En TCP, el tipo de prueba depende de la implementación: Ofrece secuenciación, retransmisión, control de flujo y congestión. Un TCP establecido no demuestra que la aplicación haya autenticado al usuario.
Los siguientes campos son **nombres conceptuales** utilizados en protocolos, capturas o logs. No todos aparecen con esta grafía en todos los productos: las herramientas pueden llamarlos de otra forma.
| Campo o concepto | Qué representa | Cómo usarlo al investigar |
| --- | --- | --- |
| `src port` | Puerto efímero de cliente | Comparar su valor con el flujo y la configuración aprobada de TCP. |
| `dst port` | Puerto de servicio | Comparar su valor con el flujo y la configuración aprobada de TCP. |
| `flags` | SYN/ACK/FIN/RST | Comparar su valor con el flujo y la configuración aprobada de TCP. |
| `seq` | Número de secuencia | Comparar su valor con el flujo y la configuración aprobada de TCP. |
| `ack` | Confirmación | Comparar su valor con el flujo y la configuración aprobada de TCP. |
| `window` | Ventana anunciada | Comparar su valor con el flujo y la configuración aprobada de TCP. |
| `retransmissions` | Pérdidas/reintentos | Comparar su valor con el flujo y la configuración aprobada de TCP. |

**Lectura guiada:**
1. **src port:** Puerto efímero de cliente.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `dst port` puede evitar atribuciones precipitadas.
2. **dst port:** Puerto de servicio.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `flags` puede evitar atribuciones precipitadas.
3. **flags:** SYN/ACK/FIN/RST.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `seq` puede evitar atribuciones precipitadas.
4. **seq:** Número de secuencia.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `ack` puede evitar atribuciones precipitadas.
5. **ack:** Confirmación.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `window` puede evitar atribuciones precipitadas.
6. **window:** Ventana anunciada.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `retransmissions` puede evitar atribuciones precipitadas.
7. **retransmissions:** Pérdidas/reintentos.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `src port` puede evitar atribuciones precipitadas.

**Preguntas técnicas que cambian la interpretación:**
- Si aparece «TCP 443 abierto sin respuesta HTTP útil.», ¿el campo `dst port` permitiría localizar el punto donde empezó?
- Si la configuración coincide con lo esperado, ¿qué otro elemento de dos extremos con sockets podría explicar el mismo síntoma?
- Si aparece «Firewall deja SYN sin respuesta; no implica host apagado.», ¿el campo `flags` permitiría localizar el punto donde empezó?
- Si la configuración coincide con lo esperado, ¿qué otro elemento de dos extremos con sockets podría explicar el mismo síntoma?
- Si aparece «RST inmediato puede ser servicio cerrado o política de rechazo.», ¿el campo `seq` permitiría localizar el punto donde empezó?
- Si la configuración coincide con lo esperado, ¿qué otro elemento de dos extremos con sockets podría explicar el mismo síntoma?

**Decisiones de operación aplicables:**
- Baselinar latencia y errores por aplicación.
- Filtrar puertos según mínimo necesario.
- No confundir handshake TCP con handshake TLS o login.

**Comprobación práctica sin actividad intrusiva:**
- `ss -tan` muestra estados TCP en Linux.
- `Test-NetConnection host -Port 443` verifica conexión TCP desde Windows.
- Interpretar SYN retransmitidos frente a rechazo RST.
- Medir RTT y retransmisiones para explicar degradación.

**Lectura del caso contextual:** El puerto 443 acepta TCP pero devuelve HTTP 503. La conectividad de transporte existe: el problema se encuentra más arriba.
**Nota de alcance:** los campos de una captura pueden demostrar que un mensaje circuló, pero no que un usuario tuvo permiso, que el contenido fue seguro o que se completó toda la operación de negocio.


### 24.21 UDP: campos, registros y puntos de control
En UDP, el tipo de prueba depende de la implementación: Transporta datagramas sin establecer conexión ni confirmar entrega. Las aplicaciones que lo necesitan implementan fiabilidad, reintentos o seguridad en niveles superiores.
Los siguientes campos son **nombres conceptuales** utilizados en protocolos, capturas o logs. No todos aparecen con esta grafía en todos los productos: las herramientas pueden llamarlos de otra forma.
| Campo o concepto | Qué representa | Cómo usarlo al investigar |
| --- | --- | --- |
| `src port` | Origen de datagrama | Comparar su valor con el flujo y la configuración aprobada de UDP. |
| `dst port` | Destino | Comparar su valor con el flujo y la configuración aprobada de UDP. |
| `length` | Longitud UDP | Comparar su valor con el flujo y la configuración aprobada de UDP. |
| `checksum` | Comprobación de paquete | Comparar su valor con el flujo y la configuración aprobada de UDP. |
| `response time` | Latencia medida por aplicación | Comparar su valor con el flujo y la configuración aprobada de UDP. |
| `loss` | Datagramas perdidos inferidos | Comparar su valor con el flujo y la configuración aprobada de UDP. |
| `retry` | Política de reintentos | Comparar su valor con el flujo y la configuración aprobada de UDP. |

**Lectura guiada:**
1. **src port:** Origen de datagrama.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `dst port` puede evitar atribuciones precipitadas.
2. **dst port:** Destino.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `length` puede evitar atribuciones precipitadas.
3. **length:** Longitud UDP.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `checksum` puede evitar atribuciones precipitadas.
4. **checksum:** Comprobación de paquete.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `response time` puede evitar atribuciones precipitadas.
5. **response time:** Latencia medida por aplicación.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `loss` puede evitar atribuciones precipitadas.
6. **loss:** Datagramas perdidos inferidos.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `retry` puede evitar atribuciones precipitadas.
7. **retry:** Política de reintentos.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `src port` puede evitar atribuciones precipitadas.

**Preguntas técnicas que cambian la interpretación:**
- Si aparece «DNS UDP sin respuesta por MTU o filtros.», ¿el campo `dst port` permitiría localizar el punto donde empezó?
- Si la configuración coincide con lo esperado, ¿qué otro elemento de aplicaciones sobre ip podría explicar el mismo síntoma?
- Si aparece «Servicio NTP no responde a fuentes no permitidas.», ¿el campo `length` permitiría localizar el punto donde empezó?
- Si la configuración coincide con lo esperado, ¿qué otro elemento de aplicaciones sobre ip podría explicar el mismo síntoma?
- Si aparece «Pérdida bajo congestión sin reintento suficiente.», ¿el campo `checksum` permitiría localizar el punto donde empezó?
- Si la configuración coincide con lo esperado, ¿qué otro elemento de aplicaciones sobre ip podría explicar el mismo síntoma?

**Decisiones de operación aplicables:**
- Limitar servicios UDP expuestos y potencial de amplificación.
- Configurar tamaños de paquetes y reintentos según aplicación.
- Monitorear pérdidas y latencia sin atribuirlas automáticamente a ataque.

**Comprobación práctica sin actividad intrusiva:**
- `ss -uan` muestra sockets UDP locales.
- `tcpdump -ni <if> udp port 123` revisa NTP autorizado.
- Evaluar request/response y timeout en la aplicación concreta.
- No interpretar puerto UDP “open|filtered” como servicio confirmado.

**Lectura del caso contextual:** Una consulta DNS no responde por UDP pero sí por TCP. Reviso fragmentación y políticas de firewall antes de culpar al nombre consultado.
**Nota de alcance:** los campos de una captura pueden demostrar que un mensaje circuló, pero no que un usuario tuvo permiso, que el contenido fue seguro o que se completó toda la operación de negocio.


### 24.22 OSPF: campos, registros y puntos de control
En OSPF, el tipo de prueba depende de la implementación: Protocolo de estado de enlace que forma adyacencias y calcula rutas mediante SPF. Permite escalabilidad y convergencia diferentes de RIP.
Los siguientes campos son **nombres conceptuales** utilizados en protocolos, capturas o logs. No todos aparecen con esta grafía en todos los productos: las herramientas pueden llamarlos de otra forma.
| Campo o concepto | Qué representa | Cómo usarlo al investigar |
| --- | --- | --- |
| `router-id` | Identidad de router OSPF | Comparar su valor con el flujo y la configuración aprobada de OSPF. |
| `area` | Área de adyacencia | Comparar su valor con el flujo y la configuración aprobada de OSPF. |
| `hello/dead timer` | Tiempos de vecindad | Comparar su valor con el flujo y la configuración aprobada de OSPF. |
| `neighbor state` | Init/2-Way/ExStart/Full | Comparar su valor con el flujo y la configuración aprobada de OSPF. |
| `LSA type` | Tipo de anuncio | Comparar su valor con el flujo y la configuración aprobada de OSPF. |
| `cost` | Costo SPF | Comparar su valor con el flujo y la configuración aprobada de OSPF. |
| `DR/BDR` | Roles en red multiacceso | Comparar su valor con el flujo y la configuración aprobada de OSPF. |

**Lectura guiada:**
1. **router-id:** Identidad de router OSPF.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `area` puede evitar atribuciones precipitadas.
2. **area:** Área de adyacencia.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `hello/dead timer` puede evitar atribuciones precipitadas.
3. **hello/dead timer:** Tiempos de vecindad.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `neighbor state` puede evitar atribuciones precipitadas.
4. **neighbor state:** Init/2-Way/ExStart/Full.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `LSA type` puede evitar atribuciones precipitadas.
5. **LSA type:** Tipo de anuncio.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `cost` puede evitar atribuciones precipitadas.
6. **cost:** Costo SPF.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `DR/BDR` puede evitar atribuciones precipitadas.
7. **DR/BDR:** Roles en red multiacceso.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `router-id` puede evitar atribuciones precipitadas.

**Preguntas técnicas que cambian la interpretación:**
- Si aparece «Vecinos no forman FULL por mismatch de área o autenticación.», ¿el campo `area` permitiría localizar el punto donde empezó?
- Si la configuración coincide con lo esperado, ¿qué otro elemento de routers en áreas de un sistema autónomo podría explicar el mismo síntoma?
- Si aparece «Rutas ausentes por redistribución incorrecta.», ¿el campo `hello/dead timer` permitiría localizar el punto donde empezó?
- Si la configuración coincide con lo esperado, ¿qué otro elemento de routers en áreas de un sistema autónomo podría explicar el mismo síntoma?
- Si aparece «Adyacencias inestables por pérdida de Hello.», ¿el campo `neighbor state` permitiría localizar el punto donde empezó?
- Si la configuración coincide con lo esperado, ¿qué otro elemento de routers en áreas de un sistema autónomo podría explicar el mismo síntoma?

**Decisiones de operación aplicables:**
- Autenticar vecinos según plataforma y restringir interfaces.
- Diseñar áreas y sumarización documentadas.
- No redistribuir rutas sin filtros y control de cambios.

**Comprobación práctica sin actividad intrusiva:**
- `show ip ospf neighbor` en router autorizado.
- Comparar área, timers, MTU, autenticación y router ID.
- Corroborar cambios de LSDB/ruta junto con topología.
- Monitorear flapping de adyacencias y cambios de costo.

**Lectura del caso contextual:** Dos routers ven enlace pero no forman adyacencia: sus áreas no coinciden. El problema se resuelve en configuración OSPF, no en DNS.
**Nota de alcance:** los campos de una captura pueden demostrar que un mensaje circuló, pero no que un usuario tuvo permiso, que el contenido fue seguro o que se completó toda la operación de negocio.


### 24.23 BGP: campos, registros y puntos de control
En BGP, el tipo de prueba depende de la implementación: Intercambia alcanzabilidad y atributos de rutas entre dominios de enrutamiento. No elige rutas solo por velocidad; las políticas son determinantes.
Los siguientes campos son **nombres conceptuales** utilizados en protocolos, capturas o logs. No todos aparecen con esta grafía en todos los productos: las herramientas pueden llamarlos de otra forma.
| Campo o concepto | Qué representa | Cómo usarlo al investigar |
| --- | --- | --- |
| `peer AS` | AS del vecino | Comparar su valor con el flujo y la configuración aprobada de BGP. |
| `prefix` | Prefijo anunciado | Comparar su valor con el flujo y la configuración aprobada de BGP. |
| `AS_PATH` | Ruta de AS | Comparar su valor con el flujo y la configuración aprobada de BGP. |
| `NEXT_HOP` | Router siguiente | Comparar su valor con el flujo y la configuración aprobada de BGP. |
| `LOCAL_PREF` | Preferencia interna | Comparar su valor con el flujo y la configuración aprobada de BGP. |
| `MED` | Atributo de preferencia | Comparar su valor con el flujo y la configuración aprobada de BGP. |
| `ROV state` | Valid/Invalid/NotFound en política RPKI | Comparar su valor con el flujo y la configuración aprobada de BGP. |

**Lectura guiada:**
1. **peer AS:** AS del vecino.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `prefix` puede evitar atribuciones precipitadas.
2. **prefix:** Prefijo anunciado.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `AS_PATH` puede evitar atribuciones precipitadas.
3. **AS_PATH:** Ruta de AS.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `NEXT_HOP` puede evitar atribuciones precipitadas.
4. **NEXT_HOP:** Router siguiente.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `LOCAL_PREF` puede evitar atribuciones precipitadas.
5. **LOCAL_PREF:** Preferencia interna.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `MED` puede evitar atribuciones precipitadas.
6. **MED:** Atributo de preferencia.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `ROV state` puede evitar atribuciones precipitadas.
7. **ROV state:** Valid/Invalid/NotFound en política RPKI.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `peer AS` puede evitar atribuciones precipitadas.

**Preguntas técnicas que cambian la interpretación:**
- Si aparece «Route leak accidental causa desvíos globales.», ¿el campo `prefix` permitiría localizar el punto donde empezó?
- Si la configuración coincide con lo esperado, ¿qué otro elemento de peers bgp, sistemas autónomos, prefijos y políticas podría explicar el mismo síntoma?
- Si aparece «Sesión caída retira prefijos.», ¿el campo `AS_PATH` permitiría localizar el punto donde empezó?
- Si la configuración coincide con lo esperado, ¿qué otro elemento de peers bgp, sistemas autónomos, prefijos y políticas podría explicar el mismo síntoma?
- Si aparece «Prefijo anunciado por origen inesperado requiere investigación.», ¿el campo `NEXT_HOP` permitiría localizar el punto donde empezó?
- Si la configuración coincide con lo esperado, ¿qué otro elemento de peers bgp, sistemas autónomos, prefijos y políticas podría explicar el mismo síntoma?

**Decisiones de operación aplicables:**
- Aplicar filtros de ingreso/egreso y RPKI ROAs adecuados.
- Monitorear cambios de origen y anuncios de rutas críticas.
- Probar políticas en entorno controlado antes de producción.

**Comprobación práctica sin actividad intrusiva:**
- Revisar estado de vecinos, prefijos recibidos y anunciados.
- Comparar AS_PATH con expectativa y registros externos si corresponde.
- Controlar filtros de prefijos, maximum-prefix y políticas ROV.
- Correlacionar incidentes BGP con pérdida de rutas y cambios de proveedor.

**Lectura del caso contextual:** Un prefijo deja de anunciarse tras mantenimiento del ISP: la web queda inaccesible desde ciertas regiones, aunque el servidor funciona.
**Nota de alcance:** los campos de una captura pueden demostrar que un mensaje circuló, pero no que un usuario tuvo permiso, que el contenido fue seguro o que se completó toda la operación de negocio.


### 24.24 Syslog: campos, registros y puntos de control
En Syslog, el tipo de prueba depende de la implementación: Envía eventos de dispositivos hacia colectores. Formato, transporte y autenticidad son decisiones separadas: UDP puede perder mensajes; TLS protege el canal.
Los siguientes campos son **nombres conceptuales** utilizados en protocolos, capturas o logs. No todos aparecen con esta grafía en todos los productos: las herramientas pueden llamarlos de otra forma.
| Campo o concepto | Qué representa | Cómo usarlo al investigar |
| --- | --- | --- |
| `PRI` | Facility + severity | Comparar su valor con el flujo y la configuración aprobada de Syslog. |
| `VERSION` | Formato RFC 5424 | Comparar su valor con el flujo y la configuración aprobada de Syslog. |
| `TIMESTAMP` | Momento informado por origen | Comparar su valor con el flujo y la configuración aprobada de Syslog. |
| `HOSTNAME` | Equipo que reporta | Comparar su valor con el flujo y la configuración aprobada de Syslog. |
| `APP-NAME` | Aplicación emisora | Comparar su valor con el flujo y la configuración aprobada de Syslog. |
| `PROCID` | Proceso emisor | Comparar su valor con el flujo y la configuración aprobada de Syslog. |
| `MSGID` | Tipo de mensaje | Comparar su valor con el flujo y la configuración aprobada de Syslog. |

**Lectura guiada:**
1. **PRI:** Facility + severity.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `VERSION` puede evitar atribuciones precipitadas.
2. **VERSION:** Formato RFC 5424.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `TIMESTAMP` puede evitar atribuciones precipitadas.
3. **TIMESTAMP:** Momento informado por origen.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `HOSTNAME` puede evitar atribuciones precipitadas.
4. **HOSTNAME:** Equipo que reporta.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `APP-NAME` puede evitar atribuciones precipitadas.
5. **APP-NAME:** Aplicación emisora.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `PROCID` puede evitar atribuciones precipitadas.
6. **PROCID:** Proceso emisor.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `MSGID` puede evitar atribuciones precipitadas.
7. **MSGID:** Tipo de mensaje.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `PRI` puede evitar atribuciones precipitadas.

**Preguntas técnicas que cambian la interpretación:**
- Si aparece «Colector caído deja punto ciego durante un incidente.», ¿el campo `VERSION` permitiría localizar el punto donde empezó?
- Si la configuración coincide con lo esperado, ¿qué otro elemento de originador, relay, collector y siem podría explicar el mismo síntoma?
- Si aparece «Parser interpreta facility como otra columna.», ¿el campo `TIMESTAMP` permitiría localizar el punto donde empezó?
- Si la configuración coincide con lo esperado, ¿qué otro elemento de originador, relay, collector y siem podría explicar el mismo síntoma?
- Si aparece «Eventos llegan duplicados por dos relays.», ¿el campo `HOSTNAME` permitiría localizar el punto donde empezó?
- Si la configuración coincide con lo esperado, ¿qué otro elemento de originador, relay, collector y siem podría explicar el mismo síntoma?

**Decisiones de operación aplicables:**
- Usar transporte autenticado y confiable según requisitos.
- Supervisar lag, pérdidas y salud de pipeline.
- Minimizar secretos en logs y aplicar retención y ACL.

**Comprobación práctica sin actividad intrusiva:**
- Verificar escucha del collector y reglas de red.
- Comparar contador de eventos del originador con los recibidos.
- Analizar timestamps y timezone de ambos extremos.
- Generar evento de prueba benigno en entorno autorizado y observar end-to-end.

**Lectura del caso contextual:** Un firewall dejó de enviar logs a las 11:00; la ausencia de alertas después de esa hora no prueba ausencia de tráfico sospechoso.
**Nota de alcance:** los campos de una captura pueden demostrar que un mensaje circuló, pero no que un usuario tuvo permiso, que el contenido fue seguro o que se completó toda la operación de negocio.


### 24.25 SMB: campos, registros y puntos de control
En SMB, el tipo de prueba depende de la implementación: Permite acceso a recursos de archivos y otros servicios de Windows en red. SMB moderno puede firmar y cifrar según configuración; SMBv1 es heredado e inseguro.
Los siguientes campos son **nombres conceptuales** utilizados en protocolos, capturas o logs. No todos aparecen con esta grafía en todos los productos: las herramientas pueden llamarlos de otra forma.
| Campo o concepto | Qué representa | Cómo usarlo al investigar |
| --- | --- | --- |
| `dialect` | Versión negociada | Comparar su valor con el flujo y la configuración aprobada de SMB. |
| `session-id` | Sesión SMB | Comparar su valor con el flujo y la configuración aprobada de SMB. |
| `tree-id` | Recurso conectado | Comparar su valor con el flujo y la configuración aprobada de SMB. |
| `user` | Identidad de acceso | Comparar su valor con el flujo y la configuración aprobada de SMB. |
| `share` | Nombre del recurso | Comparar su valor con el flujo y la configuración aprobada de SMB. |
| `access mask` | Operación requerida | Comparar su valor con el flujo y la configuración aprobada de SMB. |
| `signing/encryption` | Controles negociados | Comparar su valor con el flujo y la configuración aprobada de SMB. |

**Lectura guiada:**
1. **dialect:** Versión negociada.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `session-id` puede evitar atribuciones precipitadas.
2. **session-id:** Sesión SMB.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `tree-id` puede evitar atribuciones precipitadas.
3. **tree-id:** Recurso conectado.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `user` puede evitar atribuciones precipitadas.
4. **user:** Identidad de acceso.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `share` puede evitar atribuciones precipitadas.
5. **share:** Nombre del recurso.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `access mask` puede evitar atribuciones precipitadas.
6. **access mask:** Operación requerida.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `signing/encryption` puede evitar atribuciones precipitadas.
7. **signing/encryption:** Controles negociados.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `dialect` puede evitar atribuciones precipitadas.

**Preguntas técnicas que cambian la interpretación:**
- Si aparece «Credenciales correctas pero ACL deniega lectura.», ¿el campo `session-id` permitiría localizar el punto donde empezó?
- Si la configuración coincide con lo esperado, ¿qué otro elemento de cliente, servidor y recurso compartido podría explicar el mismo síntoma?
- Si aparece «Movimientos masivos de archivos tras compromiso.», ¿el campo `tree-id` permitiría localizar el punto donde empezó?
- Si la configuración coincide con lo esperado, ¿qué otro elemento de cliente, servidor y recurso compartido podría explicar el mismo síntoma?
- Si aparece «SMBv1 habilitado por compatibilidad con equipo antiguo.», ¿el campo `user` permitiría localizar el punto donde empezó?
- Si la configuración coincide con lo esperado, ¿qué otro elemento de cliente, servidor y recurso compartido podría explicar el mismo síntoma?

**Decisiones de operación aplicables:**
- Deshabilitar SMBv1 y aplicar firma/cifrado según política.
- Restringir TCP 445 entre segmentos.
- Revisar cuentas de servicio y permisos mínimos de recursos.

**Comprobación práctica sin actividad intrusiva:**
- `Get-SmbConnection` en Windows muestra sesiones cliente.
- `Get-SmbShare` consulta recursos del servidor autorizado.
- Revisar eventos de acceso y cuentas utilizadas.
- Comparar ACL share y NTFS si falla acceso.

**Lectura del caso contextual:** Una cuenta de servicio copia cientos de archivos a un share habitual. Se investiga horario, volumen y autorización, no se confirma exfiltración solo por conteo.
**Nota de alcance:** los campos de una captura pueden demostrar que un mensaje circuló, pero no que un usuario tuvo permiso, que el contenido fue seguro o que se completó toda la operación de negocio.


### 24.26 LDAP: campos, registros y puntos de control
En LDAP, el tipo de prueba depende de la implementación: Consulta y modifica entradas de directorio organizadas en DN, atributos y esquemas. LDAP no es Kerberos: uno accede a información de directorio; el otro maneja autenticación por tickets.
Los siguientes campos son **nombres conceptuales** utilizados en protocolos, capturas o logs. No todos aparecen con esta grafía en todos los productos: las herramientas pueden llamarlos de otra forma.
| Campo o concepto | Qué representa | Cómo usarlo al investigar |
| --- | --- | --- |
| `base DN` | Raíz de búsqueda | Comparar su valor con el flujo y la configuración aprobada de LDAP. |
| `scope` | Base/one/subtree | Comparar su valor con el flujo y la configuración aprobada de LDAP. |
| `filter` | Condición de selección | Comparar su valor con el flujo y la configuración aprobada de LDAP. |
| `attributes` | Atributos pedidos | Comparar su valor con el flujo y la configuración aprobada de LDAP. |
| `bind identity` | Identidad autenticada | Comparar su valor con el flujo y la configuración aprobada de LDAP. |
| `result code` | Estado LDAP | Comparar su valor con el flujo y la configuración aprobada de LDAP. |
| `size limit` | Límite de resultados | Comparar su valor con el flujo y la configuración aprobada de LDAP. |

**Lectura guiada:**
1. **base DN:** Raíz de búsqueda.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `scope` puede evitar atribuciones precipitadas.
2. **scope:** Base/one/subtree.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `filter` puede evitar atribuciones precipitadas.
3. **filter:** Condición de selección.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `attributes` puede evitar atribuciones precipitadas.
4. **attributes:** Atributos pedidos.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `bind identity` puede evitar atribuciones precipitadas.
5. **bind identity:** Identidad autenticada.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `result code` puede evitar atribuciones precipitadas.
6. **result code:** Estado LDAP.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `size limit` puede evitar atribuciones precipitadas.
7. **size limit:** Límite de resultados.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `base DN` puede evitar atribuciones precipitadas.

**Preguntas técnicas que cambian la interpretación:**
- Si aparece «Consulta devuelve cero por base DN incorrecta.», ¿el campo `scope` permitiría localizar el punto donde empezó?
- Si la configuración coincide con lo esperado, ¿qué otro elemento de cliente ldap y servidor de directorio podría explicar el mismo síntoma?
- Si aparece «Bind funciona pero operación MODIFY es denegada.», ¿el campo `filter` permitiría localizar el punto donde empezó?
- Si la configuración coincide con lo esperado, ¿qué otro elemento de cliente ldap y servidor de directorio podría explicar el mismo síntoma?
- Si aparece «Simple bind sin cifrado expone credenciales.», ¿el campo `attributes` permitiría localizar el punto donde empezó?
- Si la configuración coincide con lo esperado, ¿qué otro elemento de cliente ldap y servidor de directorio podría explicar el mismo síntoma?

**Decisiones de operación aplicables:**
- Exigir cifrado y controles de firma según plataforma.
- Usar cuentas de lectura limitada para integraciones.
- Validar filtros y tamaños de resultados para evitar abuso.

**Comprobación práctica sin actividad intrusiva:**
- `ldapsearch` sobre directorio de prueba autorizado.
- Verificar bind, base DN, filtro y scope.
- Revisar logs de intentos fallidos y operaciones de escritura.
- Comparar permisos de lectura anónima con política.

**Lectura del caso contextual:** Una aplicación autentica pero no encuentra grupos: LDAP busca bajo OU incorrecta. La falla es de consulta, no del password.
**Nota de alcance:** los campos de una captura pueden demostrar que un mensaje circuló, pero no que un usuario tuvo permiso, que el contenido fue seguro o que se completó toda la operación de negocio.


### 24.27 RADIUS: campos, registros y puntos de control
En RADIUS, el tipo de prueba depende de la implementación: Centraliza Authentication, Authorization y Accounting para acceso a Wi-Fi empresarial, VPN y dispositivos. No equivale a DHCP ni a Kerberos, aunque puede integrarse con identidades.
Los siguientes campos son **nombres conceptuales** utilizados en protocolos, capturas o logs. No todos aparecen con esta grafía en todos los productos: las herramientas pueden llamarlos de otra forma.
| Campo o concepto | Qué representa | Cómo usarlo al investigar |
| --- | --- | --- |
| `NAS-IP` | Equipo que solicita acceso | Comparar su valor con el flujo y la configuración aprobada de RADIUS. |
| `User-Name` | Identidad reportada | Comparar su valor con el flujo y la configuración aprobada de RADIUS. |
| `EAP method` | Método usado | Comparar su valor con el flujo y la configuración aprobada de RADIUS. |
| `Access-Request` | Solicitud AAA | Comparar su valor con el flujo y la configuración aprobada de RADIUS. |
| `Access-Accept/Reject` | Decisión | Comparar su valor con el flujo y la configuración aprobada de RADIUS. |
| `VLAN attributes` | Asignación de segmento | Comparar su valor con el flujo y la configuración aprobada de RADIUS. |
| `Accounting-Session-Id` | Correlación de sesión | Comparar su valor con el flujo y la configuración aprobada de RADIUS. |

**Lectura guiada:**
1. **NAS-IP:** Equipo que solicita acceso.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `User-Name` puede evitar atribuciones precipitadas.
2. **User-Name:** Identidad reportada.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `EAP method` puede evitar atribuciones precipitadas.
3. **EAP method:** Método usado.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `Access-Request` puede evitar atribuciones precipitadas.
4. **Access-Request:** Solicitud AAA.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `Access-Accept/Reject` puede evitar atribuciones precipitadas.
5. **Access-Accept/Reject:** Decisión.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `VLAN attributes` puede evitar atribuciones precipitadas.
6. **VLAN attributes:** Asignación de segmento.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `Accounting-Session-Id` puede evitar atribuciones precipitadas.
7. **Accounting-Session-Id:** Correlación de sesión.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `NAS-IP` puede evitar atribuciones precipitadas.

**Preguntas técnicas que cambian la interpretación:**
- Si aparece «Contraseña correcta pero grupo sin permisos para VLAN.», ¿el campo `User-Name` permitiría localizar el punto donde empezó?
- Si la configuración coincide con lo esperado, ¿qué otro elemento de nas/autenticador, servidor radius y base de identidades podría explicar el mismo síntoma?
- Si aparece «Certificado de servidor RADIUS no confiable para supplicant.», ¿el campo `EAP method` permitiría localizar el punto donde empezó?
- Si la configuración coincide con lo esperado, ¿qué otro elemento de nas/autenticador, servidor radius y base de identidades podría explicar el mismo síntoma?
- Si aparece «Accounting ausente pese a acceso concedido.», ¿el campo `Access-Request` permitiría localizar el punto donde empezó?
- Si la configuración coincide con lo esperado, ¿qué otro elemento de nas/autenticador, servidor radius y base de identidades podría explicar el mismo síntoma?

**Decisiones de operación aplicables:**
- Preferir EAP-TLS cuando sea apropiado, con validación de certificados.
- Segmentar y limitar clientes RADIUS autorizados.
- Monitorear Access-Reject anómalos sin confundirlos con ataques automáticamente.

**Comprobación práctica sin actividad intrusiva:**
- Consultar logs del servidor RADIUS y del NAS autorizado.
- Correlacionar usuario, NAS-IP, MAC y hora.
- Revisar certificado EAP-TLS y cadena de confianza donde corresponda.
- Distinguir problema de Wi-Fi radio de rechazo AAA.

**Lectura del caso contextual:** Un equipo conecta al SSID pero no recibe IP. RADIUS autorizó; el siguiente paso es revisar DHCP en VLAN asignada.
**Nota de alcance:** los campos de una captura pueden demostrar que un mensaje circuló, pero no que un usuario tuvo permiso, que el contenido fue seguro o que se completó toda la operación de negocio.


### 24.28 TFTP: campos, registros y puntos de control
En TFTP, el tipo de prueba depende de la implementación: Transfiere archivos mediante bloques y ACK simples, con mínimo estado y sin cifrado ni autenticación. Se utiliza en algunos procesos de arranque o firmware dentro de redes controladas.
Los siguientes campos son **nombres conceptuales** utilizados en protocolos, capturas o logs. No todos aparecen con esta grafía en todos los productos: las herramientas pueden llamarlos de otra forma.
| Campo o concepto | Qué representa | Cómo usarlo al investigar |
| --- | --- | --- |
| `RRQ/WRQ` | Petición de lectura/escritura | Comparar su valor con el flujo y la configuración aprobada de TFTP. |
| `filename` | Archivo solicitado | Comparar su valor con el flujo y la configuración aprobada de TFTP. |
| `mode` | octet/netascii | Comparar su valor con el flujo y la configuración aprobada de TFTP. |
| `block number` | Bloque transmitido | Comparar su valor con el flujo y la configuración aprobada de TFTP. |
| `ACK` | Confirmación de bloque | Comparar su valor con el flujo y la configuración aprobada de TFTP. |
| `TID` | ID de transferencia UDP | Comparar su valor con el flujo y la configuración aprobada de TFTP. |
| `error code` | Resultado de fallo | Comparar su valor con el flujo y la configuración aprobada de TFTP. |

**Lectura guiada:**
1. **RRQ/WRQ:** Petición de lectura/escritura.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `filename` puede evitar atribuciones precipitadas.
2. **filename:** Archivo solicitado.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `mode` puede evitar atribuciones precipitadas.
3. **mode:** octet/netascii.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `block number` puede evitar atribuciones precipitadas.
4. **block number:** Bloque transmitido.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `ACK` puede evitar atribuciones precipitadas.
5. **ACK:** Confirmación de bloque.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `TID` puede evitar atribuciones precipitadas.
6. **TID:** ID de transferencia UDP.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `error code` puede evitar atribuciones precipitadas.
7. **error code:** Resultado de fallo.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `RRQ/WRQ` puede evitar atribuciones precipitadas.

**Preguntas técnicas que cambian la interpretación:**
- Si aparece «Transferencia falla en firewall que solo permite UDP 69.», ¿el campo `filename` permitiría localizar el punto donde empezó?
- Si la configuración coincide con lo esperado, ¿qué otro elemento de cliente y servidor tftp podría explicar el mismo síntoma?
- Si aparece «Firmware incorrecto por versión mal nombrada.», ¿el campo `mode` permitiría localizar el punto donde empezó?
- Si la configuración coincide con lo esperado, ¿qué otro elemento de cliente y servidor tftp podría explicar el mismo síntoma?
- Si aparece «Servidor expuesto permite descarga de configuraciones.», ¿el campo `block number` permitiría localizar el punto donde empezó?
- Si la configuración coincide con lo esperado, ¿qué otro elemento de cliente y servidor tftp podría explicar el mismo síntoma?

**Decisiones de operación aplicables:**
- No publicar TFTP en Internet.
- Restringir por VLAN y ventana operativa.
- Verificar firma/hash de imágenes antes de instalar.

**Comprobación práctica sin actividad intrusiva:**
- Revisar que el servidor solo exponga directorio autorizado.
- Comparar hash de firmware entregado con valor oficial fuera de banda.
- Capturar RRQ/WRQ de prueba en red aislada.
- Verificar si arranque PXE o equipo legado realmente lo requiere.

**Lectura del caso contextual:** Una actualización falla aunque UDP 69 está abierto: los puertos de transferencia posteriores no pasan el firewall.
**Nota de alcance:** los campos de una captura pueden demostrar que un mensaje circuló, pero no que un usuario tuvo permiso, que el contenido fue seguro o que se completó toda la operación de negocio.


### 24.29 NDP/RA: campos, registros y puntos de control
En NDP/RA, el tipo de prueba depende de la implementación: Permite descubrir routers y vecinos, resolver direcciones L2 y autoconfigurar IPv6. No utiliza ARP y algunas funciones se complementan con DHCPv6.
Los siguientes campos son **nombres conceptuales** utilizados en protocolos, capturas o logs. No todos aparecen con esta grafía en todos los productos: las herramientas pueden llamarlos de otra forma.
| Campo o concepto | Qué representa | Cómo usarlo al investigar |
| --- | --- | --- |
| `RS` | Solicita router | Comparar su valor con el flujo y la configuración aprobada de NDP/RA. |
| `RA` | Anuncia prefijos/router | Comparar su valor con el flujo y la configuración aprobada de NDP/RA. |
| `NS` | Consulta vecino | Comparar su valor con el flujo y la configuración aprobada de NDP/RA. |
| `NA` | Anuncia vecino | Comparar su valor con el flujo y la configuración aprobada de NDP/RA. |
| `prefix` | Prefijo IPv6 | Comparar su valor con el flujo y la configuración aprobada de NDP/RA. |
| `router lifetime` | Vida del anuncio de ruta | Comparar su valor con el flujo y la configuración aprobada de NDP/RA. |
| `source LL address` | MAC informada | Comparar su valor con el flujo y la configuración aprobada de NDP/RA. |

**Lectura guiada:**
1. **RS:** Solicita router.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `RA` puede evitar atribuciones precipitadas.
2. **RA:** Anuncia prefijos/router.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `NS` puede evitar atribuciones precipitadas.
3. **NS:** Consulta vecino.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `NA` puede evitar atribuciones precipitadas.
4. **NA:** Anuncia vecino.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `prefix` puede evitar atribuciones precipitadas.
5. **prefix:** Prefijo IPv6.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `router lifetime` puede evitar atribuciones precipitadas.
6. **router lifetime:** Vida del anuncio de ruta.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `source LL address` puede evitar atribuciones precipitadas.
7. **source LL address:** MAC informada.
   - En un incidente, este atributo ayuda a separar la causa del síntoma. Revisarlo junto con `RS` puede evitar atribuciones precipitadas.

**Preguntas técnicas que cambian la interpretación:**
- Si aparece «Router Advertisement falso altera gateway en segmento.», ¿el campo `RA` permitiría localizar el punto donde empezó?
- Si la configuración coincide con lo esperado, ¿qué otro elemento de host ipv6, router, vecinos podría explicar el mismo síntoma?
- Si aparece «Host IPv6 obtiene ruta pero no DNS esperado.», ¿el campo `NS` permitiría localizar el punto donde empezó?
- Si la configuración coincide con lo esperado, ¿qué otro elemento de host ipv6, router, vecinos podría explicar el mismo síntoma?
- Si aparece «Reglas bloquean ICMPv6 Neighbor Solicitation.», ¿el campo `NA` permitiría localizar el punto donde empezó?
- Si la configuración coincide con lo esperado, ¿qué otro elemento de host ipv6, router, vecinos podría explicar el mismo síntoma?

**Decisiones de operación aplicables:**
- Controlar quién puede enviar RA en accesos.
- Mantener inventario IPv6 real, incluso si se prioriza IPv4.
- No asumir que apagar DHCPv6 desactiva IPv6.

**Comprobación práctica sin actividad intrusiva:**
- `ip -6 addr`, `ip -6 route` y `ip -6 neigh` en Linux.
- Revisar anuncios RA desde routers autorizados.
- Verificar RA Guard en switches cuando corresponda.
- Comprobar DHCPv6 y RDNSS según política.

**Lectura del caso contextual:** Un equipo navega por IPv4 pero no por IPv6. Un firewall bloquea Neighbor Advertisement; el problema no está en DNS.
**Nota de alcance:** los campos de una captura pueden demostrar que un mensaje circuló, pero no que un usuario tuvo permiso, que el contenido fue seguro o que se completó toda la operación de negocio.


