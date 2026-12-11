# Computación en la nube, servicios cloud y virtualización

**Guía técnica de estudio | Infraestructura, redes, sistemas y Blue Team / SOC**

**Mi guia de estudio de la certificacion Cisco Certified Support Technician (CCST) Cybersecurity, la certificacion base de  **
> La nube no significa que los datos estén flotando en Internet. Significa que usamos recursos informáticos alojados y administrados mediante infraestructura física real, automatización y una forma particular de entregar servicios. Entender ese detalle cambia por completo cómo pensamos la arquitectura, los costos y la seguridad.

## Índice

1. [El punto de partida: qué es realmente la nube](#1-el-punto-de-partida-qué-es-realmente-la-nube)
2. [Historia de la computación en la nube](#2-historia-de-la-computación-en-la-nube)
3. [Las cinco características de la nube según NIST](#3-las-cinco-características-de-la-nube-según-nist)
4. [Cómo funciona un centro de datos](#4-cómo-funciona-un-centro-de-datos)
5. [Virtualización: la tecnología detrás de gran parte de la nube](#5-virtualización-la-tecnología-detrás-de-gran-parte-de-la-nube)
6. [Hipervisores de tipo 1 y tipo 2](#6-hipervisores-de-tipo-1-y-tipo-2)
7. [Máquinas virtuales: recursos, discos, redes y ciclo de vida](#7-máquinas-virtuales-recursos-discos-redes-y-ciclo-de-vida)
8. [Virtualización de redes, almacenamiento y escritorios](#8-virtualización-de-redes-almacenamiento-y-escritorios)
9. [Contenedores: una forma distinta de aislar aplicaciones](#9-contenedores-una-forma-distinta-de-aislar-aplicaciones)
10. [Docker, imágenes, registros y Kubernetes](#10-docker-imágenes-registros-y-kubernetes)
11. [Nube pública, privada, comunitaria, híbrida y multicloud](#11-nube-pública-privada-comunitaria-híbrida-y-multicloud)
12. [IaaS, PaaS y SaaS](#12-iaas-paas-y-saas)
13. [Serverless, FaaS y servicios administrados](#13-serverless-faas-y-servicios-administrados)
14. [Regiones, zonas de disponibilidad y edge](#14-regiones-zonas-de-disponibilidad-y-edge)
15. [Cómputo: cómo elegir dónde ejecutar una carga](#15-cómputo-cómo-elegir-dónde-ejecutar-una-carga)
16. [Almacenamiento: objetos, bloques y archivos](#16-almacenamiento-objetos-bloques-y-archivos)
17. [Bases de datos y analítica en la nube](#17-bases-de-datos-y-analítica-en-la-nube)
18. [Redes cloud: VPC, VNet, subredes, rutas y acceso](#18-redes-cloud-vpc-vnet-subredes-rutas-y-acceso)
19. [Balanceo, escalado, caché y CDN](#19-balanceo-escalado-caché-y-cdn)
20. [Identidades, IAM y modelo de responsabilidad compartida](#20-identidades-iam-y-modelo-de-responsabilidad-compartida)
21. [Seguridad de la nube: riesgos y controles](#21-seguridad-de-la-nube-riesgos-y-controles)
22. [Logs, monitoreo, detecciones y SOC cloud](#22-logs-monitoreo-detecciones-y-soc-cloud)
23. [Alta disponibilidad, resiliencia, backup y recuperación](#23-alta-disponibilidad-resiliencia-backup-y-recuperación)
24. [Costos, facturación y FinOps](#24-costos-facturación-y-finops)
25. [Migración, modernización y arquitecturas híbridas](#25-migración-modernización-y-arquitecturas-híbridas)
26. [Infraestructura como código y automatización](#26-infraestructura-como-código-y-automatización)
27. [Arquitecturas modernas y patrones de diseño](#27-arquitecturas-modernas-y-patrones-de-diseño)
28. [Historia de incidentes y lecciones de seguridad cloud](#28-historia-de-incidentes-y-lecciones-de-seguridad-cloud)
29. [Casos completos resueltos](#29-casos-completos-resueltos)
30. [Cómo aplicaría estos conocimientos en el día a día](#30-cómo-aplicaría-estos-conocimientos-en-el-día-a-día)
31. [Glosario comentado](#31-glosario-comentado)
32. [Mapas conceptuales finales](#32-mapas-conceptuales-finales)
33. [Servicios equivalentes en AWS, Azure y Google Cloud](#33-servicios-equivalentes-en-aws-azure-y-google-cloud)
34. [Dudas técnicas frecuentes y sus respuestas](#34-dudas-técnicas-frecuentes-y-sus-respuestas)
35. [Fuentes y documentación](#35-fuentes-y-documentación)

---

## 1. El punto de partida: qué es realmente la nube

La **computación en la nube** (*cloud computing*) es una forma de obtener recursos de tecnología —servidores, almacenamiento, redes, bases de datos, plataformas y aplicaciones— a través de una infraestructura que permite solicitarlos según necesidad, configurarlos rápidamente y medir su consumo.

La definición formal de NIST SP 800-145 destaca que se trata de acceso de red ubicuo y conveniente, bajo demanda, a un conjunto compartido de recursos configurables que pueden aprovisionarse y liberarse con rapidez y una gestión relativamente baja por parte del usuario del servicio.

Conviene separar tres cosas:

- **Internet**: una red global que permite comunicación entre sistemas. No es sinónimo de nube.
- **Centro de datos**: instalación física con equipos, energía, refrigeración y comunicaciones. Puede alojar sistemas tradicionales o servicios cloud.
- **Nube**: modelo operativo y comercial de entrega de recursos. Usa centros de datos y redes, pero también automatización, autoservicio, agrupación de recursos y medición.

### Un ejemplo fácil de imaginar

Una organización necesita publicar una aplicación durante una feria de tres días. Con infraestructura propia debería comprar o reutilizar servidores, preparar el sistema operativo, configurar la red y mantener esos equipos cuando termine el evento. Con un servicio cloud puede crear instancias, desplegar la aplicación, escalar durante la feria y retirar los recursos después. Esto no garantiza que siempre salga más barato: depende del diseño, la transferencia de datos, el almacenamiento y la forma de facturación.

El punto importante no es dónde está físicamente el servidor, sino **cómo se entrega y administra el servicio**.

### Nube y alojamiento tradicional no son exactamente lo mismo

Tener un sitio en un servidor externo no significa automáticamente que cumple las características de cloud computing. Un servidor dedicado alquilado por contrato fijo puede ofrecer alojamiento remoto, pero carecer de autoservicio, elasticidad o recursos agrupados. Tampoco una empresa necesita usar Internet pública para que su entorno sea cloud: puede tener una nube privada accesible solo mediante redes corporativas.

### Qué problemas intenta resolver

La nube suele ayudar cuando aparecen situaciones como estas: demanda variable, proyectos de corta duración, necesidad de desplegar rápido en distintas regiones, servicios administrados, recuperación ante desastres o dificultad para mantener infraestructura física. También introduce nuevas dependencias: conectividad, control del proveedor, costos variables y riesgo de configuraciones equivocadas.

En una investigación de seguridad importa especialmente reconocer **qué empresa o equipo controla cada capa**: un analista puede tener visibilidad sobre la cuenta, la máquina virtual y los logs de aplicación, pero no sobre el hipervisor o los switches físicos del proveedor.

---

## 2. Historia de la computación en la nube

La idea de compartir capacidad informática es anterior a los servicios cloud modernos.

### Décadas de 1960 y 1970: tiempo compartido y computación centralizada

En los grandes sistemas informáticos de esa época aparecieron los modelos de *time-sharing*. Varias personas podían usar capacidad de un mismo computador central a través de terminales. No era la nube actual, pero ya existía un principio importante: **no todo usuario necesita poseer físicamente el equipo donde se ejecuta su trabajo**.

La virtualización también comenzó a desarrollarse en grandes sistemas IBM, especialmente con soluciones de la familia CP/CMS y VM. Estas tecnologías permitían compartir el hardware entre entornos separados, un antecedente clave de los hipervisores actuales.

### Décadas de 1980 y 1990: redes corporativas y máquinas virtuales

La expansión de redes, servidores más accesibles y arquitecturas cliente-servidor llevó muchas aplicaciones a centros de datos propios. Hacia fines de la década de 1990, la virtualización de servidores x86 ganó protagonismo. Permitía consolidar varios sistemas en un equipo físico y mejorar el aprovechamiento de capacidad.

### Años 2000: servicios entregados por Internet

El crecimiento de aplicaciones web, la automatización y los centros de datos de gran escala prepararon el terreno para los proveedores modernos. Salesforce ayudó a popularizar la idea de consumir software como servicio. Amazon Web Services lanzó S3 y EC2 en 2006, hitos importantes para el almacenamiento de objetos y la infraestructura bajo demanda.

### Década de 2010: estandarización, contenedores y cloud nativo

NIST publicó la definición SP 800-145 en 2011. Al mismo tiempo, la nube se volvió más diversa: proveedores públicos, nubes privadas, plataformas administradas, contenedores, aplicaciones distribuidas y servicios sin administración directa de servidores. Docker popularizó herramientas de contenedores en 2013 y Kubernetes comenzó como proyecto público en 2014.

### Década de 2020: identidades, multicloud, resiliencia y servicios de IA

La discusión dejó de ser solamente «¿subimos servidores a la nube?». Ahora también incluye gobierno de identidades, soberanía de datos, entornos híbridos, infraestructura como código, seguridad de cadenas de suministro, observabilidad, costo operativo y servicios administrados de inteligencia artificial.

En términos defensivos, la evolución es clara: antes una investigación podía centrarse en discos y logs de servidores propios; hoy muchas veces depende de **registros del plano de control, identidades federadas, llamadas API y eventos de servicios que no administramos directamente**.

---

## 3. Las cinco características de la nube según NIST

NIST describe cinco propiedades esenciales. No son cinco productos ni cinco pasos de instalación, sino características del modelo.

| Característica | Qué significa | Ejemplo concreto |
|---|---|---|
| Autoservicio bajo demanda | El consumidor puede solicitar recursos sin intervención manual del proveedor en cada operación | Crear una máquina virtual desde una consola o API |
| Acceso amplio por red | Los servicios están disponibles a través de mecanismos de red estándar | Acceder desde una notebook, una aplicación o una oficina remota |
| Agrupación de recursos | El proveedor reúne capacidad para varios consumidores, con separación lógica | Distintos clientes utilizan infraestructura física compartida |
| Elasticidad rápida | Es posible ampliar o reducir capacidad según la demanda | Pasar de dos a diez instancias durante una campaña |
| Servicio medido | El uso puede medirse y registrarse | Facturación por tiempo de cómputo, almacenamiento o solicitudes |

### Elasticidad no equivale a escalabilidad

La **escalabilidad** indica que un sistema puede manejar más trabajo aumentando recursos. La **elasticidad** agrega la capacidad de ajustar esos recursos según cambios en la demanda, idealmente de forma automática y reversible.

Una aplicación que soporta 10.000 usuarios porque compramos un servidor enorme puede ser escalable. Si además aumenta instancias cuando sube la carga y las reduce cuando baja, incorpora elasticidad.

### Agrupación de recursos y multitenencia

En muchos servicios públicos distintos clientes comparten infraestructura subyacente. El proveedor debe asegurar aislamiento entre ellos. Eso no significa que sus datos se mezclen deliberadamente; significa que la separación se realiza mediante virtualización, controles de acceso, redes y otros mecanismos técnicos.

No todos los servicios tienen el mismo grado de multitenencia, y algunas ofertas permiten hardware dedicado.

### Servicio medido: lo que no se usa también puede costar

Un disco reservado y sin archivos puede seguir facturándose. Una IP pública, una copia de seguridad o un balanceador pueden generar cargos incluso cuando la aplicación principal no está recibiendo visitas. Medir uso no implica que el cobro sea siempre por segundo: cada servicio establece sus unidades y condiciones.

---

## 4. Cómo funciona un centro de datos

Detrás de una instancia cloud hay equipos físicos. Un centro de datos combina racks, servidores, procesadores, RAM, discos, switches, routers, energía, UPS, generadores, enfriamiento, controles de acceso físico y conexiones redundantes.

### Recorrido de una solicitud

```mermaid
flowchart TD
    U[Usuario o aplicación] --> N[Red e Internet o conexión privada]
    N --> E[Entrada del proveedor]
    E --> L[Balanceador o servicio de entrada]
    L --> C[Capacidad de cómputo]
    C --> D[(Datos y almacenamiento)]
    C --> O[Logs y métricas]
```

El dibujo está simplificado. En una arquitectura real puede haber DNS, CDN, firewalls, proxies, puertas de enlace, múltiples zonas y redes internas.

### Plano de control y plano de datos

Esta diferencia merece atención porque aparece constantemente en cloud security.

- **Plano de control** (*control plane*): interfaces y API mediante las cuales se crean, modifican o eliminan recursos. Por ejemplo, asignar permisos, crear una VM o habilitar un bucket.
- **Plano de datos** (*data plane*): tráfico y operaciones sobre los recursos ya existentes. Por ejemplo, una consulta HTTP a la aplicación o una lectura de archivos almacenados.

Una credencial comprometida del plano de control puede permitir al atacante modificar infraestructura, aunque no tenga acceso inicial al servidor que ejecuta la aplicación. Por eso hay que monitorear **acciones administrativas y actividad de datos**, según lo que soporte cada servicio.

### Resiliencia física

Los centros de datos usan redundancia para reducir fallas: fuentes de alimentación, enlaces, dispositivos de red, almacenamiento y mecanismos de reemplazo. Pero redundancia del proveedor no significa automáticamente que **una aplicación individual** tenga alta disponibilidad. Si todas las instancias de una empresa dependen de una sola zona, esa decisión puede dejarla expuesta a una interrupción localizada.

---

## 5. Virtualización: la tecnología detrás de gran parte de la nube

La **virtualización** crea una representación lógica de recursos físicos: máquinas, redes, discos, memoria, dispositivos o entornos de ejecución. Su objetivo es desacoplar lo que ve el sistema invitado de la implementación física que lo sostiene.

En virtualización de servidores, un hipervisor permite ejecutar varias **máquinas virtuales (VM)** sobre un mismo host físico. Cada VM suele tener un sistema operativo invitado, memoria asignada, CPU virtual, discos virtuales y una interfaz de red virtual.

```mermaid
flowchart TB
    H[Servidor físico: CPU, RAM, disco y NIC] --> V[Hipervisor]
    V --> A[VM 1: Linux + aplicación]
    V --> B[VM 2: Windows + servicio]
    V --> C[VM 3: Linux + base de datos]
```

### Qué se virtualiza realmente

- **vCPU:** exposición de capacidad de procesamiento virtual. Una vCPU no equivale universalmente a un núcleo físico dedicado.
- **Memoria:** RAM presentada a la VM; el hipervisor administra el mapeo físico.
- **Disco:** puede ser un archivo, un volumen lógico o almacenamiento conectado remotamente.
- **Red:** una interfaz virtual se vincula con switches, bridges u otras construcciones de red.
- **Dispositivos:** algunos se emulan y otros se exponen mediante técnicas de paravirtualización o asignación directa.

### Virtualizar no es lo mismo que ir a la nube

Puedo instalar VirtualBox en mi computadora, crear tres VMs y no tener ninguna nube. Tengo virtualización local. Para ofrecer un entorno cloud hacen falta otras capas: aprovisionamiento, catálogos de servicios, API, automatización, recursos compartidos y medición, entre otras.

En sentido contrario, una solución cloud puede utilizar contenedores o hardware dedicado en lugar de presentar siempre una VM tradicional al usuario.

### Consolidación y aislamiento

La consolidación permite aprovechar mejor servidores físicos que antes pasaban buena parte del día sin utilizar toda su capacidad. El aislamiento intenta evitar que una carga afecte a otra. Sin embargo, ningún mecanismo es una garantía absoluta: fallas del hipervisor, configuraciones incorrectas, ataques de canal lateral y dispositivos mal aislados pueden crear riesgos.

---

## 6. Hipervisores de tipo 1 y tipo 2

Un **hipervisor** o *virtual machine monitor* administra la ejecución de máquinas virtuales.

### Tipo 1: sobre la infraestructura física

Se denomina habitualmente *bare-metal*. El entorno de virtualización corre directamente sobre el hardware o sobre una arquitectura de sistema especializada para esa función. Ejemplos: VMware ESXi, Microsoft Hyper-V en su función de hipervisor y Xen.

**KVM requiere una precisión:** se integra al kernel Linux y transforma al sistema Linux en una plataforma de virtualización. Suele clasificarse entre las soluciones de virtualización de servidor de tipo 1, aunque no encaja perfectamente en la simplificación visual «hipervisor y nada más entre él y el hardware».

Se usa en centros de datos porque permite administrar múltiples hosts, redes y máquinas virtuales con herramientas adecuadas.

### Tipo 2: sobre un sistema operativo anfitrión

En esta categoría se suelen ubicar soluciones como Oracle VirtualBox y VMware Workstation. El programa utiliza servicios del sistema operativo host para operar. Es útil para entornos de estudio y desarrollo, aunque la separación exacta de componentes varía según producto.

```text
TIPO 1 (esquema conceptual)
Hardware físico
    └── Capa de virtualización
          ├── VM A
          ├── VM B
          └── VM C

TIPO 2 (esquema simplificado)
Hardware físico
    └── Sistema operativo anfitrión
          └── Software de virtualización
                ├── VM A
                └── VM B
```

### ¿Cuál es mejor?

No existe una respuesta única. Para un laboratorio personal, VirtualBox puede ser suficiente. En una plataforma empresarial, importan soporte, automatización, migración, almacenamiento, alta disponibilidad, compatibilidad y políticas de licenciamiento. En cloud público, el proveedor decide gran parte de esa capa y el consumidor opera sobre las abstracciones disponibles.

---

## 7. Máquinas virtuales: recursos, discos, redes y ciclo de vida

Una VM se parece a una computadora completa desde el punto de vista del sistema invitado. Eso permite instalar sistemas operativos diferentes sobre el mismo host, probar software aislado y crear servicios sin adquirir equipos físicos para cada uno.

### Ciclo de vida habitual

1. Elegir una imagen base o plantilla.
2. Definir CPU, RAM y almacenamiento.
3. Crear interfaces virtuales y vincularlas a una red.
4. Iniciar e instalar o terminar de configurar el sistema.
5. Aplicar actualizaciones y controles de seguridad.
6. Registrar monitoreo y backups.
7. Ajustar recursos, apagar, clonar, migrar o eliminar cuando corresponda.

### Imagen, clon, snapshot y backup

Estos términos se mezclan seguido, pero cumplen funciones distintas:

| Concepto | Para qué sirve | Cuidado principal |
|---|---|---|
| Imagen | Crear nuevas instancias desde una base conocida | No incluir secretos o configuraciones inseguras |
| Clon | Duplicar una VM o su configuración | Evitar duplicar identidades y claves sin control |
| Snapshot | Capturar un estado recuperable de componentes de la VM | No asumir que sustituye un backup independiente |
| Backup | Conservar copias para restauración | Probar recuperación y aislar copias ante ransomware |
| Live migration | Mover una VM en ejecución entre hosts compatibles | Requiere soporte de red, almacenamiento y plataforma |

### Un snapshot no es una estrategia completa de recuperación

Un snapshot puede depender del almacenamiento original. Si el host, la cabina o las credenciales de administración se comprometen, también podría perderse el snapshot. Un plan serio necesita copias protegidas, retención, restauraciones probadas y objetivos claros.

### Oversubscription y rendimiento

El administrador puede asignar recursos virtuales cuya suma supere determinados recursos físicos disponibles, confiando en que todas las VMs no consumirán el máximo al mismo tiempo. Esto mejora utilización, pero puede causar contención. En análisis de rendimiento aparecen conceptos como CPU ready time, latencia de disco, memoria intercambiada y cuellos de botella de red.

### Ejemplo resuelto: elegir una VM para una aplicación

**Escenario:** una web interna necesita 2 vCPU, 4 GiB de RAM y 60 GiB de disco. Los empleados ingresan durante horario de oficina. Se requiere actualizaciones mensuales, acceso privado y backup diario.

Una configuración razonable para empezar sería una VM de capacidad cercana a esos requisitos, disco persistente y red sin exposición pública directa. El servidor podría estar detrás de una VPN o red corporativa. Configuraría autenticación administrada, monitoreo, backups diarios y un mecanismo de actualización. No duplicaría inmediatamente la VM si el servicio tolera interrupciones y la organización tiene presupuesto limitado; la decisión de alta disponibilidad dependería de su importancia real.

**Conclusión:** el tamaño de la VM es solo una decisión. La seguridad y continuidad dependen de la red, identidad, operación y recuperación tanto como de la CPU y RAM.

---

## 8. Virtualización de redes, almacenamiento y escritorios

La virtualización no termina en las máquinas.

### Redes virtuales

Una red virtual desacopla la topología lógica de parte de la infraestructura física. Puede incluir switches virtuales, segmentos, interfaces, reglas de filtrado, routers y redes superpuestas (*overlay*). Esto facilita aislar entornos de producción, pruebas y administración.

**VLAN** y **VXLAN** no significan lo mismo: VLAN identifica segmentos de capa 2 en redes compatibles; VXLAN encapsula tráfico de capa 2 sobre redes IP y permite construir redes superpuestas a mayor escala. No es necesario usar VXLAN en todas las plataformas.

### Almacenamiento virtualizado

Puede presentar varios discos como una única capacidad lógica, organizar volúmenes, replicar datos o abstraer dispositivos. Tecnologías como SAN, NAS, volúmenes lógicos y sistemas distribuidos tienen propósitos diferentes. La pregunta clave es: **qué ve la aplicación y qué administra el sistema de almacenamiento por debajo**.

### Virtual Desktop Infrastructure (VDI)

En VDI el escritorio del usuario se ejecuta en infraestructura centralizada y se accede remotamente. No equivale automáticamente a SaaS: puede ser un entorno privado operado por la organización o consumirse como un servicio administrado.

En seguridad, VDI aporta centralización, pero obliga a cuidar autenticación, perfiles, datos copiados, acceso remoto, imágenes base y visibilidad de sesiones.

### Network Functions Virtualization (NFV)

Permite implementar ciertas funciones que antes necesitaban dispositivos físicos dedicados —como firewalls, routers o balanceadores— en software sobre infraestructura estandarizada. No reemplaza todas las necesidades de hardware, pero modifica el modo de desplegar y administrar servicios de red.

---

## 9. Contenedores: una forma distinta de aislar aplicaciones

Los contenedores empaquetan procesos y sus dependencias para ejecutarlos de forma consistente. A diferencia de una VM tradicional, los contenedores suelen **compartir el kernel del sistema operativo anfitrión**. En Linux utilizan mecanismos como namespaces y cgroups para separación y control de recursos.

```mermaid
flowchart LR
    subgraph VM[Enfoque con máquinas virtuales]
       H1[Hardware] --> HV[Hipervisor]
       HV --> G1[SO invitado + app A]
       HV --> G2[SO invitado + app B]
    end
    subgraph CT[Enfoque con contenedores]
       H2[Hardware] --> OS[SO anfitrión + runtime]
       OS --> C1[Contenedor app A]
       OS --> C2[Contenedor app B]
    end
```

### ¿Los contenedores son máquinas virtuales livianas?

Es una comparación útil para empezar, pero técnicamente incompleta. Una VM virtualiza un entorno de máquina y suele incluir un SO invitado completo. Un contenedor aísla procesos y empaqueta dependencias, pero comparte componentes esenciales del host. Algunos sistemas ejecutan contenedores dentro de VMs por razones de aislamiento o compatibilidad.

### Imagen y contenedor no son sinónimos

Una **imagen** contiene capas y metadatos necesarios para crear una instancia. Un **contenedor** es una ejecución concreta basada en esa imagen. Una misma imagen puede originar muchos contenedores.

### ¿Qué gana una empresa?

Despliegues consistentes, empaquetado reproducible, separación de componentes y menor carga de un SO invitado completo por aplicación en numerosos escenarios. Pero suma cuestiones nuevas: imágenes vulnerables, permisos del runtime, secretos, registros de imágenes, redes entre servicios y actualizaciones frecuentes.

### Ejemplo: tres servicios de una aplicación

Una web puede dividirse en `frontend`, `api` y `worker`. Cada componente se empaqueta en una imagen distinta, se actualiza por separado y se comunica mediante servicios de red definidos. La base de datos puede permanecer en una plataforma administrada. Esto facilita cambios parciales, pero incrementa la importancia de observabilidad y políticas entre componentes.

---

## 10. Docker, imágenes, registros y Kubernetes

**Docker** popularizó un conjunto de herramientas para crear, distribuir y ejecutar contenedores. No es sinónimo de contenedor: existen otros runtimes y estándares como OCI (*Open Container Initiative*).

### Dockerfile e imagen

Un `Dockerfile` declara los pasos para construir una imagen. Conviene utilizar bases confiables, versiones controladas, dependencias actualizadas, usuario sin privilegios y no guardar credenciales en capas de imagen.

Ejemplo pedagógico de una aplicación estática, sin secretos:

```dockerfile
FROM nginx:stable-alpine
COPY ./sitio/ /usr/share/nginx/html/
EXPOSE 80
```

Esto describe una imagen con Nginx y archivos estáticos. **No implica** que la aplicación sea segura por defecto ni que el puerto publicado quede automáticamente protegido. Para producción hay que revisar actualizaciones, políticas de red, TLS, configuración y necesidad real de exponer el servicio.

### Registro de imágenes

Un *registry* permite almacenar y distribuir imágenes. La seguridad incluye control de acceso, análisis de vulnerabilidades, procedencia y firmas. Una etiqueta como `latest` cambia con el tiempo; para despliegues reproducibles suele convenir fijar versiones o identificadores inmutables.

### Kubernetes: orquestación, no hipervisor

Kubernetes gestiona aplicaciones en contenedores a través de recursos como Pods, Deployments, Services y ConfigMaps. Ayuda a programar ejecuciones, recrear contenedores, escalar y exponer servicios. No elimina la necesidad de entender nodos, identidad, red, almacenamiento y seguridad.

- **Pod:** unidad de despliegue; puede contener uno o más contenedores asociados.
- **Deployment:** declara un estado deseado para Pods replicados y controla actualizaciones.
- **Service:** proporciona una abstracción estable para alcanzar aplicaciones.
- **Ingress/Gateway:** mecanismos para enrutar tráfico de entrada, según controladores y recursos utilizados.
- **Secret:** recurso para datos sensibles; requiere RBAC y protección del almacenamiento. No significa cifrado extremo a extremo automático.
- **Namespace:** agrupación lógica; no reemplaza por sí sola controles fuertes de aislamiento.

### Ejemplo de Deployment explicado

```yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: pagina-interna
spec:
  replicas: 2
  selector:
    matchLabels:
      app: pagina-interna
  template:
    metadata:
      labels:
        app: pagina-interna
    spec:
      containers:
        - name: web
          image: nginx:1.27-alpine
          ports:
            - containerPort: 80
          resources:
            requests:
              cpu: "100m"
              memory: "64Mi"
            limits:
              cpu: "500m"
              memory: "256Mi"
```

Este manifiesto declara dos réplicas de un servidor web y límites básicos de recursos. La versión de imagen es ilustrativa y debe actualizarse a una versión soportada antes de cualquier despliegue real. Faltan controles habituales de producción, por ejemplo una política de seguridad del contenedor, restricciones de escritura, manejo de secretos y exposición controlada.

### Lo que suele generar confusión

Kubernetes puede recrear un Pod fallido, pero **no garantiza que una base de datos esté intacta**. Escalar réplicas no resuelve por sí solo problemas de rendimiento de una base de datos. Y que haya dos Pods tampoco significa que sobrevivan a la caída de una zona si ambos quedaron programados en la misma zona.

---

## 11. Nube pública, privada, comunitaria, híbrida y multicloud

Acá aparece una de las confusiones más comunes. **Los tipos de despliegue** describen quién utiliza y cómo se organiza la infraestructura. **Los modelos de servicio** describen cuánto de la plataforma administra cada parte. No son clasificaciones intercambiables.

### Nube pública

La infraestructura es ofrecida para uso abierto por un proveedor cloud. Puede existir separación lógica entre muchos clientes, mecanismos de aislamiento y servicios dedicados según contrato. Ejemplos conocidos de proveedores incluyen AWS, Microsoft Azure y Google Cloud.

**Ejemplo:** una empresa publica su aplicación en recursos de Azure. El proveedor opera centros de datos y servicios físicos, mientras la empresa gestiona aquello que le corresponde según el servicio elegido.

**Importante:** «pública» no significa que los datos del cliente sean públicos. Los controles de identidad, red y configuración siguen siendo decisivos.

### Nube privada

Se utiliza de manera exclusiva por una organización. Puede estar ubicada en instalaciones propias o alojada por un tercero, y puede ser administrada internamente o mediante un proveedor.

**Ejemplo:** una universidad opera una plataforma basada en OpenStack para crear VMs y redes virtuales dentro de su infraestructura. Si ofrece autoservicio, capacidad agrupada y medición, puede aproximarse al modelo de nube privada. Si solamente tiene varios servidores virtualizados, sería más correcto hablar de virtualización interna.

### Nube comunitaria

En el modelo formal de NIST, la infraestructura está destinada a una comunidad específica de organizaciones que comparten intereses, requisitos o políticas. No significa «cualquier nube donde haya usuarios organizados». Puede responder, por ejemplo, a requisitos sectoriales comunes.

### Nube híbrida

Combina dos o más infraestructuras cloud distintas que permanecen identificables y están conectadas para permitir cierta portabilidad de datos o aplicaciones. En el uso empresarial cotidiano, «híbrido» también se utiliza para describir integración entre infraestructura tradicional on-premises y servicios cloud. Conviene indicar qué definición se está usando.

**Ejemplo:** una empresa mantiene un sistema heredado en su centro de datos y usa un servicio administrado cloud para su portal. Ambos se comunican por un enlace privado o VPN; hay que administrar identidades, rutas, latencia, cifrado y recuperación.

### Multicloud

Es el uso de servicios de **más de un proveedor cloud**. No debe confundirse automáticamente con nube híbrida.

- AWS + Azure: multicloud.
- Centro de datos propio + Azure: entorno híbrido en el sentido empresarial habitual.
- AWS + una nube privada conectada: puede combinar características híbridas y multicloud, según el diseño.

**La multicloud no implica más seguridad por sí sola.** Puede aumentar complejidad, dispersar registros, multiplicar identidades y exigir habilidades sobre distintos sistemas de permisos.

### Tabla comparativa

| Modalidad | Quién la utiliza | Ventaja posible | Riesgo o dificultad |
|---|---|---|---|
| Pública | Clientes del proveedor, con aislamiento | Rapidez, oferta amplia, elasticidad | Configuración, dependencia, costos variables |
| Privada | Organización exclusiva | Mayor control sobre ciertos componentes | Operación, inversión, capacidad limitada |
| Comunitaria | Organizaciones con requisitos comunes | Políticas o servicios compartidos | Coordinación y gobierno |
| Híbrida | Infraestructuras conectadas | Migración gradual y ubicación selectiva | Identidad, red, observabilidad |
| Multicloud | Varios proveedores | Diversificación y servicios específicos | Complejidad, portabilidad, habilidades |

---

## 12. IaaS, PaaS y SaaS

NIST describe tres modelos principales de servicio. Los proveedores modernos ofrecen además categorías comerciales más específicas, pero estos tres siguen siendo la base conceptual.

### IaaS: Infrastructure as a Service

El proveedor ofrece capacidad de cómputo, red y almacenamiento configurables. El cliente controla sistemas operativos invitados, aplicaciones y buena parte de la configuración de red lógica.

**Ejemplos:** Amazon EC2, Azure Virtual Machines, Google Compute Engine.

**Escenario:** una empresa necesita instalar un sistema legado que requiere una versión concreta de Windows Server. Una VM IaaS suele ofrecer más control del entorno que una plataforma web administrada, a cambio de más tareas de mantenimiento.

### PaaS: Platform as a Service

El proveedor administra una mayor parte de la plataforma de ejecución. El cliente suele concentrarse en su aplicación, sus datos, su código y configuraciones del servicio.

**Ejemplos:** Azure App Service y determinados servicios administrados de despliegue de aplicaciones.

**Escenario:** una API necesita publicarse sin que el equipo administre directamente el sistema operativo del servidor. Con PaaS se despliega el código, se configuran variables, autenticación y escalado, mientras el proveedor administra capas subyacentes de la plataforma.

### SaaS: Software as a Service

El consumidor utiliza una aplicación completa. Generalmente no administra servidores, sistema operativo ni plataforma de ejecución.

**Ejemplos:** Microsoft 365, Google Workspace, Salesforce.

**Escenario:** una empresa utiliza correo corporativo alojado. No necesita mantener sus propios servidores de correo, pero sigue siendo responsable por cuestiones como cuentas, MFA, acceso, clasificación de información y políticas de uso.

### Comparación razonada

| Capa o tarea | IaaS | PaaS | SaaS |
|---|---|---|---|
| Instalación de sistema operativo invitado | Habitualmente cliente | Generalmente proveedor | Proveedor |
| Aplicación propia | Cliente | Cliente | Generalmente proveedor |
| Datos y permisos de acceso | Cliente, con funciones compartidas | Cliente, con funciones compartidas | Cliente, con funciones compartidas |
| Hipervisor y hardware físico | Proveedor | Proveedor | Proveedor |
| Parches del runtime | Según arquitectura | Habitualmente plataforma/proveedor | Proveedor |
| Gestión de usuarios y MFA | Cliente | Cliente | Cliente |

**Cuidado:** esta tabla expresa tendencias. La responsabilidad real depende del contrato y de las funciones concretas de cada servicio. Por ejemplo, un proveedor puede administrar el motor de una base de datos, pero dejar la configuración de acceso y la política de retención en manos del cliente.

### Historia corta resuelta: una aplicación para turnos

Una clínica necesita una agenda en línea. Tiene tres opciones:

1. **SaaS:** contratar una plataforma de turnos. Gana rapidez, pero debe evaluar privacidad de pacientes, exportación de datos, disponibilidad y contrato.
2. **PaaS:** desarrollar su agenda y desplegarla en un servicio administrado. Controla funcionalidad y datos, pero mantiene el código y necesita un equipo técnico.
3. **IaaS:** instalar la agenda en VMs. Tiene más control sobre SO y software, pero debe ocuparse además de parches y más componentes de infraestructura.

**Resultado:** ninguna opción es automáticamente la mejor. Si la prioridad es empezar rápido y existen garantías contractuales adecuadas, SaaS puede resultar conveniente. Si la agenda requiere integración muy específica, PaaS puede tener más sentido. IaaS puede ser necesario por compatibilidad o control, pero agrega trabajo.

---

## 13. Serverless, FaaS y servicios administrados

**Serverless no significa que no existan servidores.** Significa que el consumidor no administra directamente una parte importante de los servidores necesarios para ejecutar el servicio.

### FaaS: Function as a Service

Permite ejecutar funciones cuando ocurre un evento: una solicitud HTTP, un archivo nuevo, un mensaje en una cola o un horario programado.

Ejemplos: AWS Lambda, Azure Functions y Google Cloud Run functions. Las funciones pueden tener límites de duración, memoria, concurrencia, arranque y configuración que dependen del producto.

**Ejemplo:** cada vez que se sube una imagen a almacenamiento de objetos, se activa una función que genera una miniatura. La función procesa el evento y termina. Hay que considerar reintentos, idempotencia y permisos.

### Escalado y arranque en frío

Las plataformas pueden crear más instancias de ejecución ante demanda. Un *cold start* puede agregar latencia cuando se prepara un entorno nuevo. Su impacto depende del runtime, configuración y carga.

### Event-driven architecture

Una arquitectura orientada a eventos desacopla componentes: un servicio publica un evento, otros lo consumen. Esto ayuda a absorber picos y separar tareas, pero complica el seguimiento de errores y requiere diseñar duplicados, orden, reintentos y mensajes fallidos.

```mermaid
flowchart LR
    A[Archivo nuevo] --> E[Evento]
    E --> Q[Cola]
    Q --> F[Función]
    F --> S[(Resultado almacenado)]
    F --> L[Logs de ejecución]
```

### Ejemplo resuelto: función que procesa un pedido dos veces

La cola entrega dos veces un mismo evento porque el consumidor no confirmó a tiempo su procesamiento. Si la función crea una factura sin verificar un identificador único, puede duplicarla. **Solución de diseño:** idempotencia mediante un ID de operación y control de estado transaccional, con una política de reintentos y cola de mensajes fallidos. Aumentar el tiempo de espera puede disminuir algunos duplicados, pero no sustituye la idempotencia.

---

## 14. Regiones, zonas de disponibilidad y edge

Los proveedores dividen sus infraestructuras en ubicaciones y agrupaciones operativas.

- **Región:** área geográfica del proveedor que agrupa infraestructura cloud.
- **Zona de disponibilidad (AZ):** ubicación o conjunto de centros de datos con separación y mecanismos diseñados para reducir fallas correlacionadas, según proveedor.
- **Edge location:** punto de presencia próximo a usuarios o redes donde pueden prestarse servicios como caché o entrega de contenido.
- **Local zone / edge computing:** ubicaciones especiales para reducir latencia o atender restricciones de ubicación, según oferta.

### Disponibilidad y residencia de datos no son lo mismo

Poner una aplicación en varias zonas de la misma región puede mejorar tolerancia a fallas zonales, pero no equivale necesariamente a tener respaldo en otra región. A su vez, replicar datos fuera de una región puede afectar requisitos regulatorios o contractuales.

### Latencia y distancia

Una solicitud desde Córdoba a una región lejana puede tener mayor latencia que a una región cercana. Sin embargo, la distancia geográfica no alcanza para predecir rendimiento: importan rutas de red, congestión, protocolos, cachés y ubicación real de servicios.

### Ejemplo: aplicación de atención al público

Una organización prioriza continuidad y quiere tolerar la interrupción de una zona. Distribuye las instancias de la API entre dos zonas, utiliza balanceo con controles de salud y almacenamiento apropiadamente replicado. Si la base de datos no es redundante, sigue existiendo un punto único de falla. El análisis se hace **por componente**, no solamente por cantidad de zonas utilizadas.

---

## 15. Cómputo: cómo elegir dónde ejecutar una carga

Las opciones modernas incluyen VMs, plataformas web administradas, contenedores, Kubernetes, funciones, trabajos por lotes y hardware dedicado. La elección depende de control, compatibilidad, duración de ejecución y capacidades del equipo.

| Necesidad | Opción a evaluar | Por qué |
|---|---|---|
| Aplicación legacy con control de SO | VM IaaS | Permite personalizar el entorno |
| API web convencional | PaaS o contenedor administrado | Reduce tareas de infraestructura |
| Tareas breves disparadas por eventos | FaaS | Ejecución bajo demanda |
| Varios microservicios con despliegue coordinado | Contenedores / orquestador | Gestión de instancias y actualizaciones |
| Cálculo masivo puntual | Batch administrado | Programación según recursos disponibles |
| Requisitos especiales de hardware/licencia | Instancia especializada o dedicada | Compatibilidad y control |

### Escalar vertical u horizontalmente

- **Vertical:** dar más CPU o RAM a una instancia. Es sencillo hasta alcanzar límites de hardware o producto.
- **Horizontal:** agregar réplicas. Requiere que la aplicación maneje estado, sesiones y distribución del tráfico de forma adecuada.

### Aplicación stateless vs stateful

Una aplicación *stateless* no depende de memoria local persistente entre solicitudes: suele ser más fácil replicarla. Una *stateful* mantiene datos o estado que deben conservarse y coordinarse; bases de datos y colas suelen necesitar estrategias especiales de almacenamiento y consistencia.

**Ejemplo resuelto:** una web escala de dos a seis réplicas, pero algunos usuarios pierden la sesión. La causa probable es que el estado de sesión se guarda en memoria local de cada réplica. Soluciones posibles incluyen un almacén de sesión compartido o rediseñar la autenticación; fijar a los usuarios a una réplica (*sticky sessions*) puede aliviar el síntoma, pero no elimina todos los problemas de disponibilidad.

---

## 16. Almacenamiento: objetos, bloques y archivos

### Almacenamiento de objetos

Guarda objetos identificados por claves dentro de contenedores lógicos o *buckets*. Es común para archivos, backups, contenido multimedia y registros. Los metadatos forman parte importante de la gestión.

Ejemplos: Amazon S3, Azure Blob Storage y Google Cloud Storage.

**No es lo mismo que un disco montado tradicional:** la semántica y operaciones suelen utilizar API de objetos, no acceso directo de bloques.

### Almacenamiento en bloques

Presenta volúmenes que pueden conectarse a sistemas como discos. Es adecuado para sistemas operativos de VMs y cargas que necesitan un sistema de archivos administrado por el invitado.

Ejemplos: Amazon EBS y Azure Managed Disks.

### Almacenamiento de archivos

Ofrece una estructura de directorios y archivos accesible mediante protocolos como NFS o SMB, según producto. Permite compartir datos entre equipos o aplicaciones compatibles.

Ejemplos: Amazon EFS y Azure Files.

| Tipo | Unidad principal | Caso frecuente | Pregunta de seguridad |
|---|---|---|---|
| Objetos | Objeto / clave | Archivos, imágenes, backups | ¿Quién puede listar, leer o publicar objetos? |
| Bloques | Volumen | Discos de sistemas y bases | ¿Qué instancias pueden montar el volumen? |
| Archivos | Carpeta / archivo | Carpetas compartidas | ¿Qué identidad puede leer o modificar rutas? |

### Durabilidad, disponibilidad y backup

Un proveedor puede ofrecer almacenamiento altamente durable, pero eso no evita que un usuario autorizado borre un objeto por error o que una credencial comprometida elimine archivos. **Durabilidad no equivale a protección contra borrado lógico, ransomware o errores humanos.** Por eso importan versionado, retención, separación de permisos y copias independientes.

### Ejemplo resuelto: bucket expuesto por una política equivocada

Una empresa almacena reportes internos en un bucket. Un cambio permite lectura anónima de todos los objetos. El hecho de que el bucket tenga cifrado en reposo **no impide** que un visitante autorizado por esa política reciba los archivos: el servicio los descifra al responder. La corrección incluye retirar la exposición, revisar accesos históricos, evaluar datos afectados, rotar secretos cuando corresponda y establecer controles preventivos sobre políticas públicas.

---

## 17. Bases de datos y analítica en la nube

En la nube se puede ejecutar una base de datos dentro de una VM o contratar un servicio administrado. La segunda opción suele reducir tareas como instalación y mantenimiento del motor, pero no libera al cliente de modelar datos, administrar accesos y controlar costos.

### Relacionales y NoSQL

Una base **relacional** organiza entidades y relaciones mediante esquemas, tablas y consultas SQL. En sistemas distribuidos suele ser importante gestionar transacciones, replicación y consistencia. Las bases **NoSQL** agrupan distintos modelos —documentos, clave-valor, grafos o columnas— que responden a necesidades variadas. No es correcto afirmar que NoSQL es siempre más rápido o no tiene esquema.

### Data warehouse, data lake y lakehouse

- **Data warehouse:** plataforma orientada a análisis de datos estructurados o modelados.
- **Data lake:** repositorio de datos en formatos más variados, frecuentemente sobre almacenamiento de objetos.
- **Lakehouse:** combina características de lago de datos con estructuras transaccionales y herramientas analíticas.

En un SOC, esta distinción ayuda a entender por qué algunos sistemas conservan logs crudos baratos durante meses, pero solo ciertos datos normalizados están disponibles en una plataforma de consulta rápida.

### Replicación y consistencia

Que una base esté replicada no garantiza lectura inmediata de un cambio en todas las réplicas. Algunas arquitecturas permiten consistencia eventual. Hay que elegir el modelo adecuado para la aplicación: una red social puede tolerar ciertas demoras de sincronización que serían inaceptables para operaciones financieras específicas.

### Caso breve: servicio administrado no significa datos protegidos

Una base administrada recibe parches del proveedor y tiene backups automáticos. Pero un usuario con permisos demasiado amplios ejecuta un borrado masivo. La protección correcta depende de permisos mínimos, controles de cambios, restauración a un momento anterior cuando el servicio lo soporte, auditoría y validación de backups. El proveedor mantiene la plataforma, no revisa todas las decisiones funcionales de la aplicación.

---

## 18. Redes cloud: VPC, VNet, subredes, rutas y acceso

En proveedores como AWS y Azure, una red virtual (VPC o VNet) permite definir rangos de direcciones, segmentos y caminos de comunicación dentro del entorno cloud. La sintaxis exacta depende del proveedor.

### CIDR y subredes

Si una red es `10.20.0.0/16`, dispone de un espacio de direcciones mucho mayor que `10.20.10.0/24`. No todas las direcciones de una subred cloud están necesariamente disponibles para máquinas: los proveedores reservan algunas para funciones internas.

### Pública y privada

Una subred no es «pública» solo por tener una IP particular. En AWS, por ejemplo, se suele considerar pública cuando su tabla de rutas permite llegar a un Internet Gateway, pero para que una instancia sea accesible también importan su direccionamiento, filtros y políticas. En Azure los mecanismos y terminología no son idénticos.

### Componentes habituales

- **Tabla de rutas:** indica a dónde se envía el tráfico según el destino.
- **Internet Gateway o recurso equivalente:** conecta una red virtual con Internet según arquitectura del proveedor.
- **NAT Gateway:** permite determinados flujos salientes desde recursos privados sin exponerlos directamente como servidores de entrada.
- **VPN:** crea una conexión cifrada a través de redes intermedias, según configuración.
- **Conexión dedicada:** utiliza enlaces privados o contratados para conectividad híbrida; no reemplaza necesariamente el cifrado.
- **Firewall / security group / NSG:** mecanismos de control de tráfico con diferencias de estado, alcance y evaluación.
- **Load balancer:** distribuye conexiones entre destinos.
- **DNS privado:** resuelve nombres internos según las zonas y reglas configuradas.

### Ejemplo de arquitectura por capas

```mermaid
flowchart TB
    Internet --> WAF[WAF / entrada HTTPS]
    WAF --> LB[Balanceador]
    subgraph VPC[Red virtual]
       LB --> WEB[Subred de aplicaciones]
       WEB --> DB[(Subred de datos)]
       WEB --> NAT[Salida controlada]
    end
    NAT --> Internet
    ADMIN[Administración autorizada] --> VPN[VPN o acceso privado]
    VPN --> WEB
```

**Qué protege y qué no:** colocar la base en una subred privada reduce exposición directa, pero si la aplicación web tiene una vulnerabilidad que permite ejecutar consultas indebidas, el atacante puede actuar a través de la propia aplicación. La segmentación de red es una capa, no la solución completa.

### El detalle que se suele pasar por alto: egreso

Se habla mucho de controlar quién entra, pero también importa **a dónde pueden conectarse las cargas**. Un servidor comprometido con salida a cualquier destino puede facilitar comunicación C2 o transferencia no autorizada de datos. El control de egreso, DNS y proxies ayuda a reducir riesgos y mejorar trazabilidad.

---

## 19. Balanceo, escalado, caché y CDN

### Balanceadores de carga

Distribuyen solicitudes entre varios destinos y pueden aplicar comprobaciones de salud. Algunos trabajan a nivel de transporte (L4) y otros toman decisiones a nivel de aplicación (L7). Un balanceador L7 puede enrutar según nombre de host o ruta HTTP, mientras uno L4 trata conexiones usando información de red y transporte.

### Auto Scaling

Una política puede ampliar o reducir instancias de acuerdo con carga, métricas o programación. Pero **CPU al 80 % no es una señal universal de que haya que duplicar servidores**: hay que relacionar utilización con latencia, errores, saturación de dependencias y costos.

### Caché

Guarda respuestas o datos ya calculados para evitar trabajo repetido. Puede mejorar latencia y reducir carga, pero requiere gestionar caducidad e invalidación. Una caché mal configurada puede exponer datos privados si mezcla respuestas entre usuarios.

### CDN

Una Content Delivery Network distribuye contenido mediante puntos de presencia cercanos a usuarios y puede incorporar servicios de protección o filtrado según producto. No todas las solicitudes llegan al servidor de origen si la respuesta está disponible en caché.

### Caso: la web se cae aunque el frontend escala

La aplicación pasa de dos a doce instancias, pero los errores aumentan porque todas consultan una única base de datos saturada. Agregar más frontend incluso empeora la presión sobre la base. El diagnóstico se basa en tiempos de respuesta, conexiones concurrentes, consultas lentas y estado de los componentes. La solución podría incluir optimizar consultas, reducir llamadas, agregar caché apropiada o escalar la capa de datos.

---

## 20. Identidades, IAM y modelo de responsabilidad compartida

La mayoría de los problemas graves de cloud security no necesitan un atacante que «rompa» un hipervisor. A menudo comienzan con una cuenta comprometida, una clave filtrada o una política de permisos demasiado amplia.

### Identidad y acceso

IAM (*Identity and Access Management*) reúne mecanismos para identificar usuarios y servicios, autenticar solicitudes y autorizar acciones.

- **Identidad humana:** administrador, desarrollador, analista o usuario final.
- **Identidad de carga:** aplicación, VM, función o servicio que necesita acceder a otro recurso.
- **Rol:** conjunto de permisos asumible por identidades habilitadas, con semántica específica por proveedor.
- **Política:** declaración de acciones permitidas o denegadas sobre recursos, bajo condiciones.
- **MFA:** exige factores adicionales según política y sistema.
- **Federación:** permite confiar en un proveedor de identidad externo mediante protocolos compatibles.

### Autenticación no es autorización

Un usuario puede iniciar sesión correctamente y aun así carecer de permiso para borrar una base de datos. Por otro lado, si obtiene un rol administrativo demasiado amplio, la plataforma puede permitirle acciones destructivas aunque la autenticación haya sido legítima.

### Principio de mínimo privilegio

Las identidades deberían tener las acciones necesarias para cumplir su tarea, con el menor alcance y tiempo razonable. En lugar de dar permisos administrativos permanentes a una aplicación, conviene usar identidades de servicio y credenciales temporales cuando el producto lo permita.

### Modelo de responsabilidad compartida

La idea central es sencilla: **el proveedor asegura ciertas capas del servicio; el cliente mantiene responsabilidades sobre otras**. Cuanto más administrado sea el servicio, menos componentes de infraestructura administra directamente el consumidor, pero nunca desaparecen las responsabilidades sobre datos, identidad y configuración bajo su control.

```mermaid
flowchart LR
    I[IaaS: más control del cliente] --> P[PaaS: plataforma administrada]
    P --> S[SaaS: aplicación administrada]
    I --- C[Responsabilidades del cliente cambian según servicio]
    S --- D[Identidades y datos siguen requiriendo gobierno]
```

### Ejemplo: filtración de una clave API

Un desarrollador publica accidentalmente una credencial en un repositorio. Un tercero la utiliza para consultar un almacenamiento cloud. La infraestructura física del proveedor puede estar perfectamente protegida; el incidente ocurre porque la credencial habilita operaciones indebidas. La respuesta incluye revocar o rotar la clave, revisar auditoría, identificar recursos afectados y reemplazar el acceso permanente por mecanismos de identidad más seguros.

### Políticas explícitas y condiciones

Una política de acceso puede considerar no solo la acción y el recurso, sino también condiciones como identidad, origen, dispositivo, autenticación y contexto. El significado de denegaciones explícitas, herencia y combinaciones de políticas cambia según proveedor; no conviene asumir que los permisos se suman de la misma manera en todas las nubes.

---

## 21. Seguridad de la nube: riesgos y controles

### Amenazas comunes

1. Recursos expuestos accidentalmente a Internet.
2. Credenciales filtradas o robadas.
3. Permisos IAM excesivos y escalamiento de privilegios.
4. Datos mal clasificados o almacenados sin restricciones adecuadas.
5. Sistemas operativos o imágenes sin parches en IaaS.
6. API administrativas utilizadas de forma indebida.
7. Dependencias de software y contenedores vulnerables.
8. Falta de registros, retención o respuesta operativa.
9. Configuración de redes demasiado permisiva.
10. Backups accesibles con la misma identidad comprometida.

### Cifrado en tránsito y en reposo

- **En tránsito:** TLS, VPN o mecanismos equivalentes protegen comunicaciones según diseño.
- **En reposo:** cifra datos almacenados para reducir determinados riesgos físicos y de acceso a medios.

Cifrar un bucket no impide que una identidad autorizada lea datos en texto claro mediante el servicio. Por eso el cifrado necesita trabajar junto con IAM, controles de red, registros y retención.

### Gestión de claves

KMS y HSM proporcionan servicios o dispositivos para administrar material criptográfico. Hay diferencias entre claves controladas por proveedor, claves administradas por cliente y esquemas con controles externos. La decisión depende de requisitos de seguridad, recuperación y cumplimiento. **Perder una clave puede hacer irrecuperables los datos cifrados**, incluso si los bloques físicos siguen existiendo.

### CSPM, CWPP, CNAPP y CASB

Estos nombres aparecen en ofertas comerciales y documentación de seguridad:

- **CSPM:** evaluación de postura y configuraciones de cloud.
- **CWPP:** protección de cargas de trabajo, como VMs o contenedores.
- **CNAPP:** plataformas que integran varias funciones de seguridad cloud.
- **CASB:** mecanismos de visibilidad y control sobre uso de aplicaciones cloud, según implementación.

No conviene elegir una herramienta por sigla. Lo importante es saber qué problemas resuelve, qué fuentes consulta, qué acciones puede realizar y qué falsos positivos produce.

### Hardening cloud

Una línea base práctica podría incluir: MFA resistente al phishing para privilegios altos cuando sea posible, accesos temporales, políticas mínimas, logging administrativo, alertas por cambios críticos, inventario de recursos, configuraciones verificadas, backups aislados y revisión de exposiciones públicas.

### Confianza cero (Zero Trust)

Zero Trust no es «bloquear todo» ni un producto concreto. Es un enfoque donde ninguna identidad o dispositivo recibe confianza automática solo por estar dentro de una red. Las decisiones de acceso consideran identidad, contexto, política, recursos y verificación continua.

---

## 22. Logs, monitoreo, detecciones y SOC cloud

En cloud aparecen fuentes que antes no existían en una infraestructura tradicional o no estaban tan concentradas en API de administración.

### Tipos de registros

| Fuente | Qué aporta | Investigación posible |
|---|---|---|
| Auditoría de API / control plane | Quién creó, modificó o eliminó recursos | Cambios no autorizados |
| Identidad y acceso | Inicios de sesión, MFA, tokens y permisos | Cuenta comprometida |
| Red y flujos | Metadatos de comunicación | Conexiones atípicas |
| DNS y servicios de resolución | Consultas, errores o políticas | Dominios sospechosos |
| Logs de aplicaciones | Operaciones funcionales y errores | Abuso de API |
| Almacenamiento | Accesos a objetos, cuando el servicio registra esas operaciones | Posible acceso masivo |
| Seguridad de workloads | EDR, eventos del SO, runtime | Malware y persistencia |
| Kubernetes | Auditoría API, eventos y logs de cargas | Cambios en clúster |

### Ejemplo de investigación: nueva política de acceso

Un registro indica que una cuenta de automatización cambió una política IAM a las 02:17 UTC. La primera pregunta no es «¿hay un atacante?», sino **qué permiso cambió, qué identidad realizó la acción y si existía un cambio aprobado**. Después se buscan operaciones posteriores usando el permiso nuevo.

Si la cuenta normalmente solo desplegaba aplicaciones y ahora autoriza acceso amplio a almacenamiento, podría existir un escalamiento de privilegios o un error grave de automatización. La identidad y el motivo del cambio importan tanto como la API llamada.

### Qué se pierde cuando no se habilitan logs de datos

En algunos servicios, la auditoría de creación y modificación del recurso está separada de los registros de lectura de objetos o filas. Tener auditoría administrativa no asegura que podamos reconstruir exactamente qué documentos descargó una identidad. Hay que habilitar las fuentes adecuadas antes del incidente, considerando volumen, costo y privacidad.

### Consultas defensivas de ejemplo

**KQL conceptual para revisar cambios administrativos** (adaptar a tablas y esquemas del entorno):

```kql
AzureActivity
| where TimeGenerated > ago(24h)
| where OperationNameValue has_any ("write", "delete")
| project TimeGenerated, Caller, OperationNameValue, ResourceGroup, ActivityStatusValue
| order by TimeGenerated desc
```

Este ejemplo utiliza una tabla de actividad Azure, no todos los registros de acceso a datos. La coincidencia por texto `write`/`delete` es exploratoria; para una detección de producción hay que definir operaciones específicas, casos de prueba y excepciones justificadas.

**SPL conceptual para buscar cambios de recursos en registros ya ingeridos:**

```spl
index=cloud_audit earliest=-24h
| search action="*Delete*" OR action="*Remove*"
| stats count values(resource) AS resources BY actor, action
| sort -count
```

Los campos `action`, `resource` y `actor` son nombres de ejemplo de un esquema normalizado. No garantizan coincidir con un índice Splunk real. Una búsqueda no debe presentarse como funcional sin validar la normalización del entorno.

### Alertas cloud que pueden tener prioridad alta

- Creación de una nueva credencial para una identidad administrativa.
- Asignación inesperada de permisos globales.
- Desactivación de logs de auditoría o reducción de retención.
- Cambio de políticas de almacenamiento que permite lectura pública.
- Acceso anómalo a secretos.
- Creación de recursos costosos o en regiones inusuales.
- Acciones masivas de eliminación, si el contexto no las explica.

### Cómo unir eventos

Una secuencia ilustrativa puede ser:

```text
02:10Z  Inicio de sesión de cuenta privilegiada desde origen nuevo
02:13Z  Creación de clave de acceso
02:17Z  Cambio de política de almacenamiento
02:22Z  Enumeración de objetos
02:25Z  Volumen alto de descargas
```

El patrón merece respuesta prioritaria, pero hay que comprobar que las fuentes estén completas, que los campos identifican a la misma identidad y que no se trata de una operación de migración autorizada.

### Integración con SOC L1

Durante un turno, el analista debe distinguir: alerta de identidad, hallazgo de postura, vulnerabilidad de workload y posible incidente confirmado. No son categorías iguales. Un recurso público puede ser un error de configuración sin evidencia de acceso externo; una descarga masiva puede ser legítima; una clave recién creada puede ser parte de una automatización aprobada. El valor del SOC está en **reducir incertidumbre con evidencia**.

---

## 23. Alta disponibilidad, resiliencia, backup y recuperación

La disponibilidad expresa la proporción de tiempo en que un servicio cumple sus objetivos de funcionamiento. La **resiliencia** incluye capacidad de resistir, degradarse de manera controlada y recuperarse ante fallas.

### SLA, SLO y SLI

- **SLI:** indicador de un aspecto del servicio, por ejemplo proporción de solicitudes exitosas.
- **SLO:** objetivo interno o acordado para ese indicador.
- **SLA:** compromiso contractual, que puede incluir condiciones y compensaciones.

Un SLA del 99,9 % no significa que **todo el sistema empresarial** tendrá esa disponibilidad. Depende de arquitectura, dependencias, medición y cláusulas aplicables.

### RPO y RTO

- **RPO:** pérdida máxima de datos que la organización puede tolerar, expresada en tiempo.
- **RTO:** tiempo objetivo de restauración del servicio después de un incidente.

**Ejemplo resuelto:** una clínica acepta perder como máximo 15 minutos de nuevas reservas (RPO de 15 minutos) y necesita recuperar la aplicación dentro de dos horas (RTO de dos horas). Un backup nocturno no cumple el RPO por sí solo. Necesitaría replicación o backups frecuentes con garantías adecuadas, y pruebas de restauración que demuestren el RTO.

### Alta disponibilidad vs disaster recovery

Alta disponibilidad busca reducir interrupciones durante fallas habituales. Recuperación ante desastres contempla eventos mayores, como pérdida de una región, corrupción masiva o indisponibilidad extensa. Una arquitectura multi-zona puede ofrecer gran disponibilidad sin cumplir un plan de recuperación interregional.

### Patrón activo-activo y activo-pasivo

- **Activo-activo:** varias instancias o ubicaciones atienden tráfico de manera simultánea.
- **Activo-pasivo:** un entorno principal atiende, mientras otro está preparado para asumir operación.

Activo-activo puede resultar más complejo por consistencia y sincronización; activo-pasivo suele requerir procedimientos de activación y pruebas frecuentes. No se debe elegir solo por preferencia técnica.

### Backups ante ransomware

Una buena práctica es separar roles de administración, aplicar protecciones contra borrado cuando existan, cifrar y verificar copias, conservar distintas generaciones y realizar restauraciones de prueba. Las copias conectadas permanentemente con permisos de eliminación compartidos pueden ser destruidas durante un incidente.

---

## 24. Costos, facturación y FinOps

El modelo de pago por uso permite evitar determinadas compras iniciales, pero puede crear gastos inesperados. Aprender cloud incluye poder explicar una factura y relacionarla con decisiones de arquitectura.

### Qué puede generar costos

- Cómputo por tiempo, tamaño o capacidad aprovisionada.
- Discos y snapshots por capacidad almacenada.
- Bases administradas y sus réplicas.
- Transferencia de datos, especialmente egreso.
- Balanceadores, NAT y recursos de red.
- Logs, métricas, retención e ingesta en SIEM.
- Solicitudes a servicios, invocaciones y operaciones.
- Recursos reservados aunque nadie los use activamente.

### CAPEX y OPEX

**CAPEX** refiere a inversiones de capital, por ejemplo comprar infraestructura física. **OPEX** suele referirse a gastos operativos, como servicios recurrentes. En la práctica contable el tratamiento puede variar por contrato y normas, pero la distinción sirve para pensar el cambio de gastos al adoptar cloud.

### Cálculo resuelto: costo mensual simplificado

Supongamos que una VM cuesta **USD 0,08 por hora**, el disco asociado **USD 6 por mes** y el tráfico saliente facturado **USD 4 por mes**. Si funciona 30 días completos:

```text
Cómputo: 0,08 × 24 × 30 = USD 57,60
Disco:                       USD  6,00
Egreso:                      USD  4,00
-------------------------------------
Total ilustrativo:           USD 67,60
```

**Conclusión:** apagar la VM puede reducir el costo de cómputo, pero no necesariamente elimina el disco, las IP u otros recursos. Estos números son totalmente hipotéticos, no una cotización real de un proveedor.

### Costo de SIEM y retención

Un SOC puede generar grandes volúmenes de datos de bajo valor si colecta todo sin estrategia. Por ejemplo, **100 GB diarios durante 30 días suman 3000 GB de datos de entrada**, antes de considerar compresión, replicación, índices o política de retención. Eso no equivale automáticamente a 3000 GB facturados: depende de cómo cobre cada servicio.

### Prácticas FinOps

Etiquetar recursos por equipo y proyecto; definir presupuestos y alertas; apagar entornos de prueba fuera de horario; revisar recursos huérfanos; medir costos por servicio; comparar instancias y compromisos de consumo; controlar transferencia; evaluar retención. El objetivo no es gastar siempre menos, sino **relacionar el gasto con el valor y el riesgo**.

---

## 25. Migración, modernización y arquitecturas híbridas

Migrar una aplicación no significa necesariamente reescribirla. Existen estrategias diferentes según restricciones, presupuesto y valor.

### Las estrategias conocidas como “R”

En marcos de adopción aparecen clasificaciones como *rehost*, *replatform*, *refactor/re-architect*, *repurchase*, *retain* y *retire*. Algunos marcos agregan variantes o usan nombres diferentes. No hay que memorizar un número sin conocer qué decisión representa cada estrategia.

- **Rehost:** mover una carga con pocos cambios, por ejemplo una VM a IaaS.
- **Replatform:** cambiar algunos componentes, como pasar una base a un servicio administrado.
- **Refactor / re-architect:** modificar diseño para aprovechar otras capacidades.
- **Repurchase:** reemplazar una aplicación por un producto distinto, frecuentemente SaaS.
- **Retain:** conservarla en su entorno actual por motivos concretos.
- **Retire:** eliminar un sistema que ya no aporta valor.

### Dependencias ocultas

Antes de migrar se deben identificar conexiones a bases, rutas compartidas, direcciones IP codificadas, licencias, cron jobs, autenticación, latencia, certificados, integraciones externas y procesos de backup. Una aplicación puede funcionar en una VM nueva y aun así fallar porque un servicio secundario depende de una ruta local que nadie documentó.

### Landing zone

Es la base de cuentas, suscripciones, proyectos, identidad, redes, políticas, logging, presupuestos y gobierno sobre la que se despliegan cargas de trabajo. Construir una landing zone reduce la posibilidad de que cada equipo cree infraestructura sin reglas comunes.

### Ejemplo resuelto: migrar un sistema interno

Una empresa tiene una aplicación Java, una base PostgreSQL y un directorio corporativo. La web recibe tráfico moderado y tiene integraciones con otra aplicación on-premises.

**Plan razonable:** primero inventariar dependencias; configurar identidad y conectividad; decidir si la base puede pasar a un servicio administrado; probar rendimiento desde la oficina; definir backup, monitoreo y un procedimiento de regreso; migrar por fases. Si la integración local requiere latencia mínima, quizá convenga mantener parte del sistema on-premises temporalmente.

**Resultado:** la migración se decide por comportamiento del sistema, no por una regla de «todo tiene que ir a la nube».

---

## 26. Infraestructura como código y automatización

**Infrastructure as Code (IaC)** significa describir y gestionar infraestructura mediante archivos declarativos o código, con revisión y automatización. Permite reproducibilidad, controles y auditoría, aunque una plantilla incorrecta puede reproducir un error de seguridad cientos de veces.

### Declarativo vs imperativo

- **Declarativo:** especifico el estado deseado y una herramienta calcula cambios.
- **Imperativo:** describo las operaciones que deben ejecutarse.

Las soluciones reales pueden combinar ambos enfoques.

### Herramientas habituales

Terraform, OpenTofu, AWS CloudFormation, Azure Bicep, Pulumi y Ansible cubren necesidades diferentes de aprovisionamiento y configuración. No son intercambiables automáticamente.

### Ejemplo conceptual de una regla restrictiva

```hcl
# Ejemplo pedagógico de Terraform para AWS; no desplegar sin adaptar.
resource "aws_security_group" "web_interna" {
  name        = "web-interna"
  description = "Acceso HTTPS desde una red corporativa"
  vpc_id      = var.vpc_id

  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["192.0.2.0/24"]
  }
}
```

La red `192.0.2.0/24` es un rango reservado para documentación, no una red real corporativa utilizable tal cual. Faltan requisitos de versión, variables, egreso y otras decisiones. El objetivo es mostrar cómo una política de red puede quedar revisable como código.

### Git y revisión de cambios

La infraestructura debería pasar por revisiones y validaciones: detección de secretos, análisis estático, evaluación de permisos, estimación de costos y aprobación antes de aplicar cambios sensibles. **Nunca se deberían subir claves de acceso al repositorio**, tampoco para «probar algo rápido».

### Drift

El *configuration drift* ocurre cuando el estado real se separa del estado definido. Por ejemplo, un administrador abre manualmente el puerto 22 desde Internet para resolver una urgencia y olvida revertirlo. Un proceso de detección de drift debería identificar esa diferencia y ayudar a corregirla de forma controlada.

---

## 27. Arquitecturas modernas y patrones de diseño

### Monolito

Una aplicación contiene varios módulos dentro de un mismo despliegue. Puede ser una solución perfectamente válida, especialmente para equipos pequeños y problemas bien delimitados. No es sinónimo de mala arquitectura.

### Microservicios

Divide capacidades en servicios desplegables de manera independiente. Puede mejorar autonomía y escalado selectivo, pero introduce redes internas, trazabilidad distribuida, versiones de API y fallas parciales.

### Arquitectura orientada a eventos

Componentes se comunican mediante mensajes o eventos, con colas y brokers. Permite desacoplar cargas, pero exige pensar en reintentos, orden, consistencia y mensajes duplicados.

### API Gateway

Actúa como punto de entrada para varias API y puede aplicar autenticación, límites, rutas y otras políticas. No reemplaza controles internos de autorización; una API privada puede tener fallas de control de acceso entre usuarios autenticados.

### Service mesh

Introduce mecanismos para controlar y observar comunicación entre servicios, usualmente mediante componentes de proxy y control. No es necesario para toda aplicación y agrega complejidad operativa.

### Ejemplo resuelto: evolución de un e-commerce pequeño

Una tienda empieza con un monolito y una base de datos. Es una decisión razonable. Cuando aumentan ventas y equipos, separa procesamiento de pagos y notificaciones mediante una cola, mientras mantiene el catálogo integrado. No necesita reescribir todo en microservicios: puede modernizar solo las partes con motivos concretos.

**Aprendizaje:** arquitectura moderna no equivale a acumular Kubernetes, serverless y veinte servicios. Una buena solución resuelve requisitos de negocio, seguridad, disponibilidad y operación con complejidad proporcionada.

---

## 28. Historia de incidentes y lecciones de seguridad cloud

### Cambios de permisos y exposición de almacenamiento

A lo largo de la adopción masiva de cloud se hicieron frecuentes los incidentes asociados con objetos o buckets configurados para lectura pública. Estos casos mostraron que trasladar datos a un proveedor grande no garantiza que la **política de acceso** sea correcta. La seguridad depende de configuración, inventario y verificación continua.

### Capital One (2019)

El incidente de Capital One es un caso ampliamente estudiado por su relación con infraestructura cloud y acceso indebido a datos. Su análisis suele abordar una cadena de condiciones de aplicación, permisos y acceso a recursos, no un supuesto fallo genérico de «la nube». Para interpretar cualquier reconstrucción técnica es necesario distinguir hechos documentados públicamente de hipótesis o simplificaciones posteriores.

### SolarWinds y cadena de suministro (2020)

Aunque no fue simplemente un incidente de cloud computing, el compromiso de la cadena de suministro de SolarWinds ayuda a entender por qué las organizaciones deben monitorear también identidades, integraciones y sistemas de administración. Una aplicación confiable o una integración privilegiada puede convertirse en vía de acceso si se compromete la cadena que la produce o distribuye.

### Nuevas credenciales y abuso de servicios

Otro tipo de caso que aparece en reportes de seguridad es el compromiso de claves expuestas en repositorios. El acceso puede provocar consultas indebidas, creación de recursos para consumo no autorizado o manipulación de servicios. La enseñanza práctica es separar identidades, utilizar credenciales temporales, revisar permisos y monitorear facturación y eventos de control.

### Lo que aprendemos de esta historia

Los incidentes relacionados con la nube suelen cruzar varias capas: aplicación, identidad, configuración, red y operación. Una investigación madura evita caer en frases simplistas como «el proveedor fue hackeado» cuando la evidencia apunta a una credencial expuesta o una política del cliente incorrecta. Tampoco corresponde asumir que todos los incidentes son culpa del consumidor: hay responsabilidades específicas del proveedor y riesgos de plataforma que deben evaluarse.

---

## 29. Casos completos resueltos

Los siguientes casos son **escenarios sintéticos**. Los datos, empresas y eventos fueron inventados para explicar procedimientos y razonamiento técnico; no representan incidentes ejecutados ni experiencia laboral real.

### Caso 1. Una empresa debe elegir entre comprar servidores y usar cloud

**Situación.** Una pyme utiliza un sistema de facturación que necesita una VM Windows y una base de datos. El sistema funciona todo el año, requiere acceso desde dos sucursales y no puede permanecer más de cuatro horas fuera de servicio.

**Opciones.** Un servidor físico en una oficina sería controlado por la empresa, pero exigiría energía, refrigeración, conectividad, repuestos, backups, monitoreo y protección física. Una VM cloud evitaría comprar el servidor inicial, pero tendría pagos recurrentes, dependencia de conectividad y tareas de mantenimiento del sistema operativo. Una aplicación SaaS podría simplificar aún más el trabajo, si cumple requisitos de facturación e integración.

**Decisión razonada.** Primero conviene evaluar si existe un SaaS compatible con los requisitos legales y funcionales. Si no existe y el programa funciona en VM, IaaS puede ser una alternativa práctica. La decisión final necesita costos reales, RTO/RPO, requerimientos de conexión y estrategia de recuperación. No sería correcto elegir cloud únicamente porque «es más moderno».

**Conclusión.** El modelo de servicio responde a requisitos concretos. Una opción técnicamente moderna puede ser una mala elección si no cumple continuidad, integración o presupuesto.

### Caso 2. Diferenciar VM, contenedor y función

**Situación.** Tres cargas distintas:

- Un ERP legado necesita un sistema operativo específico y componentes propios.
- Una API REST recibe cientos de solicitudes por minuto y se despliega varias veces al día.
- Un proceso genera un PDF cuando se carga un pedido.

**Solución.** Para el ERP se evalúa una VM. Para la API, PaaS o contenedores administrados pueden simplificar despliegues. Para el PDF, una función bajo demanda puede ser adecuada si su tiempo de ejecución, dependencias y volumen se ajustan a los límites del proveedor.

**Conclusión.** No se trata de elegir una tecnología ganadora; se trata de separar las necesidades y no obligar a todas las cargas a usar el mismo enfoque.

### Caso 3. La nube «privada» que solo tiene VMware

**Situación.** Una organización afirma que posee una nube privada porque ejecuta 25 VMs en un clúster de virtualización.

**Análisis.** La virtualización existe, pero faltan datos para afirmar que cumple las características de cloud: ¿hay autoservicio?, ¿capacidad agrupada?, ¿medición?, ¿elasticidad?, ¿aprovisionamiento automatizado? Si todo depende de abrir un ticket y esperar una intervención manual, posiblemente sea una infraestructura virtualizada tradicional.

**Conclusión.** Virtualización puede ser un componente esencial de una nube privada, pero por sí sola no alcanza para definirla.

### Caso 4. Un recurso de almacenamiento queda expuesto

**Situación.** Un bucket con documentación interna cambia de política y permite lecturas públicas. Los archivos están cifrados en reposo.

**Evidencia sintética.**

```text
2026-09-18T10:02:00Z  identity=deploy-ci  action=UpdateBucketPolicy  resource=docs-internos
2026-09-18T10:07:33Z  identity=anonymous  action=GetObject  object=contratos/2026.pdf  status=200
2026-09-18T10:11:01Z  identity=anonymous  action=GetObject  object=manual.pdf          status=200
```

**Resolución.** Los accesos anónimos con éxito demuestran que dos objetos fueron recuperados según esos registros, suponiendo que la fuente es íntegra. El cifrado en reposo no evita esta lectura porque el servicio entrega el objeto a una solicitud autorizada por una política demasiado abierta. La prioridad es restringir acceso, preservar eventos, revisar todos los objetos afectados y determinar si hubo más consultas. No alcanza con decir «el bucket era público, entonces se robaron todos los archivos».

**Conclusión.** El problema es de autorización y configuración; el control criptográfico no sustituye el acceso mínimo.

### Caso 5. Un analista detecta uso indebido de una identidad cloud

**Datos sintéticos.**

```text
11:00Z  LoginSuccess      user=admin-operaciones origin=198.51.100.25
11:03Z  CreateAccessKey   user=admin-operaciones key=AKIA-REDACTED
11:06Z  UpdateIamPolicy   user=admin-operaciones permission=storage.fullAccess
11:12Z  ListObjects       principal=admin-operaciones container=clientes
11:14Z  GetObject         principal=admin-operaciones object=clientes/lote-a.csv
```

**Análisis.** La secuencia tiene un inicio de sesión, creación de credencial, ampliación de permisos y lectura de objetos. Es compatible con abuso de identidad privilegiada, pero antes de confirmar hay que revisar cambio autorizado, origen, MFA, dispositivo y operaciones efectivamente realizadas. El hecho de que aparezca un acceso exitoso no demuestra que la persona legítima lo realizó.

**Respuesta recomendada.** Escalar con prioridad, conservar la auditoría, coordinar validación de la cuenta y revocación de la clave si la política de respuesta lo autoriza. Determinar alcance a partir de registros de acceso a datos, no solamente de logs administrativos.

**Conclusión.** El activo central del incidente es la identidad, aunque los síntomas aparezcan en almacenamiento.

### Caso 6. Contenedores que se reinician todo el tiempo

**Situación.** Una aplicación en Kubernetes presenta errores 502. Dos Pods reinician cada pocos minutos, y uno termina con `OOMKilled`.

**Interpretación.** `OOMKilled` indica que el proceso excedió límites de memoria aplicables o que intervino la gestión de memoria del entorno, según los detalles reportados. No es una señal directa de malware. El analista revisaría límites, consumo, logs de aplicación, eventos del clúster, versión desplegada y diferencias respecto de la versión anterior.

**Resolución.** Se descubre que una nueva versión carga un archivo completo en memoria y supera el límite configurado. Se revierte el despliegue y se corrige la implementación.

**Conclusión.** Un evento de disponibilidad puede parecer una alerta de seguridad, pero la evidencia apunta a una regresión funcional. El diagnóstico evita aplicar contención innecesaria.

### Caso 7. ¿Qué pasa si se cae una zona de disponibilidad?

**Situación.** La empresa tiene tres VMs detrás de un balanceador y afirma que su aplicación es altamente disponible. Las tres están en la misma AZ.

**Análisis.** La pérdida de una VM individual puede tolerarse. La pérdida completa de esa AZ afecta a las tres VMs. Si además la base de datos vive exclusivamente allí, el servicio quedaría interrumpido.

**Resolución.** Distribuir instancias entre zonas, verificar que el balanceador tenga soporte para ese diseño, configurar almacenamiento y base de datos resilientes y probar fallos de componentes.

**Conclusión.** Multiplicar instancias no resuelve una dependencia compartida que nadie identificó.

### Caso 8. El backup existe, pero no se puede recuperar

**Situación.** Un equipo tiene copias automáticas diarias, pero nunca probó una restauración. Ante un error humano descubre que el procedimiento tarda doce horas. El RTO definido era de dos.

**Análisis.** La existencia de archivos de backup no demuestra cumplimiento de continuidad. Puede haber problemas de integridad, claves, permisos, dependencias, orden de restauración o lentitud de transferencia.

**Resolución.** Realizar una restauración completa en un entorno aislado, medir tiempos y corregir el diseño. Si el objetivo de dos horas es obligatorio, podría requerirse un standby, mejores mecanismos de replicación o un cambio en el RTO formalmente aceptado.

**Conclusión.** Un backup no probado es una expectativa, no una garantía de recuperación.

### Caso 9. Una factura cloud sube inesperadamente

**Situación.** El gasto mensual crece 70 %. El equipo sospecha de «un ataque de criptominería».

**Datos sintéticos.** El informe de costos muestra que la mayor diferencia proviene de 22 TB adicionales de egreso de datos y de un servicio de logs configurado para guardar mensajes de depuración durante dos semanas.

**Resolución.** Se comprueba que un proceso legítimo de exportación se ejecutó varias veces y que el nivel de logging había quedado en `DEBUG`. No hay evidencia suficiente de criptominería. Se corrige la tarea, se reducen registros innecesarios y se definen alertas de gasto.

**Conclusión.** Un costo anómalo es una señal para investigar, no una prueba automática de compromiso.

### Caso 10. Seguridad de una VM con IP pública

**Situación.** Una VM Linux tiene dirección pública y el puerto SSH abierto desde cualquier origen.

**Evaluación.** La exposición aumenta superficie de ataque y ruido de autenticaciones. No demuestra que el servidor esté comprometido. Se debería revisar si el servicio realmente requiere entrada SSH pública, claves, MFA donde sea posible, logs de autenticación, parches y controles de acceso.

**Resolución.** La empresa habilita acceso mediante un sistema administrado de sesiones o bastión, elimina la regla de entrada general y mantiene auditoría de accesos administrativos.

**Conclusión.** Reducir exposición previene riesgos antes de que existan indicadores de intrusión.

### Caso 11. Ransomware en un entorno híbrido

**Situación.** Varios equipos on-premises muestran indicios de cifrado y un administrador observa intentos de borrar snapshots cloud.

**Análisis.** El incidente no está limitado a una sola ubicación. La misma identidad o credenciales relacionadas podrían tener alcance sobre sistemas locales y recursos cloud. Hay que coordinar aislamiento de equipos, protección de copias, revocación de sesiones, evidencia de auditoría y decisiones de negocio.

**Resolución.** El equipo de respuesta separa permisos de recuperación, protege backups inmutables cuando están disponibles, bloquea operaciones destructivas autorizadas por el protocolo y reconstruye alcance. No realiza restauraciones sobre sistemas todavía comprometidos.

**Conclusión.** La resiliencia híbrida depende de que un incidente de identidad no pueda destruir simultáneamente producción y recuperación.

### Caso 12. CDN, caché y datos de otro usuario

**Situación.** Un usuario recibe una respuesta personalizada con información de otra cuenta. La aplicación utiliza caché compartida en una CDN.

**Diagnóstico.** Una respuesta privada fue almacenada bajo una clave que no diferencia adecuadamente los contextos de autenticación. El problema no es que la CDN «mezcle personas» de forma inevitable, sino una configuración o diseño defectuoso de caché.

**Resolución.** Deshabilitar el cacheo de respuestas privadas, corregir encabezados y claves de caché, invalidar contenido afectado y revisar registros de solicitudes.

**Conclusión.** La optimización de rendimiento puede convertirse en un riesgo de confidencialidad cuando se ignoran las propiedades de los datos.

### Caso 13. Una organización quiere multicloud para «evitar caídas»

**Situación.** Una empresa desea operar la misma aplicación simultáneamente en AWS y Azure, aunque hoy solo tiene dos personas de infraestructura.

**Análisis.** La multicloud podría reducir ciertas dependencias de proveedor, pero exige gestionar redes, identidad, despliegues, datos, monitoreo y consistencia entre plataformas. Es probable que la complejidad operativa crezca antes de que mejoren los objetivos de disponibilidad.

**Resolución.** Primero se recomienda diseñar resiliencia multi-zona y un plan de recuperación probado dentro del proveedor actual. Solo después evaluar multicloud con justificación medible.

**Conclusión.** Diversificar tecnología no equivale a diversificar riesgos de forma eficaz si nadie puede operarla correctamente.

### Caso 14. Un sistema necesita cumplir una restricción de ubicación de datos

**Situación.** Una organización maneja documentación sensible y debe respetar obligaciones contractuales de ubicación y tratamiento de datos.

**Análisis.** Elegir una región no basta. Hay que revisar backups, réplicas, soporte, procesamiento, telemetría, claves, subprocesadores y condiciones del servicio. Las políticas aplicables dependen de jurisdicción y contrato; no hay una única regla universal.

**Resolución.** El equipo jurídico y el de tecnología definen requisitos concretos, comparan servicios y documentan los flujos de información antes del despliegue.

**Conclusión.** La localización física es una variable importante, pero debe analizarse junto con accesos, operaciones y transferencias.

### Caso 15. Un servicio queda sin logs durante seis horas

**Situación.** El SIEM deja de recibir registros administrativos de una suscripción cloud. A la vez, el monitoreo de disponibilidad muestra que la aplicación sigue funcionando.

**Análisis.** Tener la aplicación «operativa» no significa mantener visibilidad de seguridad. La falta de logs puede deberse a retraso, error de permisos, cambio de configuración, falla de ingesta o intervención maliciosa.

**Resolución.** Comprobar primero estado del conector, última hora de evento de origen, reglas de exportación, credenciales del pipeline y salud del servicio. Mientras se corrige, documentar una brecha de cobertura y reforzar vigilancia sobre recursos críticos con las fuentes disponibles.

**Conclusión.** La pérdida de telemetría es un problema operativo de seguridad aunque no haya evidencia de intrusión.

### Caso 16. Una base administrada sigue lenta después de aumentar CPU

**Situación.** Se duplica la capacidad de cómputo de una base administrada, pero las consultas siguen tardando demasiado.

**Análisis.** El cuello puede estar en índices faltantes, bloqueos, I/O, diseño de consultas o saturación de conexiones. Aumentar CPU no corrige problemas de lógica o acceso a datos.

**Resolución.** Se identifican consultas sin índice sobre una tabla grande. Después de analizar el plan de ejecución y crear un índice apropiado, los tiempos mejoran.

**Conclusión.** El escalado necesita diagnóstico: subir recursos sin medir puede aumentar la factura sin resolver el problema.

### Caso 17. Una plantilla de infraestructura abre acceso de más

**Situación.** Una modificación en Terraform cambia el rango permitido para una aplicación interna de `10.0.0.0/8` a `0.0.0.0/0`.

**Análisis.** El segundo rango representa todas las direcciones IPv4 y amplía enormemente el acceso de red, aunque la posibilidad de conexión efectiva también dependa de rutas y otras reglas.

**Resolución.** El pipeline de CI marca el cambio por una política de red. Se rechaza el despliegue y se documenta la razón. Se habilita una excepción temporal solamente si existe autorización, alcance y vencimiento definidos.

**Conclusión.** La prevención en IaC permite detener configuraciones riesgosas antes de que lleguen a producción.

### Caso 18. Logs de auditoría que no incluyen lecturas de archivos

**Situación.** Un SOC sabe quién creó un bucket y quién cambió su política, pero no puede identificar todos los objetos descargados.

**Análisis.** Los eventos de administración no necesariamente registran cada lectura de contenido. La ausencia de un evento `GetObject` en la fuente disponible no prueba que nadie haya leído datos.

**Resolución.** Se explicita la limitación, se revisan fuentes complementarias y se habilita auditoría de datos según requisitos de costo, privacidad y volumen para futuros incidentes.

**Conclusión.** La capacidad de investigar debe diseñarse antes del incidente.

---

## 30. Cómo aplicaría estos conocimientos en el día a día

No hace falta administrar una plataforma gigante para aprovechar estos conceptos. Las decisiones cloud aparecen en actividades bastante normales: elegir dónde alojar una página, crear un servidor de pruebas, configurar una cuenta, compartir archivos, revisar un gasto o responder una alerta.

### Si estoy aprendiendo infraestructura

Empezaría por dibujar una arquitectura pequeña: usuario, DNS, entrada HTTPS, aplicación, base de datos, almacenamiento y logs. Para cada componente respondería qué servicio utiliza, quién lo administra, cómo se autentica y cómo se recupera si falla.

Después compararía tres formas de implementar el mismo servicio:

1. Una VM local en VirtualBox.
2. Una VM de un proveedor cloud.
3. Un servicio web administrado.

Lo interesante no sería conseguir que la web «abra», sino observar qué responsabilidades cambian. En la VM local administraría todo el sistema operativo, virtualización doméstica y backups; en IaaS mantendría el invitado, pero no el hardware; en PaaS me concentraría en la aplicación y su configuración.

### Si trabajo en soporte o administración

Revisaría inventario, permisos, parches, snapshots, backups, presupuestos, conectividad y procedimientos de restauración. Un problema de DNS puede parecer una caída del servidor; una regla de red puede bloquear el acceso aunque la VM esté encendida; una actualización puede romper una dependencia de aplicación. La solución aparece cuando se identifica correctamente **en qué capa está la falla**.

### Si estoy en un SOC L1

Frente a una alerta cloud intentaría ubicar cuatro piezas: identidad, acción, recurso y momento. Después verificaría fuente original, alcance de permisos y actividad relacionada. Si el evento es la creación de una clave, importa qué cuenta la creó y qué operaciones se hicieron con esa credencial. Si la alerta es un bucket público, importa si hay registros de accesos externos y qué datos estaban expuestos.

También revisaría la cobertura: ¿estoy viendo el plano de control, las lecturas de datos, los logs del sistema operativo y el tráfico de red? Si falta alguno, no inventaría una respuesta basada en una fuente que no existe.

### Si participo en un incidente

La primera decisión no necesariamente es apagar la VM. Podría destruir memoria volátil, interrumpir un servicio esencial o afectar evidencia. La contención y adquisición deben responder al plan de incidentes, permisos y prioridad de negocio. En cloud también hay decisiones específicas como revocar sesiones, restringir roles, preservar auditoría, tomar snapshots forenses autorizados o aislar una carga mediante políticas de red.

### Un ejemplo de jornada con varios problemas

**09:00.** La web responde lento. Compruebo disponibilidad y latencia antes de pensar en ataques. La aplicación está viva, pero el pool de conexiones a base de datos está saturado. Se abre un incidente de rendimiento.

**10:30.** Aparece una alerta porque una función modificó permisos en almacenamiento. Revisamos la identidad y el cambio aprobado; era una tarea de despliegue legítima, aunque la política nueva era más amplia de lo necesario. Se pide corrección sin afirmar compromiso.

**12:15.** El SIEM detecta creación de una clave administrativa desde una sesión inusual. Esta alerta tiene prioridad mayor por el potencial de acceso. Se preservan eventos y se escala al equipo responsable de identidad.

**14:00.** Un presupuesto muestra aumento de costos por logs de depuración. Se ajusta configuración siguiendo el procedimiento, evitando cortar logs de auditoría que sí son necesarios para seguridad.

**16:00.** La entrega de turno distingue claramente el problema de rendimiento, el cambio de permisos corregido, el posible incidente de identidad y el hallazgo de costo.

Esta jornada muestra una idea importante: **cloud no es solo servidores remotos**. Combina aplicaciones, identidades, redes, observabilidad, presupuesto y operación. Un buen diagnóstico separa cada problema y evita tratar todo como un ataque.

### Una forma de estudiar sin quedarse solo en definiciones

Cada vez que conozco un servicio nuevo, trato de ubicarlo en estas dimensiones:

- ¿Qué tarea resuelve y qué alternativa tiene?
- ¿En qué modelo encaja, si corresponde?
- ¿Qué parte administra el proveedor?
- ¿Qué parte sigo administrando yo?
- ¿Cómo se conecta a otros servicios?
- ¿Qué registros deja?
- ¿Qué puede costar aunque esté inactivo?
- ¿Cómo se recupera y cómo se protege?

No convertiría esta lista en una ficha repetida para cada producto. La usaría como criterio mental para analizar tecnologías distintas.

---

## 31. Glosario comentado

| Término | Significado práctico |
|---|---|
| Cloud computing | Modelo de entrega de recursos informáticos bajo demanda y medidos |
| On-premises | Infraestructura ubicada o administrada en instalaciones propias o tradicionales |
| Datacenter | Instalación física con equipos, energía, redes y refrigeración |
| Hipervisor | Software o capa de ejecución que administra máquinas virtuales |
| VM | Máquina virtual con recursos de hardware presentados de manera lógica |
| Host | Equipo que proporciona recursos a VMs o cargas |
| Guest | Sistema operativo invitado de una VM |
| Snapshot | Captura de estado recuperable de recursos, según plataforma |
| Imagen | Base utilizada para crear instancias o contenedores |
| Contenedor | Entorno de proceso aislado que comparte el kernel en la implementación típica |
| Runtime | Componente encargado de ejecutar determinadas cargas |
| Registry | Repositorio de imágenes de contenedores |
| Kubernetes | Orquestador de aplicaciones contenerizadas |
| Pod | Unidad de despliegue de Kubernetes |
| Node | Equipo o VM que ejecuta cargas de Kubernetes |
| Cluster | Conjunto coordinado de nodos y componentes |
| IaaS | Infraestructura como servicio |
| PaaS | Plataforma como servicio |
| SaaS | Software como servicio |
| FaaS | Funciones ejecutadas como servicio |
| Serverless | Modelo donde se abstrae buena parte de la administración de servidores |
| Región | Agrupación geográfica de infraestructura de un proveedor |
| AZ | Zona de disponibilidad dentro de una región, según proveedor |
| Edge | Ejecución o entrega de servicios cerca del origen o usuario |
| VPC / VNet | Red virtual aislada lógicamente |
| Subred | Segmento de direcciones y recursos de red |
| CIDR | Notación de prefijo para rangos IP |
| NAT | Traducción de direcciones de red |
| Egreso | Tráfico que sale de un entorno o componente |
| Ingreso | Tráfico que entra a un entorno o componente |
| Security group / NSG | Controles de filtrado de red con funciones específicas por proveedor |
| CDN | Red de entrega de contenido |
| Load balancer | Servicio que distribuye tráfico entre destinos |
| Autoscaling | Ajuste automático de capacidad según políticas |
| Object storage | Almacenamiento de objetos identificados por clave |
| Block storage | Volúmenes de bloques presentados como discos |
| File storage | Almacenamiento de archivos mediante protocolos y rutas |
| IAM | Gestión de identidades y accesos |
| MFA | Autenticación multifactor |
| Federación | Confianza entre sistemas de identidad |
| Rol | Conjunto de permisos que puede asociarse o asumirse según sistema |
| Least privilege | Conceder solamente accesos necesarios |
| Control plane | Operaciones de gestión y administración de recursos |
| Data plane | Operaciones y tráfico sobre recursos ya desplegados |
| IaC | Infraestructura administrada mediante código o declaraciones |
| Drift | Diferencia entre estado definido y estado real |
| SIEM | Plataforma de gestión y análisis de eventos de seguridad |
| CSPM | Evaluación de postura de seguridad cloud |
| CWPP | Protección de cargas de trabajo |
| CNAPP | Integración de capacidades de seguridad cloud |
| RPO | Pérdida máxima tolerada de datos, expresada en tiempo |
| RTO | Tiempo objetivo de recuperación |
| SLA | Acuerdo contractual de niveles de servicio |
| SLO | Objetivo de nivel de servicio |
| SLI | Indicador de nivel de servicio |
| FinOps | Prácticas para administrar costos y valor del uso de cloud |
| CAPEX | Inversión de capital |
| OPEX | Gasto operativo |
| Multicloud | Uso de más de un proveedor cloud |
| Hybrid cloud | Integración de infraestructuras cloud distintas y, en uso corriente, entornos locales/cloud |
| Data residency | Requisito o decisión sobre ubicación de datos |
| Idempotencia | Propiedad de repetir una operación sin generar efectos adicionales inesperados |

---

## 32. Mapas conceptuales finales

### Mapa 1. Toda la computación en la nube

```mermaid
mindmap
  root((Computación en la nube))
    Fundamentos
      NIST
      Autoservicio
      Elasticidad
      Servicio medido
    Infraestructura
      Datacenter
      Virtualización
      Hipervisores
      VM
      Contenedores
    Modelos de despliegue
      Pública
      Privada
      Comunitaria
      Híbrida
      Multicloud
    Modelos de servicio
      IaaS
      PaaS
      SaaS
      Serverless
    Recursos
      Cómputo
      Redes
      Almacenamiento
      Bases de datos
    Operación
      Monitoreo
      Backups
      Alta disponibilidad
      Costos
    Seguridad
      IAM
      Cifrado
      Auditoría
      Respuesta a incidentes
```

### Mapa 2. Nube y virtualización: dónde se relacionan

```mermaid
flowchart TB
    HW[Hardware físico] --> V[Virtualización]
    V --> VM[Máquinas virtuales]
    V --> RN[Recursos de red y almacenamiento virtuales]
    VM --> C[Capas de automatización y gestión]
    RN --> C
    C --> CLOUD[Servicios cloud]
    CLOUD --> IAAS[IaaS]
    CLOUD --> PAAS[PaaS]
    CLOUD --> SAAS[SaaS]
    CLOUD --> FAAS[Serverless / FaaS]
    note[La virtualización puede existir sin nube y la nube también puede incluir servicios que no se presentan como VM]
    note -.-> C
```

### Mapa 3. VM frente a contenedor

```mermaid
flowchart LR
    subgraph VMS[VMs]
       PH1[Hardware] --> HV[Hipervisor]
       HV --> GA[SO invitado A + app]
       HV --> GB[SO invitado B + app]
    end
    subgraph CONT[Contenedores]
       PH2[Hardware] --> HOST[Kernel host + runtime]
       HOST --> A[App A + dependencias]
       HOST --> B[App B + dependencias]
    end
```

### Mapa 4. Modelos de servicio y control

```mermaid
flowchart TB
    R[Necesidad tecnológica] --> Q{Qué quiero administrar}
    Q -->|Sistema operativo y aplicaciones| I[IaaS]
    Q -->|Código y configuración de la aplicación| P[PaaS]
    Q -->|Uso y configuración de software terminado| S[SaaS]
    Q -->|Funciones por eventos| F[FaaS / serverless]
    I --> ID[Siempre evaluar identidad y datos]
    P --> ID
    S --> ID
    F --> ID
```

### Mapa 5. Secuencia de una investigación de seguridad cloud

```mermaid
flowchart TD
    AL[Alerta o hallazgo] --> E[Verificar fuente y hora]
    E --> I[Identidad: quién actuó]
    I --> AC[Acción: qué operación realizó]
    AC --> RE[Recurso: sobre qué objeto]
    RE --> CT[Contexto: permiso, origen y cambios aprobados]
    CT --> COR[Relacionar eventos posteriores]
    COR --> D{Qué permite concluir la evidencia}
    D -->|Actividad esperada| B[Documentar y cerrar según procedimiento]
    D -->|Riesgo o brecha de cobertura| V[Corregir o investigar más]
    D -->|Compromiso probable| X[Escalar y coordinar respuesta autorizada]
```

### Mapa 6. Disponibilidad, recuperación y costos

```mermaid
flowchart TB
    SERV[Servicio cloud] --> DISP[Disponibilidad]
    SERV --> REC[Recuperación]
    SERV --> COST[Costos]
    DISP --> AZ[Múltiples zonas y salud de componentes]
    REC --> RPO[RPO: datos tolerables de perder]
    REC --> RTO[RTO: tiempo tolerable para recuperar]
    REC --> BACK[Backups y pruebas]
    COST --> COMP[Cómputo]
    COST --> ST[Almacenamiento]
    COST --> NET[Transferencia y red]
    COST --> LOG[Logs y monitoreo]
```

### Mapa 7. Comparación rápida para repasar

```text
¿DÓNDE SE USA EL SERVICIO?              ¿QUÉ PARTE ADMINISTRO?
 ├─ Nube pública                           ├─ IaaS: SO invitado y aplicaciones
 ├─ Nube privada                           ├─ PaaS: código y configuración
 ├─ Nube comunitaria                       ├─ SaaS: uso, cuentas y datos
 ├─ Nube híbrida                           └─ Serverless: lógica y configuración
 └─ Multicloud

¿CÓMO SE EJECUTA?                      ¿QUÉ NECESITO PROTEGER?
 ├─ Hardware físico                        ├─ Identidades y credenciales
 ├─ VM sobre hipervisor                     ├─ Configuraciones y red
 ├─ Contenedor                              ├─ Datos, claves y copias
 ├─ Kubernetes                              ├─ Aplicaciones y dependencias
 └─ Plataforma administrada                └─ Logs, monitoreo y respuesta
```

---

## 33. Servicios equivalentes en AWS, Azure y Google Cloud

Los nombres de los servicios cambian entre proveedores y no todo es idéntico. Esta tabla funciona como orientación inicial, no como una equivalencia contractual o técnica perfecta.

| Necesidad | AWS | Microsoft Azure | Google Cloud |
|---|---|---|---|
| Máquinas virtuales | Amazon EC2 | Azure Virtual Machines | Compute Engine |
| Almacenamiento de objetos | Amazon S3 | Azure Blob Storage | Cloud Storage |
| Volúmenes de bloque | Amazon EBS | Azure Managed Disks | Persistent Disk / Hyperdisk |
| Almacenamiento de archivos | Amazon EFS / FSx | Azure Files | Filestore |
| Redes privadas lógicas | Amazon VPC | Azure Virtual Network | VPC network |
| Funciones bajo demanda | AWS Lambda | Azure Functions | Cloud Run functions |
| Kubernetes administrado | Amazon EKS | Azure Kubernetes Service | Google Kubernetes Engine |
| Base de datos relacional administrada | Amazon RDS | Azure SQL / Azure Database for PostgreSQL | Cloud SQL |
| Identidades y permisos para recursos | AWS IAM | Azure RBAC / Microsoft Entra ID | Cloud IAM |
| Auditoría de API administrativas | AWS CloudTrail | Azure Activity Log | Cloud Audit Logs |
| Métricas y observabilidad | Amazon CloudWatch | Azure Monitor | Cloud Monitoring |
| Gestión de secretos | AWS Secrets Manager | Azure Key Vault | Secret Manager |
| Claves criptográficas administradas | AWS KMS | Azure Key Vault Managed HSM / Keys | Cloud KMS |
| Firewall de aplicaciones web | AWS WAF | Azure Web Application Firewall | Cloud Armor |
| CDN | Amazon CloudFront | Azure Front Door / CDN según oferta | Cloud CDN |
| Configuración y postura | AWS Config / Security Hub | Azure Policy / Defender for Cloud | Security Command Center / Organization Policy |

### El riesgo de usar una tabla de equivalencias sin analizar nada más

Por ejemplo, AWS CloudTrail, Azure Activity Log y Google Cloud Audit Logs comparten la idea de registrar acciones sobre recursos, pero difieren en tipos de eventos, cobertura, retención, organización y mecanismos de exportación. Una regla copiada de un proveedor al otro no funciona simplemente cambiando el nombre del servicio.

Lo mismo pasa con redes: `security groups`, `NSG` y reglas de firewall de VPC se parecen en que filtran tráfico, pero tienen diferencias de ámbito, asociación y evaluación. **Entender la función permite trasladar el razonamiento; conocer el producto permite implementarlo correctamente.**

### Arquitectura comparada de una aplicación sencilla

Una web con base relacional y archivos puede construirse de varias maneras:

- **AWS:** EC2 o servicio de aplicación, RDS, S3 y balanceador.
- **Azure:** App Service o Virtual Machines, Azure SQL o PostgreSQL administrado, Blob Storage y un servicio de entrada.
- **Google Cloud:** Cloud Run o Compute Engine, Cloud SQL, Cloud Storage y balanceo.

No se puede concluir cuál es más barato o más seguro sin requisitos: importan ubicación, capacidad, facturación, conectividad, permisos, volumen de consultas, disponibilidad y operación.

### Caso comparado: consulta de auditoría

Supongamos que necesito saber quién borró una máquina virtual.

En AWS revisaría eventos relevantes de CloudTrail y distinguiría `TerminateInstances` de acciones de apagado, considerando quién las invocó y sobre qué recursos. En Azure buscaría operaciones de eliminación en el Activity Log y consultaría sus propiedades específicas. En Google Cloud investigaría eventos administrativos de Cloud Audit Logs para la instancia afectada.

**Resultado esperado:** una identidad, un momento, una operación, un recurso y datos de origen o contexto disponibles. Si el registro no conserva todos los campos necesarios o hubo varias acciones encadenadas, la investigación no debería completar esos huecos mediante suposiciones.

---

## 34. Dudas técnicas frecuentes y sus respuestas

### ¿Toda nube necesita virtualización?

La virtualización es fundamental para muchísimos servicios cloud, pero no todas las ofertas se presentan como VMs. Existen recursos de hardware dedicado, contenedores administrados y servicios que abstraen totalmente la capa de ejecución. Lo que caracteriza al modelo cloud es cómo se provee y gestiona el servicio.

### ¿Es más seguro usar nube privada?

No necesariamente. Una nube privada puede ofrecer más control sobre ciertos componentes, pero el equipo debe asegurar adecuadamente infraestructura, parches, identidades y operación. Un proveedor público puede tener controles físicos y procesos avanzados, aunque el cliente todavía puede cometer errores de configuración. Hay que comparar amenazas, responsabilidades y capacidades reales.

### ¿Si el proveedor hace backups ya estoy cubierto?

No. Debo conocer frecuencia, retención, alcance, restauración y si la configuración depende de mí. También tengo que evaluar errores humanos, ransomware, pérdida de identidad, recuperación en otra región y pruebas periódicas.

### ¿Una VM apagada no cuesta nada?

Puede dejar de facturarse parte del cómputo, pero los discos persistentes, snapshots, direcciones y otros recursos pueden seguir generando gastos. La única respuesta confiable proviene del modelo de facturación específico.

### ¿Un contenedor está completamente aislado?

No existe aislamiento absoluto. Los contenedores suelen compartir kernel, y las vulnerabilidades de kernel, del runtime o de una mala configuración pueden afectar esa separación. Para workloads sensibles pueden utilizarse controles adicionales o entornos más aislados.

### ¿Qué significa nested virtualization?

Es ejecutar virtualización dentro de una VM: por ejemplo, una VM host que a su vez ejecuta otras máquinas virtuales. Requiere soporte específico de CPU, hipervisor y proveedor. Puede servir en pruebas, pero agrega complejidad y posibles costos de rendimiento.

### ¿Qué es la virtualización asistida por hardware?

Procesadores modernos incorporan extensiones como Intel VT-x y AMD-V para facilitar funciones de virtualización de CPU. También existen mecanismos para traducción de memoria y aislamiento de dispositivos. Las tecnologías específicas importan al evaluar compatibilidad, pero no hace falta conocer todos los registros de CPU para entender el modelo cloud.

### ¿Por qué un contenedor Linux no ejecuta por sí solo un kernel Windows?

Porque un contenedor Linux habitual comparte el kernel Linux anfitrión. Para ejecutar aplicaciones que dependen del kernel Windows se necesitan mecanismos compatibles, como contenedores Windows sobre hosts apropiados, o una VM que incluya el sistema requerido. Las herramientas de escritorio pueden ocultar esta complejidad utilizando VMs.

### ¿Qué es un tenancy o tenant?

Un *tenant* representa un contexto lógico de organización o cliente dentro de una plataforma. Su alcance cambia por producto. Puede agrupar usuarios, configuraciones y políticas, pero no se debe asumir que equivale a una cuenta de facturación, a una suscripción o a una red virtual.

### ¿Qué diferencia hay entre cuenta, suscripción, proyecto y organización?

Son unidades de gobierno y administración que distintos proveedores utilizan con jerarquías propias. Pueden definir facturación, límites, permisos y agrupación de recursos. Antes de diseñar una plataforma empresarial conviene conocer esa jerarquía porque afecta aislamiento administrativo y trazabilidad.

### ¿Qué es el vendor lock-in?

Es la dependencia de un proveedor o tecnología que dificulta cambiar de servicio. Puede producirse por API específicas, formatos, transferencia de datos, contratos, operación o conocimientos del equipo. No todo lock-in es necesariamente negativo: utilizar un servicio administrado puede generar valor que compense la dependencia. Lo importante es reconocerla y planificar salida cuando tenga sentido.

### ¿Qué es la portabilidad de datos?

La posibilidad de mover o reutilizar información entre entornos con esfuerzo razonable. Se ve afectada por formatos, volumen, costos de transferencia, integridad, metadatos y compatibilidad. Poder descargar un archivo no asegura que una aplicación completa pueda migrarse sin cambios.

### ¿Qué diferencia hay entre escalado y recuperación ante desastres?

Escalar busca manejar más carga. La recuperación ante desastres intenta restaurar servicio o datos después de una falla grave. Puedo tener cien instancias escalables sin un backup funcional de la base de datos.

### ¿Qué es el cifrado del lado del cliente?

En este enfoque los datos se cifran antes de enviarse al servicio de almacenamiento y el cliente controla aspectos del proceso y de las claves. Puede ofrecer ventajas de confidencialidad frente a determinados riesgos, pero complica búsqueda, recuperación, intercambio y gestión de claves. Debe distinguirse del cifrado administrado por el proveedor.

### ¿Qué significa confidential computing?

Agrupa tecnologías que buscan proteger datos **durante el procesamiento**, aprovechando entornos de ejecución de confianza y mecanismos de aislamiento específicos. No reemplaza automáticamente cifrado en reposo, controles de identidad ni seguridad de aplicaciones; su protección y límites dependen de hardware, software y configuración.

### ¿Qué ocurre si pierdo el acceso a la cuenta principal cloud?

Puede quedar comprometida la administración de todos los recursos del entorno. Por eso las organizaciones planifican cuentas de emergencia (*break-glass*), mecanismos de recuperación y controles para impedir bloqueos accidentales o abuso, con procedimientos restringidos y auditados.

### ¿Puedo usar cloud sin una IP pública?

Sí. Muchos servicios tienen conectividad privada y pueden estar accesibles solo mediante VPN, enlaces privados, endpoints privados o redes internas. Una IP pública no es un requisito general de computación cloud.

### ¿Una función serverless siempre es más barata?

No. Depende de invocaciones, duración, memoria, concurrencia, servicios asociados, logs y transferencia. Una carga constante y predecible puede resultar más eficiente en otra modalidad; hay que calcular, no suponer.

### ¿Qué sucede si el SIEM muestra una hora diferente al registro original?

Hay que comparar zona horaria, UTC, offsets, hora del evento, hora de ingestión y formato de visualización. Ordenar por una columna equivocada puede distorsionar la cronología. La hora local del analista no siempre es la hora original del sistema.

### ¿La nube reemplaza la necesidad de un equipo de infraestructura?

No. Cambia el tipo de trabajo: menos atención a determinados componentes físicos y más a identidad, automatización, políticas, diseño de servicios, costos, integraciones y resiliencia. La cantidad de personal necesaria depende del alcance y del uso real.

---

## 35. Fuentes y documentación

Se consultaron referencias oficiales para establecer los conceptos principales. Las descripciones de productos y opciones comerciales pueden cambiar con el tiempo; antes de desplegar servicios o calcular precios conviene volver a consultar la documentación vigente.

1. **NIST SP 800-145 — The NIST Definition of Cloud Computing** (2011). Definición formal, cinco características, tres modelos de servicio y cuatro modelos de despliegue. https://csrc.nist.gov/pubs/sp/800/145/final
2. **NIST — Evaluation of Cloud Computing Services Based on NIST SP 800-145** (SP 500-322). Criterios para evaluar y clasificar servicios cloud. https://www.nist.gov/publications/evaluation-cloud-computing-services-based-nist-sp-800-145
3. **Microsoft Learn — Responsabilidad compartida en la nube.** Matrices y ejemplos de responsabilidades según servicio. https://learn.microsoft.com/es-es/azure/security/fundamentals/shared-responsibility
4. **Microsoft Learn — Arquitecturas híbridas y adopción de cloud.** Conceptos de integración, migración y gobierno. https://learn.microsoft.com/en-us/azure/cloud-adoption-framework/scenarios/hybrid/strategy
5. **AWS — Choosing an AWS compute service.** Decisiones entre cómputo virtualizado, contenedores y otras opciones administradas. https://docs.aws.amazon.com/decision-guides/latest/decision-guides/choosing-aws-compute-service.html
6. **AWS — Choosing an AWS container service.** Comparación de alternativas para ejecutar contenedores. https://docs.aws.amazon.com/decision-guides/latest/decision-guides/choosing-aws-container-service.html
7. **Kubernetes — Documentación oficial.** Pods, Deployments, Services, orquestación y recursos. https://kubernetes.io/docs/home/
8. **Kubernetes — Overview.** Capacidades y límites conceptuales del orquestador. https://kubernetes.io/docs/concepts/overview/
9. **CNCF Cloud Native Landscape.** Panorama de tecnologías de contenedores, orquestación y observabilidad. https://landscape.cncf.io/
10. **AWS — Well-Architected Framework.** Diseño operativo, seguridad, confiabilidad, rendimiento y costos. https://docs.aws.amazon.com/wellarchitected/latest/framework/welcome.html
11. **Microsoft Azure — Architecture Center.** Patrones de diseño y arquitecturas de referencia. https://learn.microsoft.com/en-us/azure/architecture/
12. **Google Cloud — Architecture Framework.** Prácticas para seguridad, confiabilidad y diseño. https://cloud.google.com/architecture/framework
13. **Open Container Initiative.** Estándares de formatos de imagen y runtimes. https://opencontainers.org/
14. **CISA — Cloud Security.** Recursos para seguridad defensiva y adopción responsable. https://www.cisa.gov/topics/cybersecurity-best-practices/cloud-security

### Para no confundir la teoría con experiencia real

Los diagramas y los casos de esta guía son educativos. Las direcciones IP usadas en ejemplos pertenecen a rangos reservados para documentación. Los comandos y consultas representan patrones de trabajo que deben adaptarse y validarse en un entorno autorizado. El objetivo es comprender las decisiones y poder explicarlas, no presentar simulaciones como tareas ya ejecutadas.

---

**Cierre.** La nube combina infraestructura física, abstracciones técnicas, modelos de servicio y una forma de operación. La virtualización ayuda a compartir recursos, pero no define por sí sola una nube. Para trabajar con estos sistemas —desde soporte hasta SOC y respuesta a incidentes— importa entender qué capa controlamos, qué capa administra el proveedor y dónde buscar evidencia cuando algo falla.
