# DNS Shield — DNS cifrado (DoH) y detección de fugas DNS para Windows 11

[简体中文](README.md) | [English](README.en.md) | [Français](README.fr.md) | **Español** | [繁體中文（香港）](README.zh-TW.md)

**Evita que tu operador o una red Wi-Fi pública vea qué sitios visitas. Un solo interruptor cifra las consultas DNS de todo el ordenador.**

![Ventana principal de DNS Shield](docs/screenshots/01-home.png)

---

## Qué hace

DNS Shield completa la última pieza que suele faltar en tu privacidad: **las fugas de DNS**.

Está pensado para resolver dudas como estas:

- **¿Cómo activo el DNS cifrado (DoH) en Windows 11?** La opción está escondida en varios niveles de configuración y cada proveedor usa una plantilla distinta.
- **Prueba de fuga DNS:** ya activaste el DNS cifrado o una VPN, pero ¿tus consultas siguen saliendo por otra tarjeta de red, por el operador o por el router?
- **Uso Clash Verge o v2rayN y el DNS sigue filtrándose:** ¿cómo hago que las consultas del propio Windows también pasen por el proxy y lleguen a un resolutor cifrado en el extranjero?
- **Secuestro DNS del operador, envenenamiento DNS o anuncios inyectados:** ¿cómo cifrar la resolución de nombres y evitar que la manipulen?
- **¿Qué DNS público es más rápido?** AliDNS, Tencent DNSPod, 360, Google o Cloudflare.
- **Activé el DNS cifrado y me quedé sin Internet, o no abre la página de acceso del Wi-Fi del hotel:** ¿cómo recuperar el DNS original con un clic?

Cada vez que abres una web, ves un vídeo o escribes un mensaje, el equipo primero traduce un dominio como `example.com` a una dirección IP. Eso es una **consulta DNS**.

El problema es que el DNS tradicional viaja en **texto plano**, como una postal. Qué sitios visitas, a qué hora y cuántas veces puede verlo cualquiera que pase por el camino, desde tu router hasta tu operador. Además, el operador o una Wi-Fi pública pueden alterar la respuesta: llevarte a una página de anuncios o devolverte una dirección falsa.

La solución se llama **DNS cifrado (DoH, DNS over HTTPS)**: la consulta viaja dentro de HTTPS, como la postal dentro de un sobre. Los navegadores lo admiten desde hace años, pero en Windows la configuración del sistema está enterrada, cada proveedor tiene su propia URL, un error en un dato te deja sin conexión y, en China continental, Cloudflare o Google suelen fallar si se conectan directamente. Casi todo el mundo acaba abandonando.

**DNS Shield convierte todo ese lío en accionar un interruptor.**

Configura el DNS cifrado nativo de Windows 11, te dice si de verdad está funcionando y si las consultas se escapan por otro lado. Además, desde China continental puede reenviar las consultas a un resolutor cifrado extranjero a través de tu proxy local (Clash, v2rayN y herramientas similares). Si algo falla, un botón de la pantalla de inicio restaura la configuración original: nunca te quedas sin conexión sin saber cómo volver atrás.

---

## Qué problemas resuelve

- **«Activé el DNS cifrado, ¿pero está funcionando de verdad?»**
  La pantalla de inicio muestra qué DNS está activo, si las consultas van cifradas y si Windows podría volver en silencio al texto plano. La prueba de fugas hace ocho comprobaciones, incluida una consulta cifrada real de extremo a extremo.

- **«No encuentro los ajustes de DNS cifrado de Windows 11 o no sé qué poner.»**
  Eliges un proveedor y pulsas Activar. DNS Shield registra la plantilla DoH, configura IPv4 e IPv6 en todas las tarjetas activas, bloquea el retorno a texto plano y desactiva las consultas simultáneas de varias tarjetas.

- **«Cloudflare o Google no funcionan desde China continental.»**
  La aplicación detecta si tu IP pública está en China continental. Si allí eliges un proveedor extranjero, te indica qué hacer: configurar primero un proxy HTTP o SOCKS5 local y activar después el Reenvío DNS local. Windows envía las consultas a DNS Shield en el puerto 53 local, que las cifra y las manda por el proxy. La interfaz deja claro si el servidor responde y si el tráfico pasa por el proxy.

- **«Con el DNS cifrado no abre la página de acceso del Wi-Fi del hotel / me quedo sin Internet.»**
  Los portales cautivos de hoteles, aeropuertos y campus suelen depender de un secuestro DNS para mostrarse. DNS Shield mantiene en la pantalla de inicio una zona de emergencia con **Restaurar DNS automático** y **Volver a DHCP**, además de los comandos `netsh` manuales por si hicieran falta.

- **«¿Qué proveedor elijo y cuál es el más rápido?»**
  Incluye diez proveedores de DNS cifrado (cinco de China continental y cinco internacionales). El test de velocidad mide cada nodo dos veces, conserva el mejor resultado y recomienda el servidor accesible más rápido en tu red. También puedes elegir a mano; la app solo te avisa de que esa elección no tiene mediciones que la respalden.

---

## Funciones

### Cinco idiomas de interfaz

Cambia entre 简体中文, 繁體中文（香港）, English, Français y Español desde el menú de la esquina superior derecha. La elección se recuerda y no hace falta reiniciar: los textos y avisos se redibujan en el idioma seleccionado, mientras que los nombres de los proveedores se mantienen como sus marcas oficiales.

### 10 proveedores de DNS cifrado, nacionales e internacionales

| China continental | Internacionales |
| --- | --- |
| Alibaba AliDNS | Cloudflare |
| Tencent DNSPod | Google Public DNS |
| 360 Secure DNS | Quad9 |
| OneDNS Pure (ThreatBook) | AdGuard DNS |
| AdGuard Private (Ningping) | OpenDNS |

- Cada ficha indica su región, si filtra publicidad, una descripción y el estado del último test.
- Test de velocidad con un clic, ordenado por latencia y con recomendación del nodo accesible más rápido.
- Si un test falla, explica el motivo real (tiempo agotado, conexión reiniciada, certificado incorrecto, proxy inaccesible…) y dónde revisar, en lugar de limitarse a un «fallo».

### DNS cifrado a nivel de sistema (Windows 11)

- Usa el DNS cifrado nativo de Windows 11, así que cubre todas las aplicaciones, no solo el navegador.
- Configura IPv4 e IPv6 en todas las tarjetas de red activas.
- Impide el retorno a texto plano: si el resolutor cifrado no responde, recibes un error en vez de una fuga silenciosa.
- Desactiva la resolución simultánea de varias tarjetas de Windows para evitar que las consultas salgan por otra interfaz.
- Comprueba al arrancar si tu versión de Windows lo admite y lo explica claramente si no.

### Reenvío DNS local: usar DNS cifrado extranjero desde China continental

- Escucha en `127.0.0.1:53` y `[::1]:53` (UDP y TCP) y reenvía por HTTPS al resolutor extranjero elegido.
- Admite un proxy local **HTTP** o **SOCKS5**, con autenticación de usuario y contraseña.
- Escáner de proxy local integrado: detecta los puertos de Clash, v2rayN y programas similares que ya estén funcionando.
- Si el servidor remoto no responde, devuelve un error; nunca vuelve en silencio al texto plano.
- Incluye caché de respuestas y reutilización de conexiones cifradas para que el uso diario sea más rápido.

### Prueba de fuga DNS: no engañarte a ti mismo

La prueba comprueba punto por punto:

- si el DNS actual del sistema está realmente cifrado;
- si se actualizaron todas las tarjetas de red;
- si las reglas de DNS cifrado de Windows son correctas;
- si Windows puede volver al texto plano cuando falla el cifrado;
- si varias tarjetas pueden consultar a la vez;
- si el firewall permite DNS sin cifrar;
- una consulta DNS cifrada real para confirmar que el camino completo funciona (en modo de reenvío local pasa por el mismo proxy y no da falsos positivos);
- si la salida real coincide con el proveedor elegido, para no creer que usas A cuando sales por B.

### Test de velocidad y selección automática

- Prueba los 10 proveedores en paralelo, dos mediciones por nodo y se queda con la más rápida.
- Muestra latencia, disponibilidad y ruta de la prueba (directa o a través del proxy).
- Si activas el interruptor principal sin datos de velocidad, primero hace el test y elige el más rápido.
- La selección manual siempre está disponible, con un aviso de que no hay mediciones que la respalden.

### Recuperación de emergencia y Wi-Fi públicos

- Zona fija en la pantalla de inicio: **Restaurar DNS automático** y **Volver a DHCP**.
- Explica por qué no aparece la página de acceso de hoteles, aeropuertos y redes de campus, y cómo resolverlo.
- Incluye comandos manuales de recuperación, por si la aplicación ya no está instalada.
- Al cerrar el programa, si el Reenvío DNS local está activo, restaura automáticamente el DNS original.

### Inicio con Windows

- Un interruptor basado en el Programador de tareas de Windows: al iniciar sesión arranca en segundo plano en la bandeja del sistema, sin ventana.
- No muestra el aviso de permisos de administrador al iniciar sesión.
- Restaura el Reenvío DNS local si estaba activo.
- Compatible con Windows 10 y Windows 11.

### Bandeja del sistema

- Cerrar la ventana solo la oculta en la bandeja; la protección sigue funcionando en segundo plano.
- Menú contextual para cambiar de proveedor, lanzar el test de velocidad o la prueba de fugas, restaurar el DNS o salir.
- Los avisos de estado informan durante el cambio (cambiando / verificando / conectado / motivo del fallo).

### Actualizaciones automáticas

- Al iniciar, DNS Shield comprueba en segundo plano si hay una versión más reciente publicada en GitHub Releases y te avisa para instalarla.
- Tras tu confirmación, descarga la actualización, verifica que el archivo sea un programa de Windows válido y sustituye el programa en uso conservando una copia de la versión anterior.
- Cuando termina la sustitución, puedes elegir **Reiniciar ahora** para cerrar y volver a abrir DNS Shield al momento, o **Más tarde** para usar la nueva versión en el próximo inicio.
- La comprobación solo solicita a GitHub la información de versión y no envía tus ajustes ni tu historial de uso.

---

## Capturas de pantalla

> Estas capturas se tomaron con el modo de demostración integrado (`--simulate`) y no modifican la configuración real del equipo.

| Test de velocidad | Prueba de fugas |
| --- | --- |
| ![Test de velocidad](docs/screenshots/02-speed.png) | ![Prueba de fugas](docs/screenshots/03-leak.png) |

| Proxy y diagnóstico | Guía de uso |
| --- | --- |
| ![Proxy y diagnóstico](docs/screenshots/04-proxy.png) | ![Guía de uso](docs/screenshots/05-guide.png) |

---

## Descarga y uso

### Requisitos

| Elemento | Requisito |
| --- | --- |
| Sistema | Windows 11 (21H2 / compilación 22000 o posterior) para todas las funciones. Windows 10 no tiene DNS cifrado del sistema y la app lo indicará. |
| Entorno | WebView2 Runtime (incluido en Windows 11; instalable desde Microsoft en sistemas más antiguos) |
| Permisos | Cambiar el DNS del sistema requiere permisos de administrador; pulsa Sí al iniciar |

### Instalación

1. Descarga el ZIP desde la página **Releases** del repositorio.
2. Descomprímelo y comprueba que `DNSShield.exe` y `WebView2Loader.dll` estén en la **misma carpeta** (sin la DLL no arranca).
3. Clic derecho en `DNSShield.exe` → **Ejecutar como administrador**.
4. En el primer arranque, abre **Test de velocidad** arriba a la derecha para ver qué proveedores responden y cuál es el más rápido en tu red.
5. Vuelve a **DNS Settings**, elige un proveedor y pulsa **Activar**, o acciona directamente el interruptor principal para que mida y elija automáticamente.

### Preguntas frecuentes

**¿Qué comprueba exactamente la prueba de fugas DNS? ¿Qué significa «riesgo»?**
Verifica si el DNS del sistema está cifrado, si se actualizaron todas las tarjetas, si es posible volver al texto plano, si varias tarjetas pueden consultar a la vez, si el firewall permite DNS sin cifrar, y lanza una consulta cifrada real para comprobar que la salida coincide con el proveedor elegido. Si aparece un «riesgo», sigue la recomendación de la pantalla. Distintas IP de salida del mismo proveedor (por ejemplo, distintos nodos de Google) no se marcan como fuga.

**¿Cómo configuro el DNS cifrado (DoH) en Windows 11?**
Windows 11 tiene DNS cifrado nativo, pero exige rellenar la IP del servidor, la plantilla DoH, activar «Cifrado requerido» y ocuparse de IPv4/IPv6 y de varias tarjetas. DNS Shield lo configura todo en un paso y muestra el estado real en la pantalla de inicio. A diferencia del DNS seguro del navegador, cubre todas las aplicaciones del equipo.

**¿Y el secuestro DNS del operador, el envenenamiento DNS o los anuncios inyectados?**
Cambia el DNS del sistema a un proveedor público cifrado: las consultas pasan a ser texto cifrado y el operador o una Wi-Fi pública ya no pueden leerlas ni alterarlas con facilidad. En China continental, empieza con AliDNS, Tencent DNSPod o 360 Secure DNS; para Cloudflare o Google, combina un proveedor extranjero con el Reenvío DNS local a través de tu proxy.

**Uso Clash o v2rayN, ¿puede seguir habiendo fuga DNS?**
Sí. Los clientes de proxy suelen interceptar solo el navegador o las aplicaciones que usan el proxy del sistema; el DNS propio de Windows y otros programas pueden seguir consultando al operador en texto plano. El Reenvío DNS local de DNS Shield apunta la tarjeta a `127.0.0.1`, cifra la consulta y la envía por tu proxy HTTP/SOCKS5 local al resolutor extranjero.

**¿Qué DNS público es más rápido: Ali, Tencent, 360, Google o Cloudflare?**
Depende de tu ubicación y de tu conexión. La página de test mide los 10 proveedores en paralelo, dos veces por nodo, ordena por latencia e indica cuáles se alcanzan directamente y cuáles necesitan proxy.

**¿Funciona en Windows 10?**
Windows 10 no tiene DNS cifrado (DoH) nativo, así que la app avisará de que no hay DNS cifrado del sistema. El Reenvío DNS local, el proxy, el test de velocidad, los diagnósticos y la recuperación de emergencia siguen sirviendo para revisar problemas. Para todas las funciones, usa Windows 11 (21H2 / compilación 22000 o posterior).

**¿Por qué pide permisos de administrador?**
Cambiar el DNS del sistema y los ajustes DoH de cada tarjeta requiere elevación. DNS Shield solo modifica ajustes relacionados con DNS.

**Estoy en China continental, ¿puedo usar Cloudflare o Google directamente?**
Normalmente no. En **Proxy y diagnóstico**, introduce el puerto HTTP o SOCKS5 de tu proxy local (o pulsa **Escanear proxy local**), guarda y prueba la conexión, y después activa **Reenvío DNS local** con un servidor extranjero. Los cinco proveedores de China continental funcionan directamente.

**Lo activé y me quedé sin Internet, ¿qué hago?**
Abre DNS Shield y pulsa **Restaurar DNS automático** o **Volver a DHCP** en la pantalla de inicio. Si la aplicación no arranca, usa el comando `netsh` que aparece en la zona de emergencia para volver a DNS automático.

**¿No aparece la página de acceso del Wi-Fi del hotel?**
Pulsa **Volver a DHCP**, completa el acceso y comprueba que tienes Internet; luego vuelve a activar el DNS cifrado.

**¿En qué se diferencia del «DNS seguro» del navegador?**
El DNS seguro del navegador solo cubre ese navegador. DNS Shield configura el DNS cifrado a nivel de Windows: las consultas de todas las aplicaciones (WeChat, juegos, herramientas de línea de comandos…) también van cifradas.

**¿La aplicación sube mis datos?**
No. No hay ningún servidor del autor: la configuración y los registros se guardan en tu equipo (por defecto `%APPDATA%\DnsShield`). Las consultas DNS van directamente al proveedor que elijas. Al iniciar, la comprobación de actualizaciones solo consulta la información de versión de GitHub y no sube tus ajustes ni tu historial de uso.

**¿Cómo lo desinstalo por completo?**
Desactiva el DNS cifrado en la app y restaura el DNS original, desactiva el Inicio con Windows, cierra el programa y borra su carpeta. También puedes eliminar `%APPDATA%\DnsShield`.

---

## Compilar desde el código fuente

Requisitos: Rust (cadena de herramientas GNU `x86_64-pc-windows-gnu`) y MinGW-w64 (para `windres` y el enlazador).

```powershell
git clone https://github.com/woosphinx/DNS-Shield.git
cd DNS-Shield
cargo build --release
```

La primera compilación descarga las dependencias; cuando estén en caché puedes añadir `--offline`.

Resultados en `target\release\`:

- `DNSShield.exe`
- `WebView2Loader.dll` (la copia automáticamente el script de compilación; debe distribuirse junto al ejecutable)

Arquitectura, estructura del proyecto, opciones de línea de comandos y notas de desarrollo: [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md).

---

## Versión

**v1.1.1** (2026-12-18) — corrige el inicio automático y la activación de la ventana.

- Corrige la falta de icono en la bandeja y de ventana principal al iniciar, y la imposibilidad de volver a mostrar la ventana.
- Repara automáticamente la ruta de una tarea de inicio obsoleta al ejecutarse como administrador.

**v1.1.0** (2026-12-18) — añade los cinco idiomas de interfaz y las actualizaciones automáticas.

- La interfaz está disponible en chino simplificado, chino tradicional (Hong Kong), inglés, francés y español, con sus README correspondientes.
- Al iniciar comprueba si hay una versión nueva en GitHub; tras tu confirmación, la descarga, sustituye el programa actual y permite reiniciar DNS Shield para aplicarla.

**v1.0.0** (2026-12-17) — primera versión pública.

Incluye todas las funciones principales: 10 proveedores de DNS cifrado, test de velocidad y selección automática, DNS cifrado de sistema en Windows 11, Reenvío DNS local con proxy local, prueba de fugas, diagnóstico de red, recuperación de emergencia y ayuda para portales cautivos, inicio con Windows, bandeja del sistema y avisos de estado.

---

## Una nota sobre la privacidad

DNS Shield modifica la configuración DNS del sistema, y no existe una solución mágica para la privacidad en línea. El DNS cifrado oculta qué **dominios** consultas, pero los propios sitios web, la huella del dispositivo o las características del tráfico aún pueden revelar información.

El programa toca ajustes de red. La recuperación está pensada para ser sencilla, pero conviene saber dónde están los botones de emergencia antes de empezar. Si DNS Shield te resulta útil, una estrella en GitHub siempre se agradece.