# DNS Shield — DNS cifrado en Windows, sin complicaciones

[简体中文](README.md) | [English](README.en.md) | [Français](README.fr.md) | **Español** | [繁體中文（香港）](README.zh-TW.md)

**Un interruptor cifra las consultas DNS de Windows. Se configura, se comprueba que funciona y, si algo falla, un clic devuelve la red al modo automático.**

![Ventana principal de DNS Shield](docs/screenshots/01-home.png)

---

## Qué es DNS Shield

DNS Shield hace una sola cosa: **permitir que quien quiere usar DNS cifrado lo haga en Windows sin pelearse con los ajustes del sistema, y decirle si la protección está funcionando de verdad.**

Windows 11 incorpora DNS cifrado (DoH), pero la opción está escondida, cada proveedor usa una plantilla distinta y además hay que ocuparse de IPv4/IPv6, varias tarjetas de red y la vuelta al texto plano. En China continental, Cloudflare o Google suelen ser inaccesibles directamente. DNS Shield reúne todos esos pasos en un interruptor, comprueba el resultado y ofrece una recuperación sencilla.

No es una navaja suiza de DNS, ni una VPN, ni cifra el contenido web. No oculta tu IP pública ni sustituye a un proxy. Protege el paso de resolución de nombres: las consultas DNS salen por el camino cifrado que elijas y la aplicación avisa claramente cuando pueden salir en claro, saltarse la protección o no se pueden verificar.

---

## Qué problemas resuelve

- **No quieres estudiar cómo se configura el DoH de Windows.** Elige un proveedor y pulsa Activar: plantilla, DNS IPv4/IPv6 en las tarjetas activas y bloqueo de la vuelta a texto plano se configuran de una vez.
- **Activaste el DNS cifrado pero no sabes si funciona.** La pantalla de inicio muestra cuatro estados sencillos: cifrado DNS, proxy DNS, DNS IPv6 y prueba de fuga DNS. Los detalles técnicos quedan en «Información avanzada».
- **Quieres DNS cifrado extranjero desde China continental.** Las consultas del sistema pasan por un proxy local HTTP / SOCKS5 existente o por un proxy transparente / TUN como Clash, con enrutamiento inteligente entre dominios nacionales y extranjeros.
- **El DNS cifrado te dejó sin conexión.** «Volver a DNS automático» está siempre a la vista y tiene prioridad sobre otras operaciones: primero la red, después el cifrado.

---

## Funciones

### Cinco idiomas de interfaz, mantenidos a la vez

Cambia entre 简体中文, 繁體中文（香港）, English, Français y Español desde el menú superior derecho. La elección se recuerda sin reiniciar. Interfaz, informes de fuga, mensajes de error y README se actualizan juntos; los nombres de los proveedores conservan su marca oficial.

### 10 proveedores de DNS cifrado, nacionales y extranjeros

| China continental | Extranjero |
| --- | --- |
| Alibaba AliDNS | Cloudflare |
| Tencent DNSPod | Google Public DNS |
| 360 Secure DNS | Quad9 |
| OneDNS Pure (ThreatBook) | AdGuard DNS |
| AdGuard Private (Ningping) | OpenDNS |

- Prueba de velocidad simultánea con un clic, ordenada por latencia, que recomienda el nodo más rápido accesible en tu red.
- Si falla, indica la causa real (tiempo agotado, conexión reiniciada, error de certificado, proxy inaccesible) y dónde revisar.
- La selección manual siempre está disponible, con un aviso de que no hay datos de velocidad que la respalden.

### DNS cifrado nativo de Windows (nivel sistema)

- Usa el DoH nativo de Windows 11, así que cubre todas las aplicaciones, no solo el navegador.
- Configura IPv4 e IPv6 en las tarjetas físicas activas.
- Fuerza `AllowFallbackToUdp` a false: si falla el DoH, Windows devuelve un error en vez de volver en silencio al DNS en claro del operador.
- Desactiva la consulta simultánea por varias tarjetas de Windows para reducir fugas por otra tarjeta.
- Comprueba al iniciar si el sistema lo admite y lo dice claramente, sin fingir que la protección está activa.

### Reenvío DNS local y enrutamiento inteligente

- Escucha en `127.0.0.1:53` y `[::1]:53` (UDP + TCP) y reenvía las consultas por HTTPS.
- Admite proxies locales **HTTP / SOCKS5** (con usuario y contraseña) y **proxy transparente / TUN** sin puerto local.
- **Enrutamiento inteligente**: los dominios nacionales van directos a un DoH nacional y los extranjeros a un DoH extranjero; para dominios desconocidos se prefiere el extranjero por defecto (directo al DoH extranjero) y se puede cambiar a prioridad nacional o privacidad (nunca se envía primero a un DNS nacional).
- Las listas proceden de `Loyalsoldier/v2ray-rules-dat` y `Loyalsoldier/geoip`, con actualización automática y manual.
- Escáner de proxy local integrado que rellena los puertos habituales de Clash, v2rayN y similares.
- Si falla el ascendente, el proxy o la ruta TUN, devuelve `SERVFAIL` en lugar de pasar en silencio a texto plano. Si falla el ascendente principal, hace un único intento de emergencia cifrado con Alibaba DoH; si también falla, sigue devolviendo `SERVFAIL`.

### Prueba de fuga: configuración local y salida DNS

La prueba se divide en **Configuración local** y **Salida DNS**, cada una con cuatro estados: **Seguro / Advertencia / Fallo / Desconocido**. Lo que no se puede verificar se marca como Desconocido, nunca como seguro por defecto. Si IPv6 no está activado, no se comprueba IPv6 y no se genera ningún elemento «Desconocido».

- **Configuración local**: DNS IPv4 de todas las tarjetas activas (y DNS IPv6 cuando el sistema tiene IPv6 activado), configuración DoH nativa de Windows, `AllowFallbackToUdp`, estado del DNS local, tarjetas no administradas y ajustes DNS sin protección.
- **Salida DNS**: muestra el proveedor ascendente, la IP real del resolutor recursivo, su red/región, si coincide con lo esperado y si la región de salida DNS difiere de la del proxy. La dirección observada es **la IP de origen del resolutor recursivo**, no la IP pública que usa el navegador para visitar sitios; nunca se confunden.

> La prueba de ruta DNS mediante un servidor autoritativo dedicado obligaría al usuario común a desplegar su propio dominio y servicio de prueba, así que no está integrada y ya no muestra «Desconocido» cuando no está disponible.

### Protección IPv6

- El DNS IPv6 del sistema solo se apunta a `::1` cuando las escuchas UDP y TCP en `[::1]:53` arrancan correctamente; si alguna falla, se informa y no se escribe un DNS `::1` inválido.
- Cuando IPv6 está activado, prueba por separado IPv6 UDP 53 y TCP 53 y revisa si alguna tarjeta activa tiene DNS IPv6 sin proteger.
- Cuando IPv6 está activado, comprueba si la ruta IPv6 predeterminada puede saltarse el proxy transparente.
- Si IPv6 no está activado en el sistema, IPv6 no interviene en la prueba y no genera avisos ni «Desconocido»; no fuerza la activación de IPv6.

### Supervisión de cambios de red

Vuelve a escanear y comprobar cuando aparece una tarjeta, cambia la dirección DNS, se alterna Wi-Fi y Ethernet, se conecta o desconecta una VPN, aparece una tarjeta virtual, el sistema sale de suspensión o se reinicia el servicio. Avisa de tarjetas activas no administradas y no modifica automáticamente el DNS de VPN, Clash TUN, Hyper-V, WSL u otras tarjetas virtuales.

### Respuesta de las operaciones y recuperación de emergencia

- Activar, desactivar, probar velocidad, prueba de fuga, diagnóstico, ajustes de proxy, inicio automático y actualizaciones muestran una ventana de progreso con pasos, animación y tiempo transcurrido.
- La ventana mantiene un botón «Volver a DNS automático ahora» que detiene otras operaciones y restaura primero el DNS automático: la conexión va antes que el cifrado.
- La restauración del DNS se gestiona en salida normal, salida anormal/cierre inesperado, actualización y desinstalación: la salida normal restaura el DNS original, la anormal la recupera el vigilante y el estado se muestra claramente en el inicio.
- Explica por qué pueden no abrirse los portales cautivos de Wi-Fi público e incluye comandos `netsh` manuales.

### Actualizaciones automáticas

- Comprueba GitHub Releases en segundo plano al iniciar o manualmente con «Buscar actualizaciones».
- Si hay una versión nueva, puede descargarla y sustituir el programa tras validar el archivo y guardar una copia de la versión anterior.
- Si la instalación automática no es posible, un diálogo ofrece «Actualizar» para abrir la página Releases en el navegador; nunca finge que la actualización se completó.

### Otros detalles

- **Ventana compacta**: `1000×700` por defecto, mínimo `760×560`; el usuario normal solo necesita las cuatro tarjetas de estado y el interruptor principal.
- **Inicio con Windows**: usa el Programador de tareas, arranca en silencio en la bandeja y funciona en Windows 10 y 11.
- **Bandeja del sistema**: cerrar la ventana mantiene la protección activa; el menú permite cambiar de proveedor, probar velocidad, comprobar fugas, restaurar DNS y salir.

---

## Capturas de pantalla

> Estas capturas se tomaron con el modo de demostración integrado (`--simulate`) y no modifican los ajustes reales del equipo.

| Prueba de velocidad | Prueba de fuga |
| --- | --- |
| ![Prueba de velocidad](docs/screenshots/02-speed.png) | ![Prueba de fuga](docs/screenshots/03-leak.png) |

| Proxy y diagnóstico | Guía |
| --- | --- |
| ![Proxy y diagnóstico](docs/screenshots/04-proxy.png) | ![Guía](docs/screenshots/05-guide.png) |

---

## Descarga y uso

### Requisitos

| Elemento | Requisito |
| --- | --- |
| Sistema | Windows 11 (21H2 / Build 22000 o posterior) para todas las funciones. Windows 10 no tiene DNS cifrado del sistema y lo indicará; el reenvío local, la prueba de velocidad, el diagnóstico y la recuperación siguen funcionando. |
| Runtime | WebView2 Runtime (incluido en Windows 11; disponible en Microsoft para sistemas antiguos) |
| Permisos | Cambiar el DNS del sistema requiere permisos de administrador |

### Primeros pasos

1. Descarga el ZIP desde la página **Releases** del repositorio.
2. Extráelo manteniendo `DNSShield.exe` y `WebView2Loader.dll` en la **misma carpeta**.
3. Clic derecho en `DNSShield.exe` → **Ejecutar como administrador**.
4. En el primer inicio, abre **Prueba de velocidad** para ver qué proveedores responden y cuál es el más rápido.
5. En **Ajustes de DNS**, elige un proveedor y pulsa **Activar**, o enciende el interruptor principal para probar y elegir automáticamente.
6. Ejecuta **Prueba de fuga** una vez. El usuario normal solo necesita los cuatro estados y el resultado global; despliega **Información avanzada** para ver detalles.

### Preguntas frecuentes

**¿En qué se diferencia del «DNS seguro» del navegador?**
El DNS seguro del navegador solo cubre ese navegador. DNS Shield configura el DNS cifrado a nivel de Windows para todas las aplicaciones, pero no ve el DNS seguro propio del navegador, una VPN ni aplicaciones con su propio DNS. Revisa esos casos por separado.

**¿Qué significan Seguro / Advertencia / Fallo / Desconocido en la prueba de fuga?**
Seguro: la comprobación pasó; Advertencia: configuración anómala o región distinta; Fallo: se encontró una ruta explícita en claro o un desvío; Desconocido: no se pudo verificar. Desconocido no significa seguro; sigue la explicación que aparece en la página.

**¿Y si IPv6 no está activado? ¿Por qué no aparece ningún elemento IPv6?**
Si IPv6 no está activado, IPv6 no interviene: la prueba no genera elementos IPv6 ni muestra «Desconocido» o avisos. El DNS IPv6, las escuchas UDP/TCP 53 y las rutas IPv6 predeterminadas solo se comprueban cuando IPv6 está realmente activado.

**¿La IP del resolutor recursivo es mi IP pública?**
No. Es la IP de origen que usa un resolutor recursivo al consultar un dominio de eco. Solo indica qué resolutor atendió la consulta; la IP pública de salida del navegador es otra cosa.

**¿Mostrará un desajuste entre la región de salida DNS y la del proxy?**
Sí. La prueba de salida DNS muestra la región del resolutor junto a la región de salida actual del proxy. Cuando se puede identificar con fiabilidad indica si coinciden; si no, muestra Desconocido en lugar de adivinar.

**¿Puedo usar Cloudflare o Google desde China continental?**
Normalmente no directamente. Configura un proxy local HTTP / SOCKS5 o un proxy transparente / TUN en **Proxy y diagnóstico**, y activa el reenvío DNS local con un ascendente extranjero. Los cinco proveedores nacionales funcionan directamente con el DNS cifrado del sistema.

**Lo activé y me quedé sin internet, ¿qué hago?**
Abre DNS Shield y pulsa **Volver a DNS automático** o **Restaurar DNS automático**, o usa el botón de emergencia al pie de la ventana de progreso. Primero se restaura el DNS automático para recuperar la conexión. Si la aplicación no arranca, usa el comando `netsh` que muestra la interfaz.

**El portal de inicio de sesión del Wi-Fi no aparece.**
Pulsa **Volver a DHCP**, inicia sesión y confirma que hay conexión, y luego vuelve a activar el DNS cifrado.

**¿La aplicación sube mis datos?**
No. No hay servidor del autor; los ajustes y registros se quedan en `%APPDATA%\DnsShield`. La comprobación de actualizaciones solo pide la información de versión de GitHub, sin subir ajustes ni historial.

**¿Cómo se desinstala por completo?**
Desactiva el DNS cifrado y restaura el DNS original, desactiva el inicio con Windows, cierra la aplicación y borra su carpeta; también puedes borrar `%APPDATA%\DnsShield`.

---

## Compilar desde el código fuente

Requisitos: Rust (cadena GNU `x86_64-pc-windows-gnu`) y MinGW-w64 (para `windres` y el enlazador).

```powershell
git clone https://github.com/woosphinx/DNS-Shield.git
cd DNS-Shield
cargo build --release
```

La primera compilación descarga dependencias; una vez en caché, añade `--offline`. Salidas en `target\release\`: `DNSShield.exe` y `WebView2Loader.dll` (la copia el script de compilación; ambas deben ir en la misma carpeta).

Para la estructura del proyecto, opciones de línea de comandos y notas de desarrollo, consulta [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md).

---

## Historial de versiones

**v1.3.0** (2026-12-19) — actualización de seguridad y experiencia respecto a v1.2.0 en GitHub.

Novedades:

- **Prueba de fuga DNS**: dos partes, configuración local y salida DNS. La configuración local cubre el DNS IPv4 de adaptadores activos (y DNS IPv6 cuando IPv6 está activado), DoH nativo de Windows, AllowFallbackToUdp, estado del servidor DNS local, adaptadores no gestionados y DNS sin proteger; la salida DNS muestra proveedor ascendente, IP y red/región del resolutor recursivo, si coincide con lo esperado y si la salida DNS coincide con la del proxy. Lo que no se puede verificar se muestra como «Desconocido», nunca como seguro por defecto; no se comprueba IPv6 cuando está desactivado y no se integra una prueba de ruta DNS autoritativa que exija al usuario desplegar su propio servicio.
- **Protección IPv6 DNS**: en modo de reenvío local, el DNS IPv6 del sistema solo se apunta a ::1 tras confirmar que las escuchas IPv6 UDP 53 y TCP 53 están activas; los fallos se informan de forma explícita y no se escribe un DNS inválido. Cuando IPv6 está activado, revisa DNS IPv6 sin proteger y rutas predeterminadas IPv6 que puedan saltarse el proxy; IPv6 desactivado no se trata como riesgo.
- **Supervisión dinámica de adaptadores de red**: vuelve a escanear y comprobar al aparecer una tarjeta, cambiar su DNS, alternar Wi-Fi/Ethernet, conectar o desconectar una VPN, añadir una tarjeta virtual, reanudar tras suspensión o reiniciar el servicio. Distingue tarjetas físicas y virtuales para no modificar a ciegas Clash, VPN, Hyper-V o WSL.
- **Fail Closed y recuperación de emergencia**: no vuelve en silencio a DNS en claro si falla el DoH ascendente, el proxy HTTP/SOCKS5, Clash TUN está apagado, se corta la red, falla la escucha IPv6 o el servicio DNS local sale con error. El reenvío local devuelve SERVFAIL; el DoH del sistema mantiene AllowFallbackToUdp=false y verifica su estado; el DNS original se restaura al salir, tras un cierre anómalo, al actualizar y al desinstalar; «Volver a DNS automático» tiene prioridad y cancela otras operaciones para restablecer la conexión primero.
- **Indicador de progreso**: las acciones largas (activar, desactivar, test de velocidad, prueba de fuga) muestran una ventana con pasos, animación, tiempo de espera y botón de emergencia «Volver a DNS automático».
- **Actualización automática y comprobación de versión** con GitHub Releases, descarga/sustitución integrada y enlace a Releases si no puede instalarse.
- **Cinco idiomas sincronizados**: chino simplificado, chino tradicional (Hong Kong), inglés, francés y español en interfaz, informes, errores y README.

Correcciones:

- Handshake DoH a través de proxy roto por una doble resolución DNS aunque el proxy funcionara.
- Quad9 DoH requiere HTTP/2 pero se marcaba como fallo con HTTP 505.
- Textos dinámicos sin traducir, terminología tradicional incoherente y entradas corruptas del diccionario i18n.
- IPv6 contado como protegido antes de que el servidor DNS IPv6 estuviera funcionando.
- Ausencia de respuesta visual durante operaciones largas.

Mejoras:

- Inicio simplificado en cuatro tarjetas de estado: cifrado DNS, proxy DNS, IPv6 DNS y prueba de fuga DNS; los detalles técnicos pasan a «Información avanzada».
- Los cinco README se reescribieron como presentación clara del producto.

**v1.2.0** (2026-12-18) — enrutamiento DNS inteligente nacional/extranjero, ventana de inicio compacta, proxy transparente / TUN y actualización automática de listas.

**v1.1.1** (2026-12-18) — corregidos el icono ausente en la bandeja al autoiniciar y la activación de la ventana; repara rutas antiguas de la tarea de inicio.

**v1.1.0** (2026-12-18) — cinco idiomas de interfaz (chino simplificado, chino tradicional de Hong Kong, inglés, francés y español) con sus README.

**v1.0.0** (2026-12-17) — primera versión pública: 10 proveedores de DNS cifrado, prueba de velocidad y selección automática, DoH del sistema de Windows 11, reenvío DNS local con proxy local, prueba de fuga, recuperación de emergencia, inicio con Windows y bandeja del sistema.

---

## Alcance y límites

DNS Shield modifica ajustes DNS del sistema y no es una herramienta universal de privacidad. El DNS cifrado solo oculta qué **dominios** consultas; no cifra el contenido de las páginas ni oculta tu IP pública. Los sitios, las huellas del dispositivo y los patrones de tráfico aún pueden revelar información.

La aplicación toca ajustes de red. La recuperación está pensada para ser de un clic, pero conviene saber dónde está «Volver a DNS automático» antes de empezar. Si DNS Shield te resulta útil, una estrella siempre se agradece.