# DNS Shield — DNS cifrado en Windows, sin complicaciones

[简体中文](README.md) | [English](README.en.md) | [Français](README.fr.md) | **Español** | [繁體中文（香港）](README.zh-TW.md)

**Un interruptor para cifrar las consultas DNS de Windows: fácil de configurar, verificable y con vuelta al DNS automático en un clic.**

![Pantalla principal de DNS Shield](docs/screenshots/01-home.png)

---

## Qué es DNS Shield

DNS Shield hace una sola cosa y la hace bien: **facilita usar DNS cifrado sin rebuscar en los ajustes de Windows y muestra si de verdad está funcionando.**

Windows 11 incluye DNS-over-HTTPS (DoH), pero la opción está escondida, cada proveedor usa una dirección de plantilla distinta y hay que ocuparse de IPv4 / IPv6, varias tarjetas de red y el respaldo en texto claro. En China continental, los proveedores DoH extranjeros como Cloudflare o Google suelen ser inalcanzables directamente. DNS Shield reúne todos esos pasos en un interruptor, verifica el resultado y mantiene lista una recuperación de emergencia.

No es una navaja suiza de DNS ni una VPN: no cifra el contenido de las páginas ni oculta tu IP pública. Protege el paso de consulta de dominios: las consultas DNS del sistema salen por el canal cifrado que elijas, y la aplicación avisa claramente si hay respaldo en claro, desvío o un estado que no se puede verificar.

---

## Funciones principales

### 10 proveedores DNS cifrados con prueba de velocidad

| Nacional (China continental) | Extranjero |
| --- | --- |
| Alibaba AliDNS | Cloudflare |
| Tencent DNSPod | Google Public DNS |
| 360 Secure DNS | Quad9 |
| OneDNS Pure (ThreatBook) | AdGuard DNS |
| AdGuard Private (Ningping) | OpenDNS |

- Prueba de velocidad concurrente con un clic, ordenada por latencia y recomendación automática del proveedor alcanzable más rápido.
- Motivos de fallo claros (tiempo agotado, conexión reiniciada, error de certificado, proxy inaccesible, etc.).
- Selección manual disponible, con aviso de que no hay datos de velocidad para esa opción.

### DNS cifrado nativo de Windows (nivel sistema)

- Usa DoH nativo de Windows 11 y cubre todas las aplicaciones, no solo el navegador.
- Configura IPv4 e IPv6 en las tarjetas físicas activas.
- Fuerza `AllowFallbackToUdp` desactivado: si falla el cifrado devuelve error en lugar de volver en silencio al DNS en claro del operador.
- Desactiva la resolución multi-tarjeta simultánea de Windows para reducir fugas por otras tarjetas.
- Comprueba el soporte al iniciar y avisa con honestidad si el sistema no lo admite.

### Reenvío DNS local y enrutamiento inteligente

- Escucha en `127.0.0.1:53` y `[::1]:53` (UDP + TCP) y reenvía consultas por HTTPS.
- Admite proxies locales **HTTP / SOCKS5** (con usuario y contraseña) y **proxy transparente / TUN** sin puerto local.
- **Enrutamiento inteligente**: los dominios nacionales van directos a un DoH nacional y los extranjeros a un DoH extranjero. Los dominios desconocidos prefieren **el extranjero por defecto**, con opción de prioridad nacional o privacidad (nunca se envía primero a un DNS nacional).
- Elige DNS nacional / internacional en la pantalla principal; el modo «sin enrutamiento inteligente» envía todos los dominios a un solo DNS cifrado.
- Listas de `Loyalsoldier/v2ray-rules-dat` y `Loyalsoldier/geoip`, con actualización automática y manual.
- Escáner de puertos de proxy local integrado para rellenar los puertos habituales con un clic.

### Prueba de fuga DNS

Se divide en **Configuración local** y **Salida DNS**, cada una con cuatro estados: **Seguro / Advertencia / Fallo / Desconocido**. Lo que no se puede verificar se marca como Desconocido, nunca como seguro.

- **Configuración local**: DNS IPv4 de tarjetas activas (y DNS IPv6 cuando IPv6 está activado), ajustes DoH nativos de Windows, `AllowFallbackToUdp`, estado de escucha del DNS local, tarjetas no administradas y ajustes DNS sin protección.
- **Salida DNS**: proveedor ascendente, IP real del resolutor recursivo y su red / región, si coincide con lo esperado y si la región de salida DNS coincide con la del proxy. La dirección observada es la del resolutor recursivo, no la IP pública de salida del navegador.
- Si IPv6 no está activado, IPv6 no interviene y no genera advertencias ni «Desconocido».
- Sin prueba de ruta DNS autoritativa que obligue al usuario a desplegar su propio dominio y servidor de prueba.

### Protección IPv6 y comportamiento fail-closed

- El DNS IPv6 del sistema solo apunta a `::1` cuando las escuchas UDP y TCP en `[::1]:53` han funcionado; cualquier fallo se informa explícitamente.
- Con IPv6 activado, comprueba el DNS IPv6 de tarjetas activas y las rutas predeterminadas IPv6 que puedan saltarse un proxy transparente; si IPv6 no está activado, no hace comprobaciones innecesarias.
- Si falla el ascendente, el proxy o la ruta TUN, devuelve `SERVFAIL` en lugar de pasar en silencio a DNS en claro. Si falla el ascendente principal, hace un único intento de emergencia cifrado con Alibaba DoH; si también falla, sigue devolviendo `SERVFAIL`.
- Vuelve a analizar tras cambios de tarjeta o DNS, cambio Wi-Fi / Ethernet, conexión o desconexión VPN, reanudación tras suspensión y reinicio del servicio. No modifica tarjetas virtuales de Clash, VPN, Hyper-V o WSL.
- «Restaurar DNS automático» y «Volver a DHCP (automático)» permanecen en la página Ajustes de DNS y tienen prioridad sobre otras operaciones para recuperar antes la conectividad.
- El DNS original se restaura al salir con normalidad, tras un fallo, al actualizar y al desinstalar.

### Protección contra fugas de WebRTC del navegador (desactivada por defecto)

- La pantalla principal incluye un interruptor **Protección contra fugas de WebRTC del navegador**, **desactivado por defecto**.
- Se aplica a **Chrome, Edge y Brave**: las políticas del navegador prohíben que UDP sin proxy exponga la IP pública, reforzadas con reglas del Firewall de Windows que bloquean UDP del navegador y los puertos STUN/TCP habituales, corrigiendo versiones de Edge que ignoran la política.
- Surte efecto tras reiniciar el navegador; al desactivarlo se restauran las políticas originales y se eliminan las reglas de firewall.
- Mientras está activado se limita el UDP directo del navegador, por lo que algunas llamadas de audio/vídeo web pueden verse afectadas; desactiva el interruptor para restaurarlas.

### Núcleo en segundo plano independiente; la ventana es solo la interfaz

- El reenvío DNS local, el enrutamiento inteligente, la comprobación del proxy y el mantenimiento del DNS del sistema los realiza un proceso núcleo independiente en segundo plano; cerrar la ventana o un fallo de la interfaz no detiene el reenvío.
- Al reabrir la aplicación se reconecta automáticamente al núcleo activo; solo una salida explícita permite al núcleo limpiar y restaurar el DNS del sistema.
- Tras suspensión / hibernación, cambios de red o un fallo de escucha, el núcleo comprueba y reconstruye el DNS local automáticamente; tras 3 fallos consecutivos aplica el DNS automático Fail-Safe para que la tarjeta no quede atascada en `127.0.0.1`.

### Experiencia de uso y actualizaciones automáticas

- Las operaciones largas (activar, desactivar, prueba de velocidad, prueba de fuga, diagnóstico, aplicar configuración) muestran una ventana de progreso con pasos, animación y tiempo transcurrido.
- Compara la versión con GitHub Releases al iniciar y al pulsar manualmente; puede descargar y sustituir automáticamente. Si la instalación automática no está disponible, un diálogo abre la página de Releases.
- Cinco idiomas de interfaz: chino simplificado, chino tradicional (Hong Kong), inglés, francés y español, con interfaz, informes, errores y README sincronizados y elección recordada.

---

## Capturas de pantalla

> Estas capturas proceden de la interfaz real de v1.3.0; los nombres de red y las direcciones IP están ocultos.

| Prueba de velocidad | Prueba de fuga |
| --- | --- |
| ![Prueba de velocidad](docs/screenshots/02-speed.png) | ![Prueba de fuga](docs/screenshots/03-leak.png) |

| Proxy y diagnóstico | Reenvío DNS local y split |
| --- | --- |
| ![Proxy y diagnóstico](docs/screenshots/04-proxy.png) | ![Reenvío DNS local y split](docs/screenshots/08-local-dns.png) |

| Ajustes de DNS | Guía de uso |
| --- | --- |
| ![Ajustes de DNS](docs/screenshots/06-dns-settings.png) | ![Guía de uso](docs/screenshots/05-guide.png) |

Consulta la **[Guía de uso](docs/GUIDE.es.md)** ilustrada para ver los pasos detallados: dónde está cada función, cómo usarla y cómo recuperarse si algo va mal.

---

## Descarga y uso

> Para los pasos ilustrados, consulta la **[Guía de uso](docs/GUIDE.es.md)**.

### Requisitos

| Elemento | Requisito |
| --- | --- |
| Sistema | Windows 11 (21H2 / Build 22000 o posterior) para todas las funciones; Windows 10 carece de DoH del sistema y se indicará como no compatible, aunque el reenvío local, la prueba de velocidad, el diagnóstico y la recuperación siguen funcionando |
| Entorno | WebView2 Runtime (incluido en Windows 11; instalable desde Microsoft en sistemas antiguos) |
| Permisos | Se requieren permisos de administrador para modificar el DNS del sistema y activar la protección WebRTC |

### Primeros pasos

1. Descarga el archivo comprimido desde la página **Releases** del repositorio.
2. Descomprímelo y confirma que `DNSShield.exe` y `WebView2Loader.dll` están en la **misma carpeta**.
3. Clic derecho en `DNSShield.exe` → **Ejecutar como administrador**.
4. Pulsa primero **Prueba de velocidad** para ver qué proveedores responden y cuál es el más rápido.
5. Elige un DNS y actívalo en la pantalla principal, o activa el interruptor principal para que elija automáticamente.
6. Ejecuta **Prueba de fuga**. Si necesitas protección WebRTC en el navegador, activa su interruptor y reinicia el navegador.

### Preguntas frecuentes

**¿En qué se diferencia del DNS seguro del navegador?**  
El DNS seguro del navegador solo cubre sus propias solicitudes. DNS Shield configura el DNS cifrado del sistema de Windows para todas las aplicaciones; no ve el DNS seguro activado dentro de un navegador, una VPN u otra aplicación con DNS cifrado propio.

**¿Por qué no aparece ningún elemento IPv6 si IPv6 está desactivado?**  
Si IPv6 no está activado no interviene, así que no se genera ningún elemento IPv6 ni advertencia «Desconocido».

**¿La IP del resolutor recursivo que aparece es mi IP pública?**  
No. Es la IP de origen que usa el resolutor recursivo para consultar un dominio de eco e indica qué resolutor atendió la consulta; la IP pública de salida del navegador es otra cosa.

**¿Se puede usar Cloudflare / Google en China continental?**  
Normalmente no de forma directa. Configura un proxy local HTTP / SOCKS5 o un proxy transparente / TUN en Proxy y diagnóstico, activa el reenvío DNS local y elige un ascendente extranjero. Los cinco proveedores nacionales funcionan directamente con DoH del sistema.

**¿Qué hago si después de activarlo no hay internet?**  
Ve a **Ajustes de DNS** y pulsa **Volver a DHCP (automático)** o **Restaurar DNS automático**, o usa la entrada de emergencia de la ventana de progreso; restaura primero el DNS automático del sistema. Si la aplicación no abre, usa el comando `netsh` que muestra la interfaz.

**¿La aplicación sube mis datos?**  
No. No hay servidor del autor; la configuración y los registros se quedan en `%APPDATA%\DnsShield`. La comprobación de actualizaciones solo solicita los metadatos de GitHub Releases.

---

## Compilar desde el código fuente

Requisitos: Rust (cadena `x86_64-pc-windows-gnu`) + MinGW-w64 (para `windres` y el enlazador).

```powershell
git clone https://github.com/woosphinx/DNS-Shield.git
cd DNS-Shield
cargo build --release
```

La primera compilación descarga dependencias. Los resultados quedan en `target\release\`: `DNSShield.exe` y `WebView2Loader.dll` (copiado automáticamente por el script de compilación; ambos deben ir en la misma carpeta al distribuir).

Consulta [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md) para la estructura del proyecto, opciones de CLI y notas de desarrollo.

---

## Historial de versiones

### Cambios de la v1.3.2 respecto a la v1.3.1

**Optimización de la interfaz en reposo:**

- Las animaciones permanentes de la pantalla principal solo se reproducen durante una operación; la pantalla en reposo deja de redibujarse continuamente.
- Cuando la ventana se oculta en la bandeja o se minimiza, se pausan la consulta y las animaciones de la interfaz y se oculta WebView2; al reabrir se actualiza el estado de inmediato.
- El núcleo en segundo plano, el reenvío DNS local y el enrutamiento inteligente no cambian.

### Cambios de la v1.3.1 respecto a la v1.3.0

**Añadido y mejorado:**

- **Núcleo en segundo plano independiente**: el reenvío DNS local, el enrutamiento inteligente, la comprobación del proxy y el mantenimiento del DNS del sistema pasan a un proceso en segundo plano separado, mientras la ventana es solo la interfaz de control; cerrar la ventana o un fallo de la interfaz no interrumpe el reenvío DNS y reabrir la aplicación se reconecta automáticamente.
- **Auto-recuperación tras suspensión / hibernación**: el núcleo comprueba la escucha DNS local y la reconstruye automáticamente tras suspensión, hibernación o cambios de red; tras 3 fallos consecutivos aplica el DNS automático Fail-Safe para que la tarjeta no quede atascada en `127.0.0.1`.
- **Salida más clara**: cerrar la ventana solo cierra la interfaz; salir explícitamente permite al núcleo limpiar el reenvío local y restaurar el DNS original.
- Interfaz y documentación sincronizadas en los cinco idiomas.

### Cambios de la v1.3.0 respecto a la v1.2.0

**Añadido:**

- **Prueba de fuga DNS mejorada**: separada en configuración local y salida DNS, mostrando propietario del resolutor, coincidencia con lo esperado y coherencia con la región de salida del proxy; lo no verificable se marca como Desconocido, IPv6 desactivado no interviene y no se exige un servicio de prueba autoritativo propio.
- **Protección DNS IPv6**: escribe `::1` solo tras el éxito de las escuchas IPv6 UDP / TCP 53 y comprueba DNS IPv6 sin protección y rutas predeterminadas IPv6 que puedan saltarse el proxy.
- **Supervisión dinámica de tarjetas de red**: vuelve a comprobar tras cambios de tarjeta o DNS, cambio Wi-Fi / Ethernet, conexión o desconexión VPN, reanudación y reinicio del servicio.
- **Protección fail-closed y recuperación de emergencia**: si falla el ascendente, el proxy o el TUN devuelve `SERVFAIL` en vez de usar texto claro; salida, fallo, actualización, desinstalación y «Restaurar DNS automático» restauran la configuración original.
- **Ventanas de progreso**: las operaciones largas muestran pasos, animación, tiempo transcurrido y acceso a recuperación de emergencia.
- **Actualizaciones automáticas y comprobación de versión**: compara con GitHub Releases y puede descargar y sustituir automáticamente; si no, avisa y abre la página de Releases.
- **Protección contra fugas de WebRTC del navegador**: interruptor desactivado por defecto en la pantalla principal que bloquea la exposición de la IP pública por UDP sin proxy en Chrome, Edge y Brave mediante políticas del navegador y reglas del Firewall de Windows.
- **Cambio a modo DNS único**: un clic en la pantalla principal desactiva el enrutamiento inteligente y envía todos los dominios a un solo DNS cifrado.

**Mejoras y correcciones:**

- La política de dominios desconocidos en enrutamiento inteligente pasa a ser **prioridad extranjera** por defecto, con prioridad nacional o privacidad aún seleccionables.
- La pantalla principal se centra en cuatro tarjetas de estado y la selección de DNS; los ajustes avanzados están en sus páginas e «Información avanzada».
- Corregido el DNS rebinding en el handshake DoH con proxy local, los falsos fallos HTTP/2 de Quad9, el falso «Desconocido» de salida de proxy con DNS nacional en modo único y las escuchas IPv6 contadas como protegidas antes de estar listas.
- Corregidos los avisos «Desconocido» con IPv6 desactivado, textos dinámicos sin traducir y terminología incoherente en chino tradicional.
- Interfaz y documentación sincronizadas en chino simplificado, chino tradicional (Hong Kong), inglés, francés y español.

---

## Alcance y límites

DNS Shield modifica la configuración DNS del sistema; no es una herramienta de privacidad universal. El DNS cifrado oculta los **dominios** consultados, pero no cifra el contenido de las páginas ni oculta la IP pública; los sitios, las huellas del dispositivo y los patrones de tráfico aún pueden revelar información. La protección WebRTC solo impide que el navegador exponga la IP pública por canales sin proxy y no sustituye a un proxy o una VPN.

Como la herramienta toca ajustes de red del sistema, recuerda dónde están **Restaurar DNS automático** y **Volver a DHCP (automático)** en la página Ajustes de DNS antes de activarla.