# DNS Shield — cifrado DNS del sistema y protección contra fugas para Windows

**Haz que las consultas DNS vayan por un canal cifrado y mantén el control de la resolución de nombres.**

[简体中文](README.md) | [繁體中文（香港）](README.zh-TW.md) | [English](README.en.md) | [Français](README.fr.md) | **Español**

![Pantalla principal de DNS Shield](docs/screenshots/01-home.png)

DNS Shield es una herramienta de cifrado DNS y protección contra fugas para Windows. Reúne en un interruptor los pasos necesarios para usar el DNS cifrado nativo de Windows 11 y, además, ofrece reenvío DNS local, split inteligente entre dominios nacionales y extranjeros, prueba de fugas DNS, protección IPv6 y recuperación tras fallos para Windows 10 y 11. Si quieres usar DNS cifrado de forma fiable en una red de China continental, o confirmar adónde van las consultas DNS mientras usas un proxy como Clash / mihomo, te ahorra editar el registro, montar plantillas DoH y revisar cada ajuste a mano.

A diferencia de un simple cambiador de DNS, DNS Shield no solo sustituye direcciones: comprueba la ruta real de resolución, informa de un error cuando falla la consulta cifrada o se desconecta el proxy, y restaura los ajustes del sistema tras un cierre anormal. A diferencia del DNS seguro del navegador, gestiona el DNS del sistema de Windows para los programas que usan el resolutor del sistema; el DNS seguro propio de un navegador, una VPN o el DNS cifrado integrado en una aplicación pueden seguir funcionando por separado. Tampoco es una VPN ni un proxy de todo el tráfico: no transporta el tráfico web ni de aplicaciones y no cambia tu IP pública.

## Cuándo usarlo

- Quieres usar Alibaba AliDNS, Tencent DNSPod, Cloudflare, Google u otro DNS cifrado en Windows sin configurar plantillas y tarjetas a mano.
- Quieres que los dominios nacionales vayan a un DNS nacional y los extranjeros a un DNS cifrado extranjero, con los dominios desconocidos prefiriendo el extranjero por defecto.
- Tienes un proxy local HTTP / SOCKS5 o un proxy transparente / TUN y no quieres que el DNS vuelva en silencio al DNS en claro del operador cuando el proxy se cae.
- Quieres comprobar si el DNS del sistema sigue apuntando al reenvío local, si hay DNS IPv6 sin protección y si el resolutor recursivo real coincide con lo esperado.
- Te preocupa la exposición por varias tarjetas de red de Windows, IPv6 o WebRTC del navegador y quieres una protección auxiliar opcional.
- Tu PC entra en suspensión o hibernación y quieres que el DNS local se recupere automáticamente al despertar, sin dejar la tarjeta atascada en `127.0.0.1`.

> DNS Shield no está pensado para ocultar tu IP pública, saltar restricciones de acceso a la red ni cifrar el contenido de las páginas.

## Funciones principales

### A. Diez proveedores DNS públicos con prueba de velocidad concurrente

**Qué puedes hacer:** elegir entre 10 proveedores DoH: Alibaba AliDNS, Tencent DNSPod, 360 Secure DNS, OneDNS Pure y AdGuard Private (Ningping) en China continental; Cloudflare, Google Public DNS, Quad9, AdGuard DNS y OpenDNS en el extranjero. Un clic en **Prueba de velocidad** prueba todos los proveedores en paralelo, los ordena por latencia y recomienda el más rápido y accesible en la red actual.

**Por qué importa:** no hace falta buscar direcciones DoH, probar la conectividad uno a uno ni adivinar qué proveedor es más rápido.

**Detalles y límites:** los resultados reflejan la latencia de tu red, proxy y operador en ese momento, no una clasificación permanente. Si eliges manualmente un proveedor sin datos de prueba, la interfaz te lo indica. El DNS extranjero puede no ser accesible directamente en algunas redes y entonces requiere un proxy y reenvío DNS local.

### B. DoH nativo de Windows (Windows 11)

**Qué puedes hacer:** en **Ajustes de DNS**, elegir un proveedor y activar el DNS cifrado. El DoH nativo de Windows 11 toma el control del DNS IPv4 e IPv6 de las tarjetas físicas activas. También se puede desactivar la resolución multi-tarjeta simultánea de Windows para reducir fugas por otras tarjetas.

**Por qué importa:** las consultas del sistema usan DoH sin depender de un proceso de reenvío local, y Windows puede seguir usando el DNS cifrado configurado si la aplicación termina de forma anormal.

**Detalles y límites:** requiere Windows 11 Build 22000 o posterior y la capacidad del sistema `Add-DnsClientDohServerAddress`. Windows 10 no admite este modo y debe usar reenvío DNS local. El modo estricto no permite volver a DNS UDP en claro. Se guarda una instantánea de los ajustes DNS antes de activar y se restaura al desactivar, al salir explícitamente, con **Restaurar DNS automático** o **Volver a DHCP (automático)**.

### C. Reenvío DNS local y compatibilidad con proxies

**Qué puedes hacer:** en **Proxy y diagnóstico**, activar el reenvío DNS local para que Windows envíe las consultas a `127.0.0.1:53` y `[::1]:53`, y el núcleo en segundo plano las reenvía por HTTPS al DNS ascendente cifrado. Admite conexión directa, proxies locales HTTP CONNECT, proxies SOCKS5 (con usuario y contraseña opcionales) y proxy transparente / TUN. Puedes usar un solo ascendente o activar el split inteligente. La interfaz incluye un escáner de puertos de proxy locales habituales.

**Por qué importa:** Windows 10 también puede usar DNS cifrado; un DoH extranjero puede salir por un proxy local; los dominios nacionales y extranjeros pueden usar ascendentes distintos; y si falla el proxy o el ascendente, DNS Shield no cambia en silencio a DNS en claro.

**Detalles y límites:** el reenvío local ocupa UDP y TCP en `127.0.0.1:53` y `[::1]:53`, así que falla al iniciar si otro programa usa el puerto 53. El modo proxy transparente / TUN comprueba primero el entorno TUN y la ruta DoH real; si no puede confirmar que el tráfico pasa por TUN, no se conecta directamente a un ascendente extranjero. El reenvío local se ejecuta en un núcleo en segundo plano independiente: cerrar la ventana o salir de la interfaz no lo detiene. Elegir **Salir** detiene el reenvío y restaura el DNS original.

### D. Split inteligente entre dominios nacionales y extranjeros

**Qué puedes hacer:** elegir un DNS nacional y un DNS internacional en **Inicio → Selección de DNS** o en **Proxy y diagnóstico → Reenvío DNS local**. Los dominios nacionales reconocidos van directamente al ascendente nacional; los dominios extranjeros salen por la ruta proxy configurada hacia el ascendente extranjero. Los dominios desconocidos prefieren **el extranjero por defecto** y se pueden cambiar a **prioridad nacional** o **privacidad primero**. Inicio también ofrece el modo DNS único **No usar split inteligente** en un clic, que envía todos los dominios a un mismo resolutor cifrado.

**Por qué importa:** los dominios nacionales obtienen una resolución más rápida y respuestas regionales más precisas, mientras los extranjeros usan resolución cifrada en el extranjero. Quien prioriza la privacidad puede elegir privacidad primero para que un dominio desconocido nunca se envíe antes a un DNS nacional.

**Detalles y límites:** las listas proceden de las listas de dominios `v2ray-rules-dat` y de la base de IP chinas `geoip` de Loyalsoldier. La aplicación comprueba actualizaciones tras iniciar (aproximadamente cada 6 horas, sin volver a descargar en 24 horas) y también puedes pulsar **Actualizar reglas de split**. En prioridad nacional, si el ascendente nacional devuelve una IP fuera de China continental, la consulta se envía al ascendente extranjero; en privacidad primero solo se pregunta al ascendente extranjero y un fallo sigue siendo un fallo sin volver al nacional. Las listas inevitablemente tienen clasificaciones erróneas; si hace falta, cambia al modo DNS único.

### E. Prueba de fugas DNS e inspección de salida

**Qué puedes hacer:** en **Prueba de fugas**, ver por separado **Configuración local** y **Salida DNS**. Cada elemento tiene uno de cuatro estados: **Seguro / Advertencia / Fallo / Desconocido**. La página muestra cada problema, su consejo e información sobre el proveedor ascendente y el resolutor recursivo real.

**Por qué importa:** detecta un DNS de tarjeta vuelto a automático, DNS IPv6 sin protección, un reenviador local detenido, tarjetas no gestionadas o una vuelta atrás del modo cifrado; también confirma si el resolutor recursivo que atiende las consultas coincide con lo esperado.

**Detalles y límites:** si IPv6 no está activado, no se genera ningún elemento IPv6 ni aparece una advertencia o «Desconocido» por ello. Las comprobaciones que no se pueden completar quedan en **Desconocido** y nunca se toman como seguras. Esta función no puede ver los ajustes DNS configurados por separado en cada navegador, VPN o aplicación.

### F. Protección IPv6 y recuperación ante fallos

**Qué puedes hacer:** al activar el reenvío local, DNS Shield solo apunta el DNS IPv6 del sistema a `::1` después de que funcionen las escuchas UDP y TCP en `[::1]:53`. Un fallo de escucha se informa de forma explícita y no deja un `::1` inválido. Con IPv6 activado, la prueba de fugas revisa el DNS IPv6 de las tarjetas activas y las rutas predeterminadas IPv6 que podrían saltarse un proxy transparente.

**Por qué importa:** reduce el riesgo de que IPv4 esté cifrado mientras las consultas IPv6 se saltan el cifrado o el proxy, sin forzar IPv6 cuando está desactivado.

**Detalles y límites:** el diseño es Fail Closed: si falla el ascendente, el proxy o el TUN, el reenvío local devuelve `SERVFAIL` en lugar de volver en silencio a DNS en claro. Tras fallar el ascendente principal, hace un único intento de emergencia cifrado con Alibaba DoH; si también falla, sigue devolviendo `SERVFAIL`. Si las reconstrucciones automáticas de la escucha local fallan repetidamente, Fail-Safe devuelve el DNS del sistema a automático (DHCP) para que el PC siga conectado. En una urgencia, usa **Restaurar DNS automático** o **Volver a DHCP (automático)** en **Ajustes de DNS**; la ventana de progreso también tiene una entrada de emergencia.

### G. Núcleo en segundo plano independiente y auto-recuperación de red

**Qué puedes hacer:** una vez activado el reenvío DNS local, un núcleo independiente en segundo plano permanece residente y se encarga del reenvío DNS local, el split inteligente, la comprobación del proxy y el mantenimiento del DNS del sistema; la ventana es solo la interfaz de control. Cerrar la ventana, ocultarla en la bandeja o un fallo de la interfaz no detienen el reenvío, y al reabrir la aplicación se reconecta al núcleo activo. El núcleo vigila la aparición o desaparición de tarjetas, cambios de DNS, cambios Wi-Fi / Ethernet, conexión o desconexión de VPN, nuevas tarjetas virtuales y la reanudación tras suspensión o hibernación; reconstruye la escucha local y resincroniza el DNS de las tarjetas gestionadas cuando hace falta. Si el núcleo termina de forma anormal mientras el DNS del sistema sigue apuntando al reenvío local, un proceso vigilante intenta restaurar la instantánea DNS guardada antes de activar.

**Por qué importa:** no hace falta mantener una ventana abierta para que la resolución DNS siga funcionando, y el PC no pierde Internet solo porque el reenvío local murió tras una suspensión o un cambio de red. El uso de recursos no depende de cuántas páginas web tengas abiertas.

**Detalles y límites:** el núcleo en segundo plano solo atiende consultas DNS y no reenvía tráfico web ni de aplicaciones. La caché local guarda como máximo 512 entradas, con TTL limitado entre 5 segundos y 10 minutos; los registros rotan a 512 KB con 2 copias de seguridad, por lo que el uso de memoria y disco tiene límites en ejecuciones largas. Si se detectan tarjetas virtuales de Clash, VPN, Hyper-V, WSL u otras, DNS Shield solo avisa y nunca modifica su DNS.

### H. Protección opcional contra fugas de WebRTC del navegador (desactivada por defecto)

**Qué puedes hacer:** activar **Protección contra fugas de WebRTC del navegador** al final de la tarjeta **Selección de DNS** en Inicio. Solo se aplica a **Chrome, Edge y Brave**. Reinicia el navegador después de activarla; al desactivarla se restauran las políticas originales del navegador y se eliminan las reglas de firewall añadidas.

**Por qué importa:** en los navegadores compatibles reduce que WebRTC exponga tu IP pública real por canales UDP sin proxy. En algunas versiones de Edge que ignoran las políticas del navegador, las reglas del Firewall de Windows también bloquean el UDP del navegador y los puertos STUN/TURN habituales.

**Detalles y límites:** está desactivada por defecto; actívala solo si la necesitas. Mientras está activa se restringe el UDP directo del navegador, por lo que algunas llamadas de audio/vídeo web, juegos en línea o páginas que usan STUN/TURN pueden verse afectadas; desactiva el interruptor para restablecerlas. Solo cubre el comportamiento WebRTC de Chrome, Edge y Brave, no Firefox ni otras aplicaciones, y no sustituye a un proxy o VPN ni oculta por completo la IP pública.

### Uso diario y actualizaciones automáticas

- Las operaciones largas (activar, desactivar, prueba de velocidad, prueba de fugas, aplicar configuración, protección WebRTC, inicio automático y actualizaciones) muestran una ventana de progreso con pasos, animación, tiempo transcurrido y entrada de recuperación de emergencia.
- La aplicación compara su versión con GitHub Releases al iniciar y al pulsar manualmente. Si una nueva versión se puede instalar automáticamente, la descarga, sustituye y reinicia; si no, muestra un aviso y abre la página de Releases.
- Se admiten cinco idiomas de interfaz: chino simplificado, chino tradicional (Hong Kong), inglés, francés y español, y se recuerda la elección.
- Inicio se centra en cuatro tarjetas de estado esenciales (cifrado DNS, proxy DNS, DNS IPv6, prueba de fugas DNS) y el interruptor principal; los parámetros avanzados están en **Información avanzada** y en sus propias páginas.

## Qué comprueba realmente la prueba de fugas DNS

La prueba de fugas no es un único resultado; examina tres niveles:

1. **Configuración DNS local:** si el DNS de las tarjetas físicas activas apunta al DNS cifrado elegido o al reenvío local (`127.0.0.1`), si el DoH nativo de Windows está activado según lo requerido sin vuelta a claro, si la escucha DNS local funciona y si hay tarjetas no gestionadas o ajustes DNS sin protección. El DNS IPv6 se comprueba cuando IPv6 está activado.
2. **Salida real del resolutor recursivo:** una consulta de prueba muestra la IP del resolutor recursivo que realmente atendió la consulta, junto con su titularidad, red / región y si coincide con lo esperado. Esa IP es la IP de salida del resolutor DNS, **no la IP pública de salida de tu navegador**.
3. **Comparación de región entre salida DNS y salida del proxy:** cuando se usa un proxy, compara la región de salida DNS con la región de salida actual del proxy / pública. Una región distinta solo significa que las regiones de salida difieren; **no equivale automáticamente a una fuga DNS**, porque anycast, CDN, la precisión de GeoIP o los puntos de prueba pueden influir. Cuando no se puede concluir, queda en **Desconocido**.

DNS Shield no exige al usuario común desplegar su propio servicio DNS autoritativo y nunca muestra «Desconocido» solo porque no se haya desplegado tal servicio. Ten en cuenta que la prueba solo cubre la ruta de resolución del sistema: un DoH / DoT configurado dentro de un navegador o aplicación, el DNS interno de una VPN o resolutores fijados por código quedan fuera de su alcance.

## Qué no es DNS Shield

- **No es una VPN ni un proxy de todo el tráfico.** DNS Shield no transporta tráfico web, de aplicaciones ni de juegos, no cambia tu IP pública y no evade restricciones de acceso a la red.
- **No cifra el contenido de las páginas.** DoH solo cifra la consulta de dominio entre tu PC y el proveedor DNS; el proveedor sigue viendo qué dominios consultas, y el sitio de destino y la ruta de red siguen viendo tu conexión.
- **No oculta tu IP pública.** Tanto con DoH nativo como con reenvío local, los sitios siguen viendo tu IP pública de salida actual.
- **No garantiza cubrir todos los programas.** El DNS seguro de un navegador, una VPN o el DNS cifrado integrado de una aplicación pueden saltarse el DNS del sistema según sus propios ajustes.
- **La protección WebRTC no es ocultación completa de IP.** Es una ayuda opcional limitada a Chrome, Edge y Brave, no una VPN, un proxy ni una solución anti-fuga integral.
- **No garantiza cero fugas en términos absolutos.** DNS Shield busca que el DNS cifrado sea usable, verificable y recuperable, reduciendo el riesgo de vuelta silenciosa a claro y de mala configuración; la seguridad real depende también de tu red, tu software proxy y el estado del sistema.

## Descarga e inicio rápido

Descarga la última versión desde [GitHub Releases](https://github.com/woosphinx/DNS-Shield/releases/latest). La versión estable actual es **v1.3.4**.

### Requisitos

- **Windows 11** (21H2 / Build 22000 o posterior): admite todas las funciones, incluido el DNS cifrado nativo de Windows.
- **Windows 10**: no admite el DNS cifrado nativo de Windows; el reenvío DNS local, el split inteligente, las pruebas de velocidad, las pruebas de fugas, la protección WebRTC y la recuperación siguen funcionando.
- **WebView2 Runtime**: normalmente incluido en Windows 11; en sistemas antiguos se instala desde Microsoft.
- **Permisos de administrador**: necesarios para cambiar el DNS del sistema, activar el inicio automático y activar la protección WebRTC.
- Tras la descarga, `DNSShield.exe` y `WebView2Loader.dll` deben estar en la misma carpeta; haz clic derecho en `DNSShield.exe` y ejecútalo como administrador.

### Primeros pasos

1. Descomprime el archivo Release (o descarga `DNSShield.exe` y `WebView2Loader.dll` por separado y colócalos en una misma carpeta) y ejecuta como administrador.
2. Al abrir por primera vez, revisa el estado y los avisos de Inicio. Haz primero una **Prueba de velocidad** para ver qué proveedores DNS son accesibles y su latencia.
3. Elige un proveedor en **Ajustes de DNS** o configura el DNS nacional / internacional en **Selección de DNS** de Inicio. Si necesitas reenvío local o ya tienes un proxy local, configura primero el proxy HTTP / SOCKS5 o el proxy transparente / TUN en **Proxy y diagnóstico**.
4. Vuelve a Inicio y activa el interruptor principal en la zona de control principal. Si usas reenvío local, espera a que termine de aplicarse la configuración.
5. Haz una **Prueba de fugas**. Sigue las recomendaciones de cada elemento en **Advertencia** o **Fallo**; **Desconocido** significa que la comprobación no se pudo completar en ese momento, inténtalo más tarde.
6. Si necesitas protección WebRTC del navegador, activa su interruptor en Inicio y reinicia Chrome / Edge / Brave. Está desactivada por defecto.
7. Para iniciar en silencio en la bandeja al iniciar sesión, activa **Inicio automático** en **Ajustes de DNS** (usa una tarea programada de Windows llamada `DNSShield`).

### Cerrar, salir y recuperar

- Pulsar el botón de cerrar solo oculta la ventana en la bandeja; el núcleo en segundo plano y el reenvío DNS local siguen funcionando. Solo **Salir** desde el menú de la bandeja detiene el núcleo, restaura el DNS original y cierra.
- Si no tienes Internet, pulsa **Volver a DHCP (automático)** en **Ajustes de DNS** para recuperar primero la conexión, o **Restaurar DNS automático** para recuperar la instantánea DNS guardada antes de activar; durante una operación larga, usa la entrada de recuperación de emergencia de la ventana de progreso.
- Si la aplicación no se puede abrir o ya se cerró mientras el DNS de la tarjeta sigue apuntando a `127.0.0.1`, abre en Windows **Red e Internet → tarjeta actual → Asignación del servidor DNS** y vuelve a automático (DHCP), o introduce manualmente un servidor DNS disponible.
- Para los pasos ilustrados, consulta la **[Guía de uso](docs/GUIDE.es.md)**; otros idiomas: [繁體中文（香港）](docs/GUIDE.zh-TW.md), [简体中文](docs/GUIDE.md), [English](docs/GUIDE.en.md), [Français](docs/GUIDE.fr.md).

## Privacidad

DNS Shield **no tiene servidor propio del autor ni integra SDK de telemetría, analítica o publicidad**. La configuración, el estado y los registros se guardan localmente en `%APPDATA%\DnsShield` (modificable con `--data-dir` o la variable de entorno `DNSSHIELD_DATA_DIR`), incluidos `state.json`, `runtime.json` y `logs\dnsshield.log`. Los registros rotan a 512 KB con 2 copias de seguridad. La copia de seguridad de las políticas y reglas de firewall originales de la protección WebRTC se guarda en `webrtc_guard_backup.json` en la misma carpeta.

Para ofrecer sus funciones, la aplicación realiza las siguientes solicitudes de red:

- **Consultas DNS:** se envían al proveedor DNS ascendente que elijas. Con el split inteligente activo, las consultas de dominios nacionales van al ascendente nacional y las de dominios extranjeros salen por la ruta proxy configurada hacia el ascendente extranjero. El proveedor ascendente puede ver los dominios consultados.
- **Actualizaciones automáticas y comprobación de versión:** accede a la API de GitHub (`api.github.com/repos/woosphinx/DNS-Shield/releases/latest`) y puede descargar recursos de la versión desde GitHub, usando el proxy de la aplicación, de variables de entorno o del sistema si está configurado. La comprobación automática se puede desactivar con `DNSSHIELD_UPDATE_DISABLE=1`.
- **Actualización de reglas de split:** obtiene los recursos `v2ray-rules-dat` y `geoip` de Loyalsoldier desde `raw.githubusercontent.com`, `cdn.jsdelivr.net` o `github.com`, y los guarda en caché en la carpeta de datos local.
- **Detección de región y salida:** la detección de región puede contactar con `ip-api.com` (HTTP 80), `api.ip.sb`, `ipwho.is` y `myip.ipip.net`. La prueba de salida DNS consulta `whoami.akamai.net` y obtiene una salida de referencia mediante `1.1.1.1/cdn-cgi/trace`. El diagnóstico y la prueba de velocidad envían consultas de sondeo al ascendente actual y a DoH de Alibaba / Cloudflare (consulta fija `example.com`).
- **Servicio de control local:** escucha solo en un puerto aleatorio de `127.0.0.1`, usa un token de un solo uso (cabecera / cookie) y valida Host / Origin, rechazando páginas web externas.

Aparte de estas solicitudes necesarias, DNS Shield no sube tu configuración ni tu historial de uso.

## Preguntas frecuentes

**¿En qué se diferencia del DNS seguro del navegador?**  
El DNS seguro del navegador solo afecta a la resolución de ese navegador; DNS Shield configura el DNS del sistema de Windows. Un navegador con su propio DNS seguro, una VPN o un resolutor integrado pueden seguir saltándose los ajustes del sistema, y DNS Shield no puede ver ni forzar esas rutas.

**¿Cómo usar Cloudflare / Google u otro DNS extranjero en China continental?**  
Normalmente hay que configurar un proxy local HTTP / SOCKS5 o un proxy transparente / TUN en **Proxy y diagnóstico** y, después, activar el reenvío DNS local (o usar el modo DNS único con un proveedor extranjero). Alibaba AliDNS, Tencent DNSPod, 360 Secure DNS, OneDNS y AdGuard Private suelen funcionar directamente con DoH nativo de Windows.

**¿La IP del resolutor recursivo que aparece en la prueba de fugas es mi IP pública?**  
No. Es la IP de origen que usa el resolutor DNS para consultar un dominio de eco, e indica qué resolutor atendió la consulta. La IP pública de salida del navegador es otra cosa.

**¿Por qué no aparece ningún elemento IPv6 si IPv6 está desactivado?**  
Porque la resolución IPv6 no interviene: DNS Shield no genera elementos IPv6 ni crea advertencias o «Desconocido» por ello.

**¿El segundo plano sigue funcionando tras cerrar la ventana? ¿Cómo se sale de verdad?**  
Sí. Cerrar la ventana solo oculta la interfaz; el núcleo en segundo plano sigue ofreciendo el reenvío DNS local y el mantenimiento del DNS del sistema. Para detener el núcleo y restaurar el DNS original, usa **Salir de DNS Shield** desde el menú de la bandeja o desde la interfaz.

**¿Qué ocurre si el proxy se desconecta?**  
El reenvío local no cambia en silencio al DNS en claro del operador. Si falla la consulta al ascendente extranjero, hace como máximo un intento de emergencia cifrado directo con Alibaba DoH; si también falla, devuelve `SERVFAIL` y las páginas muestran un error de resolución. Restablece la conexión del proxy o desactiva el reenvío local para recuperarte.

**¿Qué hago si no tengo Internet después de activarlo?**  
En **Ajustes de DNS**, pulsa primero **Volver a DHCP (automático)**, que prioriza devolver el DNS del sistema a automático para recuperar la conexión. También puedes pulsar **Restaurar DNS automático** para recuperar la instantánea original una vez conocida la causa. Si la aplicación no abre, vuelve a poner el DNS de la tarjeta actual en automático desde los ajustes de red de Windows.

**¿Qué impacto tiene la protección WebRTC?**  
Está desactivada por defecto, solo se aplica a Chrome, Edge y Brave y requiere reiniciar el navegador. Mientras está activa se restringen el UDP directo del navegador y los puertos STUN/TURN habituales, lo que puede afectar a algunas llamadas de audio/vídeo web; si hay problemas, desactiva el interruptor y reinicia el navegador.

## Compilar desde el código fuente

Requisitos: Rust (cadena `x86_64-pc-windows-gnu`) y MinGW-w64 (para `windres` y el enlazador).

```powershell
git clone https://github.com/woosphinx/DNS-Shield.git
cd DNS-Shield
cargo build --release
```

Los resultados quedan en `target\release\`: `DNSShield.exe` y `WebView2Loader.dll` (el script de compilación copia la DLL automáticamente; ambos deben permanecer en la misma carpeta al distribuir). Consulta [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md) para arquitectura, módulos, opciones de CLI y notas de implementación, y [docs/AUTOMATION_TESTS.md](docs/AUTOMATION_TESTS.md) para la matriz de pruebas automatizadas.

Este proyecto se distribuye bajo [MIT License](LICENSE).

## Historial de versiones

| Versión | Cambios principales |
| --- | --- |
| **v1.3.4** | Al iniciar o cambiar de red, comprueba primero que el proxy local o transparente configurado esté listo antes de tomar el DNS con `127.0.0.1`; mientras el proxy no esté listo mantiene DHCP y muestra «Esperando al proxy local», y restaura automáticamente el DNS dividido cuando esté disponible; la comprobación de salud del DNS local exige ahora dos fallos consecutivos antes de reconstruir; se corrigieron los scripts de PowerShell que superaban el límite de longitud de la línea de comandos y provocaban fallos al restablecer el DNS automático. |
| **v1.3.3** | Detecta automáticamente portales cautivos (hotel / aeropuerto / Wi-Fi público), vuelve temporalmente a DHCP y muestra «Esperando inicio de sesión en la red», y restaura automáticamente el reenvío DNS local tras iniciar sesión o recuperar la red; el límite de espera del núcleo al inicio automático subió de 20 a 90 segundos para evitar que la interfaz se cierre antes de tiempo al iniciar sesión. |
| **v1.3.2** | Las animaciones permanentes de Inicio solo se reproducen durante una operación; el renderizado y la consulta de la interfaz se pausan cuando la ventana se oculta o minimiza y se actualizan de inmediato al reabrir; el reenvío DNS en segundo plano no se ve afectado; documentación multilingüe sincronizada. |
| **v1.3.1** | El reenvío DNS local pasa a un núcleo en segundo plano independiente: cerrar la ventana o salir de la interfaz no interrumpe el DNS; tras suspensión / hibernación, la escucha local se comprueba y reconstruye automáticamente; tras fallos repetidos, Fail-Safe devuelve el DNS a automático; se separa claramente cerrar la ventana de salir explícitamente. |
| **v1.3.0** | Prueba de fugas DNS renovada como «configuración local + salida DNS»; protección DNS IPv6 y supervisión dinámica de tarjetas reforzadas; Fail Closed y recuperación de emergencia; protección opcional contra fugas WebRTC del navegador (desactivada por defecto); selección de DNS en Inicio y modo DNS único; los dominios desconocidos pasan a prioridad extranjera por defecto. |

Para ver las notas completas, consulta [GitHub Releases](https://github.com/woosphinx/DNS-Shield/releases). Los archivos por versión se conservan en el repositorio: [v1.3.4](RELEASE_NOTES_v1.3.4.md), [v1.3.3](RELEASE_NOTES_v1.3.3.md), [v1.3.2](RELEASE_NOTES_v1.3.2.md), [v1.3.1](RELEASE_NOTES_v1.3.1.md), [v1.3.0](RELEASE_NOTES_v1.3.0.md). Las próximas funciones incrementarán la versión menor.