# DNS Shield v1.3.2 — Guía de uso

[简体中文](GUIDE.md) | [繁體中文（香港）](GUIDE.zh-TW.md) | [English](GUIDE.en.md) | [Français](GUIDE.fr.md) | **Español**

[Volver al README](../README.es.md)

Esta guía sigue el orden de uso de la aplicación. Cada función explica dónde está el control, qué pulsar, qué debe verse y cómo recuperarse si algo falla. Las capturas proceden de la interfaz real de v1.3.2; los nombres de red y las direcciones IP están ocultos.

---

## 1. Instalación y inicio

### Requisitos

| Elemento | Detalles |
| --- | --- |
| Windows | Windows 11 (21H2 / Build 22000 o posterior) admite todas las funciones. Windows 10 no tiene DNS cifrado del sistema y lo indica claramente; el reenvío DNS local, la prueba de velocidad, el diagnóstico y la restauración siguen disponibles |
| Entorno | WebView2 Runtime (normalmente incluido en Windows 11) |
| Permisos | Se requieren permisos de administrador para cambiar el DNS del sistema y activar la protección WebRTC del navegador |

### Pasos de inicio

1. Descarga `DNSShield-v1.3.2-windows-x64.zip` desde GitHub Releases y descomprímelo.
2. Comprueba que `DNSShield.exe` y `WebView2Loader.dll` estén en la **misma carpeta**; sin la DLL la aplicación no se abre.
3. Haz clic derecho en `DNSShield.exe` y elige **Ejecutar como administrador**.
4. Se abre la ventana principal. Cerrar la ventana solo cierra la interfaz; el núcleo en segundo plano sigue con el reenvío DNS local y la protección del DNS del sistema.
5. En el primer uso, sigue los tres pasos de inicio rápido.

![Vista general de Inicio](screenshots/01-home.png)

> La barra lateral izquierda contiene **Inicio, Ajustes de DNS, Prueba de velocidad, Prueba de fugas, Proxy y diagnóstico y Guía de uso**. Arriba a la derecha están el idioma, la red actual, la búsqueda de actualizaciones, actualizar estado y **Prueba de velocidad**.

> **Núcleo en segundo plano e interfaz:** un núcleo independiente gestiona el reenvío DNS local, el enrutamiento inteligente, la comprobación del proxy y el DNS del sistema. Cerrar la ventana o un fallo de la interfaz no detiene el DNS; al reabrir la aplicación se reconecta automáticamente. Solo Salir en la bandeja o en la interfaz detiene el núcleo y restaura el DNS original. Tras suspensión / hibernación, el núcleo comprueba y reconstruye el DNS local; tras varios fallos aplica el DNS automático Fail-Safe para que la tarjeta no quede en 127.0.0.1.

---

## 2. Inicio rápido en tres pasos

### Paso 1: hacer una prueba de velocidad

1. Pulsa **Prueba de velocidad** arriba a la derecha o en la barra lateral.
2. Espera a que terminen los 10 proveedores DNS; cada nodo se prueba dos veces y se conserva el mejor resultado.
3. La tarjeta superior muestra la recomendación para la red actual. Pulsa **Activar el nodo más rápido** para usarlo o revisa primero la clasificación de latencia.

![Prueba de velocidad](screenshots/02-speed.png)

### Paso 2: activar el interruptor principal en Inicio

1. Vuelve a **Inicio** y busca la tarjeta **Control principal** de arriba.
2. Pulsa el **interruptor de DNS cifrado** a la derecha y espera a que termine la ventana de progreso.
3. Cuando muestre **Activado**, las cuatro tarjetas de estado indican el cifrado DNS, el proxy DNS, el IPv6 DNS y el resultado de la prueba de fugas.
4. Si ya configuraste un proxy y el split inteligente, Inicio muestra **Split inteligente activado**. Puedes cambiar el DNS nacional e internacional directamente en la tarjeta **Selección de DNS**.

![Selección de DNS y WebRTC en Inicio](screenshots/10-home-dns-panel.png)

### Paso 3: hacer una prueba de fugas

1. Pulsa **Prueba de fugas** en la barra lateral o **Iniciar prueba / Volver a probar** en la tarjeta de estado de Inicio.
2. Si aparece **No se encontraron fugas de DNS**, pasaron tanto la configuración local como la comprobación de salida DNS.
3. Si hay avisos o fallos, sigue el consejo de cada elemento. Si IPv6 no está activado, **IPv6 DNS: Desactivado** es normal y no requiere acción.

![Prueba de fugas superada](screenshots/03-leak.png)

---

## 3. Controles de Inicio

### 3.1 Control principal e interruptor maestro

- El centro de la tarjeta muestra la conclusión actual: **Split inteligente activado**, **DNS cifrado activado**, **Protección fallida**, etc.
- El **interruptor de DNS cifrado** a la derecha es el interruptor maestro. Al activarlo se aplica el DNS elegido; al desactivarlo se restauran los ajustes DNS originales.
- Cada cambio, activación o desactivación abre una ventana de progreso con los pasos. Si la red sigue sin funcionar, esa ventana también ofrece un botón de restauración de emergencia.

### 3.2 Selección de DNS: split inteligente (nacional + internacional)

- La tarjeta se titula **Selección de DNS** y usa por defecto el modo **Split inteligente**.
- **DNS nacional** a la izquierda: los dominios nacionales van directamente a ese proveedor, por defecto Alibaba AliDNS. También puedes elegir Tencent DNSPod, 360 Secure DNS, OneDNS o AdGuard Private.
- **DNS internacional** a la derecha: los dominios extranjeros van a través del proxy local a ese proveedor, como Cloudflare, Google Public DNS o Quad9.
- Al cambiar una lista mientras el split inteligente está activo, la configuración se vuelve a aplicar de inmediato; si no está activo, la elección se guarda y se aplicará al activarlo.
- El texto **Dominios desconocidos: Extranjero primero** en la parte inferior indica la política actual. Para cambiarla, ve a **Reenvío de DNS local** en **Proxy y diagnóstico** (sección 6).

### 3.3 Modo DNS único: No usar split inteligente

1. Pulsa **No usar split inteligente** arriba a la derecha de la tarjeta **Selección de DNS**.
2. La tarjeta pasa a **Modo DNS único** y deja una sola lista **DNS único**.
3. Elige un proveedor: todos los dominios van a él, sin separar nacional/internacional.
   - Si eliges un DNS nacional (AliDNS, DNSPod…), se usa como DNS cifrado del sistema.
   - Si eliges un DNS internacional (Cloudflare, Google…), necesitas un proxy configurado; si no lo hay, un diálogo te lleva a **Proxy y diagnóstico**.
4. Pulsa **Usar split inteligente** arriba a la derecha para volver al split.

> También puedes abrir **Proxy y diagnóstico → Reenvío de DNS local**, poner **Modo de reenvío** en **Servidor único (solo extranjero)** y pulsar **Aplicar configuración de split**. Esa opción solo muestra proveedores extranjeros.

### 3.4 Protección contra fugas WebRTC del navegador

- El interruptor está en la fila inferior de la tarjeta **Selección de DNS**: **Protección contra fugas WebRTC del navegador**.
- Está **desactivado por defecto**. Actívalo solo si lo necesitas. Se aplica a **Chrome, Edge y Brave**.
- Reinicia el navegador después de activarlo o desactivarlo; al desactivarlo se restauran las políticas originales y se eliminan las reglas del firewall.
- Mientras está activo se restringe el UDP directo del navegador, por lo que algunas llamadas web de audio/vídeo pueden verse afectadas. Desactívalo si una llamada no funciona bien.
- Solo impide que WebRTC exponga tu IP pública por canales sin proxy; no sustituye a un proxy ni a una VPN.

### 3.5 Las cuatro tarjetas de estado e Información avanzada

| Tarjeta | Estado normal | Significado |
| --- | --- | --- |
| Cifrado DNS | Protegido | Las consultas actuales usan DNS cifrado |
| Proxy DNS | Verificado / Sin proxy | Si la ruta del proxy está confirmada |
| IPv6 DNS | Desactivado / Protegido | Muestra **Desactivado** si IPv6 no está activo; no es un error |
| Prueba de fugas DNS | Pasar | Resultado de la última prueba de fugas |

Pulsa **Información avanzada** para ver el servidor ascendente actual, los resolutores reales, la ruta de consulta, la salida del proxy, IPv4/IPv6 y los adaptadores no gestionados.

---

## 4. Página Ajustes de DNS

![Ajustes de DNS](screenshots/06-dns-settings.png)

### 4.1 DNS cifrado del sistema

1. Pulsa **Ajustes de DNS** en la barra lateral.
2. La parte superior muestra el DNS actual, el proveedor ascendente, la protección multiconexión y el interruptor principal.
3. Baja hasta **Elegir proveedor DNS**. Filtra con **Todos 10 / Nacional 5 / Extranjero 5** y ordena con **Predeterminado / Latencia primero**.
4. Pulsa **Activar** abajo a la derecha de una tarjeta de proveedor. La aplicación lo aplica al DNS del sistema y ejecuta automáticamente una prueba de fugas.
5. Si el reenvío DNS local ya está activo, pulsa **Gestionar reenvío local** para abrir **Proxy y diagnóstico**.

![Proveedores DNS](screenshots/07-providers.png)

> En China continental, AliDNS, DNSPod, 360 Secure DNS, OneDNS y AdGuard Private pueden usarse directamente como DNS cifrado del sistema. Los proveedores extranjeros como Cloudflare o Google suelen necesitar un proxy local o transparente y **Reenvío de DNS local**. La aplicación detecta tu región y muestra un aviso.

### 4.2 Inicio automático

1. En **Ajustes de DNS**, baja hasta la tarjeta **Inicio automático**.
2. Pulsa **Activar inicio automático**: en cada inicio de sesión de Windows, DNS Shield arrancará en silencio en la bandeja.
3. Pulsa **Desactivar inicio automático** si ya no quieres que arranque solo.
4. Usa el Programador de tareas de Windows y funciona tanto en Windows 10 como en Windows 11.

![Inicio automático](screenshots/11-autostart.png)

### 4.3 Restaurar DNS automático si no hay conexión

En la parte superior de **Ajustes de DNS** y en la tarjeta **¿No tienes conexión? & Ayuda para iniciar sesión en Wi-Fi público** hay dos botones de recuperación:

- **Restaurar DNS automático**: restaura el DNS original y los ajustes DNS cifrados del sistema desde la copia guardada antes de activar.
- **Volver a DHCP (automático)**: devuelve inmediatamente el DNS de las conexiones a automático, con máxima prioridad para recuperar la conexión.

Si no se abre la página de acceso de un Wi-Fi de hotel, aeropuerto o campus, pulsa primero uno de estos botones, inicia sesión, comprueba que hay Internet y vuelve a activar el DNS cifrado.

---

## 5. Página Prueba de velocidad

![Clasificación de latencia](screenshots/09-speed-ranking.png)

1. Pulsa **Prueba de velocidad** arriba a la derecha o en la barra lateral.
2. La tarjeta superior muestra el proveedor más rápido para la red actual y su latencia; pulsa **Activar el nodo más rápido**.
3. **Entorno de prueba** muestra la hora, el adaptador, el DNS actual, la ruta de prueba y los nodos disponibles.
4. **Clasificación de latencia** ordena de menor a mayor; los nodos inalcanzables van al final. Cada fila tiene **Activar**.
5. Si cambia el proxy o la ruta de red, se borran los resultados anteriores y conviene volver a probar.
6. Elegir manualmente un proveedor sin datos de velocidad muestra un aviso de que no hay datos de referencia.

---

## 6. Proxy y diagnóstico: reenvío DNS local y split inteligente

Usa esta página cuando quieras que los dominios nacionales usen DNS nacional y los extranjeros usen DNS extranjero, o cuando necesites reenviar DNS en este equipo.

### 6.1 Configurar primero el método de conexión

![Proxy y método de conexión](screenshots/04-proxy.png)

1. Pulsa **Proxy y diagnóstico** en la barra lateral.
2. En **Proxy / método de conexión**, elige una opción:
   - **Proxy HTTP / SOCKS5 local**: tipo (HTTP o SOCKS5), host (p. ej. `127.0.0.1`), puerto (p. ej. `7890`) y credenciales si hacen falta; guarda la configuración.
   - **Proxy transparente / TUN**: no requiere puerto. Al guardar, la aplicación comprueba si el tráfico DNS extranjero pasa realmente por TUN; si no puede confirmarlo, bloquea la conexión directa a DNS extranjero.
3. Usa **Probar conexión** o **Escanear proxy local** para confirmar que el proxy funciona.
4. Mientras el reenvío DNS local está activo, los ajustes del proxy quedan bloqueados. Para cambiarlos, pulsa primero **Cerrar y restaurar DNS original** en **Reenvío de DNS local**, edita el proxy y vuelve a activarlo.

### 6.2 Activar reenvío DNS local / split inteligente

![Reenvío de DNS local](screenshots/08-local-dns.png)

1. En la misma página, baja hasta la tarjeta **Reenvío de DNS local**.
2. Comprueba **Estado de ejecución** y **Dirección de escucha**: `127.0.0.1:53 / [::1]:53`.
3. En la zona de configuración inferior de la tarjeta (ver más abajo), ajusta:
   - **Modo de reenvío**: **Split inteligente (nacional + extranjero)** o **Servidor único (solo extranjero)**.
   - **Ascendente nacional (directo)**: un DoH nacional como Alibaba AliDNS.
   - **Ascendente extranjero (vía proxy)**: un DoH extranjero como Google Public DNS o Cloudflare.
   - **Política de dominios desconocidos**: por defecto **Extranjero primero (ir directamente al extranjero)**. También puedes elegir **Nacional primero (preguntar primero al nacional, ir al extranjero si la IP no está en China continental)** o **Privacidad primero (nunca al DNS nacional; fallar si falla el extranjero)**.
4. Pulsa **Activar split inteligente** (o **Aplicar configuración de split** si ya está activo) y espera a que termine el progreso.
5. Primero comprueba el ascendente nacional y el proxy, después apunta el DNS del sistema al reenvío local. Inicio mostrará **Split inteligente activado**.

![Configuración del reenvío de DNS local](screenshots/13-local-dns-config.png)

### 6.3 Detalles de ejecución y actualización de reglas

![Detalles del reenvío DNS local](screenshots/12-local-dns-more.png)

- La tarjeta muestra el modo de reenvío, ascendentes nacional/extranjero, política de dominios desconocidos, distribución de consultas, ruta, consultas reenviadas, última latencia y último error.
- Las reglas provienen de las listas de dominios Loyalsoldier y de la base GeoIP de China. La aplicación comprueba actualizaciones al iniciar; también puedes pulsar **Actualizar reglas de split**.
- **Reiniciar** reinicia el servicio DNS local; **Cerrar y restaurar DNS original** detiene el reenvío y restaura el DNS del sistema.

### 6.4 Cambiar directamente desde Inicio

Mientras el split inteligente está activo, no hace falta entrar aquí cada vez: la tarjeta **Selección de DNS** de Inicio permite cambiar los DNS nacional e internacional, y **No usar split inteligente** arriba a la derecha pasa al modo DNS único.

---

## 7. Cómo leer la prueba de fugas DNS

![Resultado de la prueba de fugas](screenshots/03-leak.png)

1. Pulsa **Prueba de fugas** en la barra lateral. La parte superior muestra la conclusión: normal, aviso, fallo o no se puede confirmar.
2. Pulsa **Volver a probar** para repetirla manualmente; la aplicación también prueba automáticamente al activar, cambiar o restaurar DNS.
3. Los resultados se dividen en configuración local y salida DNS:
   - **Configuración local**: DNS IPv4 de los adaptadores activos (y IPv6 si IPv6 está activado), DoH nativo de Windows, AllowFallbackToUdp, escucha DNS local, adaptadores no gestionados y DNS sin proteger.
   - **Salida DNS**: proveedor ascendente, IP real del resolutor recursivo y su red/región, y si coinciden las regiones de salida DNS y del proxy.
4. Cada elemento tiene uno de cuatro estados: **Seguro / Aviso / Fallo / Desconocido**.
   - **Seguro**: la comprobación pasó.
   - **Aviso**: configuración poco firme o posible omisión; sigue el consejo.
   - **Fallo**: fuga clara o protección no activa; vuelve a aplicar o restaurar.
   - **Desconocido**: no se pudo completar la comprobación en este entorno. Desconocido no demuestra seguridad, pero tampoco es motivo de pánico.
5. Si IPv6 no está activado, no se generan comprobaciones IPv6 ni avisos/desconocidos de IPv6.
6. La **IP real del resolutor recursivo** es la IP de origen que ve el resolutor al consultar el dominio de eco; **no es tu IP pública de salida**.

---

## 8. Activar la protección contra fugas WebRTC

1. Ve a **Inicio**.
2. Busca **Protección contra fugas WebRTC del navegador** debajo de la tarjeta **Selección de DNS**.
3. Activa el interruptor: la interfaz indica que se aplica a Chrome, Edge y Brave y surte efecto tras reiniciar el navegador.
4. Cierra por completo y vuelve a abrir Chrome, Edge o Brave, y repite la prueba WebRTC.
5. Desactívalo si no lo necesitas: se restauran las políticas del navegador y las reglas del firewall. Si una videollamada web falla, desactívalo primero y prueba.

---

## 9. Actualizaciones, idioma y salida

### Buscar actualizaciones

- Al iniciar, la aplicación compara su versión con GitHub Releases.
- **Buscar actualizaciones** está al final de la barra lateral; el botón de flecha circular arriba a la derecha también sirve para comprobarlo manualmente.
- Si hay una versión nueva, ofrece instalarla: descarga, reemplazo y reinicio automáticos cuando sea posible; si no puede instalarla automáticamente, abre la página de Releases para descargarla a mano.

### Cambiar el idioma de la interfaz

- Pulsa el botón de idioma arriba a la derecha: 简体中文, 繁體中文（香港）, English, Français, Español.
- La elección se recuerda en el siguiente inicio.

### Cerrar la ventana y salir

- Cerrar la ventana solo la oculta en la bandeja del sistema; la protección DNS sigue activa.
- Haz clic derecho en el icono de la bandeja para cambiar de proveedor, probar velocidad, abrir la ventana, restaurar DNS automático o salir.
- Al salir normalmente, con la recuperación del vigilante tras un bloqueo o al actualizar, se restaura el DNS original desde la copia guardada. Si el DNS del sistema sigue apuntando a `127.0.0.1` y las páginas no abren, ve a **Ajustes de DNS** y pulsa **Restaurar DNS automático** o **Volver a DHCP (automático)**.

---

## 10. Preguntas frecuentes y solución de problemas

**P: No tengo Internet después de activarlo.**  
Ve a **Ajustes de DNS** y pulsa **Volver a DHCP (automático)** o **Restaurar DNS automático**. Si hay una operación larga en curso, la ventana de progreso también tiene un botón de restauración de emergencia. Comprueba la conexión y vuelve a configurar.

**P: Cloudflare / Google falla al conectar directamente en China continental.**  
Es una restricción de la red, no una avería de DNS Shield. Configura un proxy HTTP/SOCKS5 local o proxy transparente/TUN en **Proxy y diagnóstico** y activa el reenvío DNS local con un ascendente extranjero. Los DNS nacionales funcionan directamente como DNS cifrado del sistema.

**P: El reenvío DNS local falla porque el puerto 53 está ocupado.**  
Otro programa DNS ya usa el puerto 53. Ciérralo o usa el DNS cifrado del sistema en **Proxy y diagnóstico**.

**P: IPv6 no está activado, ¿por qué Inicio muestra «IPv6 DNS Desactivado»?**  
Es normal, no un error. Sin IPv6 no se generan comprobaciones ni elementos de fuga IPv6.

**P: ¿Por qué algunos elementos aparecen como «Desconocido»?**  
En modo demostración, sin conexión o cuando algunas sondas no pueden completarse, ciertas comprobaciones no se pueden verificar. Desconocido significa «no se pudo confirmar esta vez», no que haya fuga. Pulsa **Volver a probar** más tarde.

**P: ¿Por qué no puedo editar los ajustes del proxy?**  
Mientras el reenvío DNS local está activo, los ajustes del proxy se bloquean para evitar cortes accidentales. Pulsa **Cerrar y restaurar DNS original** en **Reenvío de DNS local**, edita el proxy y vuelve a activarlo.

**P: Las videollamadas web fallan tras activar WebRTC.**  
La protección restringe el UDP directo del navegador y puede afectar a algunas llamadas de audio/vídeo. Desactiva **Protección contra fugas WebRTC del navegador** en Inicio y reinicia el navegador.

**P: ¿Qué relación tiene con un programa proxy o una VPN?**  
DNS Shield solo gestiona si las consultas DNS van cifradas y cómo se reparten por reglas. No hace de proxy para el tráfico web ni oculta tu IP pública. El modo TUN de un proxy puede llevar todo el tráfico, pero las consultas DNS deben seguir comprobándose como cifradas. Esta aplicación no sustituye a un proxy ni a una VPN.