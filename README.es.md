# DNS Shield

DNS cifrado para Windows, activado con un solo interruptor. Elige **DoH único** si quieres que todos los dominios se resuelvan con un mismo proveedor. Elige **División inteligente** si quieres que los dominios nacionales se resuelvan directamente y los extranjeros a través de tu proxy.

## Empezar desde la página de inicio

1. Coloca `DNSShield.exe` y `WebView2Loader.dll` en la misma carpeta y ejecuta el programa. Cambiar el DNS del sistema requiere permisos de administrador.
2. Elige un modo en la página de inicio. En el primer uso, **DoH único · Alibaba AliDNS** está seleccionado de forma predeterminada. También puedes elegir proveedores como **Tencent DNSPod** en la lista desplegable.
3. Activa el interruptor de la derecha. Espera a que la página de inicio muestre **Protegido** y luego revisa el proveedor en uso. Para comprobaciones adicionales, abre **Comprobación de seguridad**.

Cuando la protección está desactivada, seleccionar un modo solo cambia la opción que se usará la próxima vez que la actives. Cuando la protección está activada, pulsar el otro modo cambia inmediatamente sin desactivarla primero. El programa recuerda el último modo aplicado y guarda por separado el proveedor de DoH único y los dos servidores superiores de la División inteligente.

## Qué modo elegir

| | DoH único | División inteligente |
| --- | --- | --- |
| Ideal para | Navegación diaria con mínima configuración | Usuarios que ya tienen un proxy y quieren elegir el servidor superior según el dominio |
| Ruta de consulta | Con Alibaba o DNSPod, Windows envía las consultas DoH directamente a ese proveedor | El servicio DNS local elige el servidor superior nacional directo o extranjero a través del proxy según las reglas |
| ¿Necesita proxy? | No para proveedores nacionales. Se requiere proxy al seleccionar un servidor superior extranjero en la página de inicio | Requiere un proxy local HTTP, SOCKS5 o transparente operativo |
| Dónde cambiarlo | Lista desplegable de la página de inicio | Página de inicio → Ajustes de división |

DoH es una forma de enviar consultas DNS mediante HTTPS. DNS Shield solo gestiona la resolución de nombres de dominio. Las páginas web, descargas y demás tráfico de aplicaciones siguen usando tu configuración de red actual. Si un navegador configura su propio DNS seguro, puede omitir la configuración del sistema.

### Configurar la División inteligente

En **Ajustes de DNS → Proxy y diagnóstico**, introduce la dirección y el puerto que proporciona tu software de proxy, o elige Proxy transparente / TUN. Guarda y prueba la conexión; después, vuelve a la página de inicio y selecciona **División inteligente**. El programa comprueba si el proxy puede realizar consultas cifradas y toma el DNS del sistema cuando la escucha local está lista.

En **Ajustes de DNS** puedes especificar por separado los proveedores nacionales y extranjeros. Para los dominios no cubiertos por las reglas, elige prioridad nacional, prioridad extranjera o prioridad de privacidad. Con prioridad de privacidad, si falla la consulta extranjera para un dominio desconocido, se devuelve el fallo en lugar de enviar la consulta a un servidor superior nacional.

Si el proxy no está disponible temporalmente, revisa el estado real en la página de inicio. Con la política normal, el programa puede usar temporalmente un DNS cifrado nacional. Si solo quieres usar un servidor superior nacional, elige directamente **DoH único**.

## Solución de problemas de conexión

| Síntoma | Acción sugerida |
| --- | --- |
| El Wi-Fi de un hotel o aeropuerto requiere autenticación | Pulsa **Abrir página de inicio de sesión** y completa la autenticación en el navegador. Cuando se confirma la interceptación y originalmente se usaba DNS automático, el programa puede liberar temporalmente el Wi-Fi gestionado actual. La protección cifrada puede pausarse durante el inicio de sesión. |
| Un proveedor único es inestable | Consulta los resultados para la red actual en **Ajustes de DNS → Prueba de velocidad** y elige otro proveedor. |
| No se resuelve tras activar la División inteligente | Comprueba que el proxy se esté ejecutando, que el puerto sea correcto y que el puerto 53 local no esté ocupado por otro programa. |
| Deshacer los cambios de DNS Shield | Pulsa **Restaurar ajustes originales** para restaurar desde la instantánea anterior a la activación. Prioriza esta opción si originalmente usabas DNS manual. |
| No hay instantánea disponible y la red permite DNS automático | En **Comprobación de seguridad**, elige **Volver a automático (DHCP)**. Esto cambia la configuración manual de DNS. |

Antes de salir o actualizar, usa **Salir** en el menú de la bandeja del sistema y espera a que termine la restauración. Cuando se usa el reenvío local, los adaptadores pueden apuntar a `127.0.0.1` o `::1`; no finalices directamente el proceso en segundo plano.

## Compilar desde el código fuente

Usa Windows x64, Rust y Cargo. La interfaz requiere el entorno de ejecución WebView2. La cadena de herramientas GNU necesita `dlltool` y `windres` de MinGW. Desde un directorio que contenga `Cargo.toml` en la raíz, `src` y `web`, ejecuta:

```powershell
cargo test --locked -- --test-threads=1
cargo build --release --locked
```

El programa compilado se encuentra en `target\release`. Puedes probar primero el modo de simulación con un directorio de datos aislado para evitar modificar adaptadores de red reales.

```powershell
.\target\release\DNSShield.exe --simulate --no-elevate --data-dir "$env:TEMP\DNSShield-Demo"
```

El directorio de datos predeterminado es `%APPDATA%\DnsShield`; usa `--data-dir` para especificar otra ubicación. La configuración, las instantáneas de restauración y los registros pueden contener información de red local. No subas todo el directorio de datos a repositorios o informes de problemas.

[Licencia](LICENSE)