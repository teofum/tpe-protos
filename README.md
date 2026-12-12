# TPE Protocolos de Comunicación — Grupo 8

Proxy SOCKSv5 (RFC 1928) con autenticación usuario/contraseña (RFC 1929).

El código del servidor está en `src/server`, el del cliente de administración
en `src/client` y las utilidades compartidas en `src/shared`.

## Compilación

```
make all     # compila localmente
make         # compila dentro del contenedor Docker de desarrollo
make test    # compila y corre los tests en el contenedor
```

Genera `out/server` (proxy SOCKS) y `out/client` (cliente de administración).

## Ejecución del servidor

```
out/server [OPCIONES]
```

| Opción | Descripción | Default |
|---|---|---|
| `-h` | Imprime la ayuda y termina. | |
| `-v` | Imprime la versión y termina. | |
| `-l <addr>` | Dirección IPv4 o IPv6 donde escucha el proxy SOCKS. | `0.0.0.0` |
| `-p <port>` | Puerto del proxy SOCKS. | `1080` |
| `-L <addr>` | Dirección del servicio de administración. | `127.0.0.1` |
| `-P <port>` | Puerto del servicio de administración. | `8080` |
| `-u <user>:<pass>` | Usuario habilitado para usar el proxy. Se puede repetir hasta 10 veces. | |
| `-N` | Deshabilita los disectores de credenciales. | |

Usuario y contraseña deben tener entre 1 y 255 bytes. La contraseña puede contener `:`; el usuario no.

Ejemplo:

```
out/server -p 1081 -u user1:pass -u user2:password
curl --socks5 user1:pass@127.0.0.1:1081 http://example.com
```
SOCKS5 proxy project for the 2026/2 course. Server code is in `src/server`,
the administration client stub is in `src/client`, and shared utilities are in
`src/shared`.

## Configuration

## Configuración

La [guía de configuración](doc/configuration.md) describe las claves soportadas y sus defaults,
el escapado, la precedencia al arrancar, los cambios en tiempo de ejecución, el guardado explícito
y la API de arranque. [server.conf.example](server.conf.example) tiene todos los valores por defecto
y ejemplos de usuarios comentados.

**Estado actual:** las APIs de configuración están implementadas, pero el ejecutable todavía arranca
con opciones vacías: usa los defaults, no carga ningún archivo y **no aplica las opciones de línea de comandos**
de la tabla de arriba. La integración con la línea de comandos está pendiente.

La guía también describe las integraciones que faltan ([CLI, administración y consumidores](doc/configuration.md#next-steps))
y las [limitaciones actuales](doc/configuration.md#current-integration-status).
