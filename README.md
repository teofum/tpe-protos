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

Genera `out/server` (proxy SOCKS), `out/client` (cliente de administración) y `out/tester` (tester de carga).

## Ejecución del servidor

```
out/server [OPCIONES]
```

| Opción | Descripción | Default |
|---|---|---|
| `-h`, `--help` | Imprime la ayuda y termina. | |
| `-v`, `--version` | Imprime la versión y termina. | |
| `-f`, `--config <file>` | Archivo de configuración. | |
| `-l`, `--socks-addr <addr>` | Dirección IPv4 o IPv6 donde escucha el proxy SOCKS. | `127.0.0.1` |
| `-p`, `--socks-port <port>` | Puerto del proxy SOCKS. | `1080` |
| `-L`, `--mng-addr <addr>` | Dirección del servicio de administración. | `127.0.0.1` |
| `-P`, `--mng-port <port>` | Puerto del servicio de administración. | `1081` |
| `-u`, `--user <user>:<pass>[:ROLE]` | Usuario habilitado para usar el proxy. `ROLE` puede ser `USER` (default), `MONITOR` o `ADMIN`. Se puede repetir hasta 10 veces. | |
| `-N`, `--no-dissectors` | Deshabilita los disectores de credenciales. | |

Las opciones largas también aceptan `--opcion=valor` (por ejemplo `--socks-port=1080`).
Usuario y contraseña deben tener entre 1 y 255 bytes.
Los `-u` usan el mismo formato y escapes que los registros `user` del archivo de
configuración ([detalle](doc/configuration.md#escaping-and-users)): un `:` dentro del
usuario o la contraseña se escribe como `\:` (protegido del shell, por ejemplo con
comillas simples).
No se puede repetir un usuario, ni entre varios `-u` ni entre `-u` y el archivo de configuración.

Ejemplo (el servidor queda corriendo; el `curl` va en otra terminal):

```
out/server -p 1095 -u user1:pass -u user2:password
curl --socks5 user1:pass@127.0.0.1:1095 http://example.com
```

## Ejecución del cliente de administración

```
out/client [OPCIONES]
```

| Opción | Descripción | Default |
|---|---|---|
| `-a`, `--address <addr>` | Dirección del servicio de administración (IPv4 o IPv6). | `127.0.0.1` |
| `-p`, `--port <port>` | Puerto del servicio de administración. | `1081` |
| `-h`, `--help` | Imprime la ayuda y termina. | |

## Tester de carga

```
out/tester -a <admin-addr> -p <admin-port> \
  --admin-user <user> --admin-pass <pass> \
  --socks-addr <socks-addr> --socks-port <socks-port> \
  -u <user>:<pass> -w <workload> [OPCIONES]
```

`-u` se puede repetir para usar varios usuarios válidos. Workloads disponibles:
`short`, `ramp`, `persistent`, `combined` y `real-world`. Por defecto escribe el
CSV de métricas por stdout; usar `-o <archivo>` para guardarlo. Ver
`out/tester --help` para todos los parámetros.

## Configuración

Cada valor se toma, en orden de prioridad creciente, de:

1. los defaults del servidor (columna "Default" de la tabla),
2. el archivo pasado con `-f`,
3. las opciones de línea de comandos.

Los usuarios del archivo y los de `-u` se suman.

La [guía de configuración](doc/configuration.md) describe las claves soportadas y sus defaults,
el escapado, la precedencia al arrancar, los cambios en tiempo de ejecución, el guardado explícito
y la API de arranque. [server.conf.example](server.conf.example) tiene todos los valores por defecto
y ejemplos de usuarios comentados.

## Disector de credenciales POP3

El servidor inspecciona el tráfico que releva hacia el puerto 110 y, cuando
detecta el par `USER`/`PASS` de una sesión POP3, registra las credenciales en el
[access log](doc/access_log.md) como un registro `POP3_CRED`, uno por intento de
login. Un usuario con rol ADMIN los consulta con el método LOGS del
[protocolo de administración](doc/proto_admin.txt). Se deshabilita con `-N`.
