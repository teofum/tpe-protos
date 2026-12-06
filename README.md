# TPE Protocolos de Comunicación — Grupo 8

Proxy SOCKSv5 (RFC 1928) con autenticación usuario/contraseña (RFC 1929).

## Compilación

```
make all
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