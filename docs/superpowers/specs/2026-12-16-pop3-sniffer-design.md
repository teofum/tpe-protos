# POP3 credential sniffer

## Intent

Requisito 9 de la segunda entrega: registrar credenciales de acceso (usuario y
password) del tráfico que pasa por el proxy, al menos para POP3, al estilo
ettercap. Se desactiva con `-N`.

## Goals

- Detectar el par `USER`/`PASS` en el tráfico cliente a servidor de sesiones POP3.
- Robusto ante comandos partidos entre varias lecturas.
- Dejar una credencial lista para loguear como `POP3_CRED`.

## Non-goals (otras iteraciones)

- Enganchar el parser al relay y escribir el registro `POP3_CRED`.
- Exponerlo por LOGS o por consola.
- Confirmar el login con la respuesta `+OK`/`-ERR` del servidor.
- `APOP`, `AUTH PLAIN`, `SASL`.
- El flag `-N`.

## Approaches

1. Parsear la línea completa recién cuando hay un `\n` en el buffer. Simple,
   pero obliga a bufferear líneas arbitrariamente largas de un atacante.
2. Máquina de estados byte a byte, con límites de largo. Más código, pero
   acota la memoria y maneja naturalmente los comandos partidos. Elegida.

## Diseño (paso 1)

Módulo nuevo `pop3_sniffer`, sin dependencias de red ni del relay.

Estado:

- fase: esperando USER, esperando PASS, listo, inactivo.
- buffer de usuario y de password, de largo acotado.

API:

- `pop3_sniffer_init(sniffer *)`.
- `pop3_sniffer_feed(sniffer *, const u8 *data, usize len)`: consume bytes del
  cliente al servidor.
- `pop3_sniffer_ready(const sniffer *)`: true cuando hay par completo.
- getters de usuario y password.

Reglas:

- Comandos POP3 terminan en CRLF; se acepta también LF solo.
- `USER <arg>` guarda el usuario y pasa a esperar PASS.
- `PASS <arg>` tras un USER guarda la password y queda listo.
- Nombre de comando sin distinguir mayúsculas.
- Una línea que excede el largo máximo se descarta hasta el siguiente CRLF, sin
  romper el parser.
- Cualquier otro comando antes del par no cambia el usuario ya guardado.

## Qué queda al builder

- Elegir los límites de largo como constantes nombradas.
- El detalle de tratar CR, LF y espacios.
