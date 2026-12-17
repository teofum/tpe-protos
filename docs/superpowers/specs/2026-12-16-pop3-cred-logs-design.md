# POP3_CRED por LOGS

## Intent

El requisito 9 pide un registro de credenciales al estilo ettercap. Hoy el
registro `POP3_CRED` se escribe en el access log pero nadie puede leerlo: LOGS lo
excluye. Sin esto no hay nada que mostrar en la defensa.

## Goals

- Un usuario ADMIN recibe los `POP3_CRED` por el método LOGS.
- Un usuario MONITOR sigue usando LOGS y nunca recibe contraseñas.
- Se registra cada par `USER`/`PASS` de la sesión, no solo el primero.

## Non-goals

- Mostrarlo en el cliente: PR aparte, después de #94.
- `APOP`, `AUTH`, confirmar el login con `+OK`, POP3 fuera del puerto 110.

## Anti-goals

- Escribir fuera del buffer de respuesta por un record más grande que el tope.
- Que un filtro de tipos le deje ver credenciales a un MONITOR.

## Approaches

Dónde aplicar la restricción por rol:

1. Ajustar la máscara de tipos del query. Llena mejor las páginas, pero la
   máscara 0 significa "todos": si a un MONITOR que pide solo `POP3_CRED` se le
   borra ese bit, la máscara queda en 0 y recibe todo. Frágil.
2. Saltear el record al codificar la página, reusando el conteo de emitidos que
   ya existe. Una página puede salir con menos de MAX, que el spec ya permite.
   Elegida.
3. Método admin nuevo solo para credenciales. Duplica paginado y filtros.

## Diseño

**Wire.** `proto_admin.txt` declara `TYPE 0x05 POP3_CRED` con body
`CLIENT ENDPOINT | TARGET | USER | PASS`; `PASS` usa el mismo formato que `USER`.
Solo se envía a sesiones ADMIN. `UNAME` del request matchea el usuario POP3
capturado, porque el record no guarda el usuario del proxy; se correlaciona por
`SESSION`.

**Encoder.** `_give_pop3_cred` y su case en `_give_body`.
`ADMIN_LOGS_MAX_ENCODED_RECORD` pasa a derivarse del record más grande, que ahora
es `POP3_CRED`: header 23 + endpoint 19 + target FQDN 259 + user 256 + pass 256 =
813. Un test codifica el record más largo posible contra ese tope.

**Rol.** `_mp_logs` corre en el hilo del servidor: resuelve el rol de la sesión y
lo guarda en el job. `admin_logs_respond` recibe si el lector ve credenciales;
si no, `_respond_with_page` saltea los `POP3_CRED`.

**Filtro por usuario.** `log_record_username` devuelve el usuario capturado para
`POP3_CRED`.

**Varios pares por sesión.** `pop3_sniffer_feed` devuelve cuántos bytes consumió
y frena al completar un par. El relay loguea, reinicia el sniffer y sigue con el
resto de los bytes, en vez de liberarlo.

## Tests

Uno por comportamiento: record `POP3_CRED` codificado; record más largo entra en
el tope; ADMIN lo recibe; MONITOR no; filtro por usuario; dos pares en una sesión
generan dos registros.

## Entrega

Rama `36-pop3-cred-logs` apilada sobre `36-pop3-sniffer` (#93).
