# POP3_CRED por LOGS Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Un ADMIN recibe los registros `POP3_CRED` por el método LOGS; un MONITOR nunca.

**Architecture:** El encoder de `admin_logs.c` aprende el tipo nuevo y `_respond_with_page` lo saltea si el lector no es ADMIN. `_mp_logs` copia el rol de la sesión al job. El sniffer pasa a capturar todos los pares de la sesión.

**Tech Stack:** C11, `-Wall -Werror`, Check, valgrind.

**Spec:** `docs/superpowers/specs/2026-12-16-pop3-cred-logs-design.md`

## Global Constraints

- Sin números mágicos, también en tests.
- Pocos comentarios; nombres descriptivos.
- Un test por ciclo, commit chico por tarea, mensaje breve en inglés, sin líneas de atribución.
- Correr tests con `bash <scratchpad>/runtest.sh <test>`; suite completa con `all`.
- Fallas preexistentes ajenas: `client_response_test`, leak de `state_auth_test`.

## Review Focus

- MONITOR pide `TYPES` solo con el bit de `POP3_CRED`: recibe página vacía, no todo. Test en Task 1.
- Usuario y contraseña de 255 bytes con target FQDN de 255: entra en el tope. Test en Task 2.
- Par `USER`/`PASS` seguido de más comandos en la misma lectura: no se pierden bytes. Test en Task 5.
- Contraseña incorrecta y reintento en la misma sesión: dos registros. Test en Task 5.
- `-N` sigue apagando todo tras el cambio del relay: test existente `test_relay_does_not_sniff_when_dissectors_disabled`.

---

### Task 1: LOGS recibe si el lector ve credenciales

**Files:** `src/server/admin_logs.h`, `src/server/admin_logs.c`, `src/server/admin_request.c`, `src/server/test/admin_logs_test.c`

**Interfaces:**
- Produces: `admin_status admin_logs_respond(const admin_logs_request *req, const admin_logs_source *source, bool reader_sees_credentials, admin_logs_response *out);`

- [ ] Renombrar `test_pop3_cred_records_are_excluded_from_logs` a `test_reader_without_credentials_access_gets_no_pop3_cred`, pasando `false`. Agregar `test_pop3_cred_only_filter_without_access_is_empty`: `type_mask = log_query_type_bit(LOG_TYPE_POP3_CRED)`, `false`, espera `count == NO_RECORDS_SENT`.
- [ ] Agregar el parámetro; el resto de los tests y `_mh_logs` pasan `false` por ahora. `_respond_with_page` saltea `LOG_TYPE_POP3_CRED` cuando es `false`, además de lo no codificable.
- [ ] Verde en `admin_logs_test` y `admin_request_test`. Commit: `pass credentials access to logs response`.

### Task 2: codificar POP3_CRED

**Files:** `src/server/admin_logs.h`, `src/server/admin_logs.c`, `src/server/test/admin_logs_test.c`

- [ ] Test `test_pop3_cred_record_is_encoded`: body = `CLIENT ENDPOINT | TARGET | USER | PASS`, mismo estilo que `test_connect_record_with_fqdn_target_is_encoded`.
- [ ] Test `test_largest_pop3_cred_record_fits_encoded_bound`: user, pass y FQDN de `LONGEST_NAME_LEN`, cliente IPv6; `encoded == ADMIN_LOGS_MAX_ENCODED_RECORD`.
- [ ] Test `test_reader_with_credentials_access_gets_pop3_cred`: log con AUTH y POP3_CRED, `true`, `count == RECORDS_WRITTEN`.
- [ ] `_give_pop3_cred` y case en `_give_body`. En el header, derivar el tope:

```c
#define ADMIN_LOGS_RECORD_HEADER_LEN 23u
#define ADMIN_LOGS_MAX_ENDPOINT_LEN 19u // ATYP + IPv6 + PORT
#define ADMIN_LOGS_MAX_NAME_LEN 256u    // LEN + 255
#define ADMIN_LOGS_MAX_TARGET_LEN 259u  // ATYP + NAME + PORT
// POP3_CRED: CLIENT + TARGET + USER + PASS
#define ADMIN_LOGS_MAX_ENCODED_RECORD \
  (ADMIN_LOGS_RECORD_HEADER_LEN + ADMIN_LOGS_MAX_ENDPOINT_LEN + \
   ADMIN_LOGS_MAX_TARGET_LEN + 2u * ADMIN_LOGS_MAX_NAME_LEN)
```

- [ ] Ajustar `test_largest_close_record_fits_encoded_bound` a `<=` si comparaba por igualdad. Verde. Commit: `encode pop3 credential records for logs`.

### Task 3: solo ADMIN ve credenciales

**Files:** `src/server/admin_request.c`, `src/server/test/admin_request_test.c`

- [ ] Test `test_logs_job_grants_credentials_only_to_admin`: `_mp_logs` con `authenticated_role = ROLE_MONITOR` deja `job->reader_sees_credentials == false`; con `ROLE_ADMIN`, `true`.
- [ ] Campo `bool reader_sees_credentials` en `ar_logs_job`, seteado en `_mp_logs` con `session->authenticated_role >= ROLE_ADMIN`; `_mh_logs` lo pasa.
- [ ] Verde. Commit: `show pop3 credentials only to admins`.

### Task 4: filtro por usuario

**Files:** `src/server/log_record.c`, `src/server/test/log_record_test.c`

- [ ] Test `test_pop3_cred_record_username_is_sniffed_user`: `log_record_username(&rec)` es `POP3_USERNAME`.
- [ ] Case `LOG_TYPE_POP3_CRED` en `log_record_username`. Verde. Commit: `match logs username filter on pop3 user`.

### Task 5: todos los pares de la sesión

**Files:** `src/server/pop3_sniffer.h`, `src/server/pop3_sniffer.c`, `src/server/state_relay.c`, tests de ambos

**Interfaces:**
- Produces: `usize pop3_sniffer_feed(pop3_sniffer *sniffer, const u8 *data, usize len);` devuelve bytes consumidos; frena justo después de la línea que completa un par.

- [ ] Test sniffer `test_feed_stops_after_completed_pair`: un solo feed con `"USER a\r\nPASS b\r\nSTAT\r\n"` devuelve el largo hasta el fin de la línea `PASS`.
- [ ] Test relay `test_relay_logs_every_pop3_login_attempt`: dos pares en la sesión, `logged_pop3_creds == 2` y el último user/pass es el del segundo par.
- [ ] `_sniff_client_bytes`: bucle sobre los bytes recibidos; al quedar listo, loguea, llama `pop3_sniffer_init` y sigue con el resto. Ya no libera el sniffer ahí.
- [ ] Verde. Commit: `log every pop3 login attempt`.

### Task 6: documentación

**Files:** `doc/proto_admin.txt`, `doc/access_log.md`, `README.md`

- [ ] `proto_admin.txt`: `TYPE 0x05 POP3_CRED`, línea `POP3_CRED: CLIENT ENDPOINT | TARGET | USER | PASS`, `PASS` con formato de `USER`, solo para rol ADMIN, `UNAME` matchea el usuario POP3.
- [ ] `access_log.md` y README: una línea cada uno sobre visibilidad por LOGS para ADMIN y un registro por intento.
- [ ] Suite completa. Commit: `document pop3 credentials in logs`.
