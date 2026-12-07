# TPE Protocolos de Comunicación

SOCKS5 proxy project for the 2026/2 course. Server code is in `src/server`,
the administration client stub is in `src/client`, and shared utilities are in
`src/shared`.

Build locally with `make all`, or use `make` to build in the Docker development
container. Executables are written to `out/server` and `out/client`. `make test`
builds and runs the tests in that container.

## Configuration

See the [configuration guide](doc/configuration.md) for supported keys and
defaults, escaping, startup precedence, runtime updates, explicit saving, and
the startup API. [server.conf.example](server.conf.example) contains all default
settings and commented user examples.

The configuration APIs are implemented. The executable currently calls the
startup API with empty options, so it uses defaults and does **not** load a file
or apply command-line settings. Copying the sample to `server.conf` alone does
not make the executable load it. CLI integration is deferred; no configuration
file flag is connected yet.

The guide also describes the remaining [CLI, admin, and consumer
integrations](doc/configuration.md#next-steps) and the current
[runtime limitations](doc/configuration.md#current-integration-status).
