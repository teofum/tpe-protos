LD					=	gcc
GCC					=	gcc
GCCFLAGS		=	-D_GNU_SOURCE -std=gnu11 -Wall -Wno-missing-braces -Werror
CHECK_LIBS 	= -lcheck -lsubunit -lpthread -lm
DOCKER_USER	= $(shell id -u):$(shell id -g)

SRC_DIR			= src
OUT_DIR			= out
BUILD_DIR		= build
TEST_DIR		= $(BUILD_DIR)/test
CLIENT_DIR	= $(BUILD_DIR)/client
CLIENT_SHARED_DIR	= $(BUILD_DIR)/client_shared
TESTER_DIR	= $(BUILD_DIR)/tester
SERVER_DIR	= $(BUILD_DIR)/server
SHARED_DIR	= $(BUILD_DIR)/shared

SERVER			= $(OUT_DIR)/server
CLIENT			= $(OUT_DIR)/client
TESTER			= $(OUT_DIR)/tester

CLIENT_SOURCES	= $(filter-out %_test.c,$(wildcard $(SRC_DIR)/client/*.c))
CLIENT_HEADERS	= $(wildcard $(SRC_DIR)/client/*.h)
CLIENT_OBJECTS	= $(foreach I,$(notdir $(CLIENT_SOURCES:.c=.o)),$(BUILD_DIR)/client/$I)
CLIENT_LIBS			= $(shell pkg-config --libs ncursesw)

CLIENT_SHARED_SOURCES	= $(filter-out %_test.c,$(wildcard $(SRC_DIR)/client_shared/*.c))
CLIENT_SHARED_HEADERS	= $(wildcard $(SRC_DIR)/client_shared/*.h)
CLIENT_SHARED_OBJECTS	= $(foreach I,$(notdir $(CLIENT_SHARED_SOURCES:.c=.o)),$(BUILD_DIR)/client_shared/$I)

TESTER_SOURCES	= $(filter-out %_test.c,$(wildcard $(SRC_DIR)/tester/*.c))
TESTER_HEADERS	= $(wildcard $(SRC_DIR)/tester/*.h)
TESTER_OBJECTS	= $(foreach I,$(notdir $(TESTER_SOURCES:.c=.o)),$(BUILD_DIR)/tester/$I)

SERVER_SOURCES	= $(filter-out %_test.c,$(wildcard $(SRC_DIR)/server/*.c))
SERVER_HEADERS	= $(wildcard $(SRC_DIR)/server/*.h)
SERVER_OBJECTS	= $(foreach I,$(notdir $(SERVER_SOURCES:.c=.o)),$(BUILD_DIR)/server/$I)

SHARED_SOURCES	= $(filter-out %_test.c,$(wildcard $(SRC_DIR)/shared/*.c))
SHARED_HEADERS	= $(wildcard $(SRC_DIR)/shared/*.h)
SHARED_OBJECTS	= $(foreach I,$(notdir $(SHARED_SOURCES:.c=.o)),$(BUILD_DIR)/shared/$I)

TEST_SOURCES 	= $(wildcard $(SRC_DIR)/shared/test/*_test.c) $(wildcard $(SRC_DIR)/server/test/*_test.c) $(wildcard $(SRC_DIR)/client/test/*_test.c) $(wildcard $(SRC_DIR)/client_shared/test/*_test.c) $(wildcard $(SRC_DIR)/tester/test/*_test.c)
TEST_BINARIES = $(foreach I,$(notdir $(TEST_SOURCES:_test.c=_test)),$(TEST_DIR)/$I)

# Make all targets in the docker container
# This is the default target for convenience, to build locally use "make all"
remote:
	docker compose run -q --rm --user "$(DOCKER_USER)" dev make all

# Run server in the docker container
serve:
	docker compose run -q --rm --user "$(DOCKER_USER)" dev make $(SERVER)
	docker compose run -q --rm --user "$(DOCKER_USER)" dev $(SERVER)

# Run client in the docker container
connect:
	docker compose run -q --rm --user "$(DOCKER_USER)" dev make $(CLIENT)
	docker compose run -q --rm --user "$(DOCKER_USER)" dev $(CLIENT)

# Run tests in the docker container
test:
	docker compose run -q --rm --user "$(DOCKER_USER)" dev make build_tests
	docker compose run -q --rm --user "$(DOCKER_USER)" dev .script/test.sh

# Run the end-to-end server smoke test in the docker container
# Locally: make all && python3 .script/e2e.py out/server
e2e:
	docker compose run -q --rm --build --user "$(DOCKER_USER)" dev bash -c 'make $(SERVER) && cp .script/e2e.py /tmp/e2e.py && python3 /tmp/e2e.py $(SERVER)'

admin-config-e2e:
	docker compose run -q --rm dev bash -c 'make $(SERVER) && python3 .script/admin_config_e2e.py $(SERVER)'

admin-users-e2e:
	docker compose run -q --rm dev bash -c 'make BUILD_DIR=/tmp/admin-users-build OUT_DIR=/tmp/admin-users-out /tmp/admin-users-out/server && python3 .script/admin_users_e2e.py /tmp/admin-users-out/server'
# Run server, admin client and random SOCKS traffic in the docker container
# Locally: make all && .script/stats_demo.sh
stats:
	docker compose run -q --rm --build --user "$(DOCKER_USER)" dev bash -c 'make all && .script/stats_demo.sh'

tester-short:
	docker compose run -q --rm --user "$(DOCKER_USER)" dev bash -c 'make all && .script/tester.sh short'

tester-ramp:
	docker compose run -q --rm --user "$(DOCKER_USER)" dev bash -c 'make all && .script/tester.sh ramp'

tester-persistent:
	docker compose run -q --rm --user "$(DOCKER_USER)" dev bash -c 'make all && .script/tester.sh persistent'

tester-combined:
	docker compose run -q --rm --user "$(DOCKER_USER)" dev bash -c 'make all && .script/tester.sh combined'

tester-real-world:
	docker compose run -q --rm --user "$(DOCKER_USER)" dev bash -c 'make all && .script/tester.sh real-world'

build_tests: $(TEST_BINARIES)

all: $(SERVER) $(CLIENT) $(TESTER)

$(SERVER): $(SERVER_OBJECTS) $(SHARED_OBJECTS) | $(OUT_DIR)
	$(LD) $(LDFLAGS) -pthread -o $(SERVER) $(SERVER_OBJECTS) $(SHARED_OBJECTS)

$(CLIENT): $(CLIENT_OBJECTS) $(CLIENT_SHARED_OBJECTS) $(SHARED_OBJECTS) | $(OUT_DIR)
	$(LD) $(LDFLAGS) -o $(CLIENT) $(CLIENT_OBJECTS) $(CLIENT_SHARED_OBJECTS) $(SHARED_OBJECTS) $(CLIENT_LIBS)

$(TESTER): $(TESTER_OBJECTS) $(CLIENT_SHARED_OBJECTS) $(SHARED_OBJECTS) | $(OUT_DIR)
	$(LD) $(LDFLAGS) -pthread -o $(TESTER) $(TESTER_OBJECTS) $(CLIENT_SHARED_OBJECTS) $(SHARED_OBJECTS)

$(TEST_DIR)/buffer_test: $(SRC_DIR)/shared/test/buffer_test.c $(SRC_DIR)/shared/mem.c | $(TEST_DIR)
	$(GCC) $(GCCFLAGS) -I$(SRC_DIR) $^ $(CHECK_LIBS) -o $@

$(TEST_DIR)/netutils_test: $(SRC_DIR)/shared/test/netutils_test.c $(SRC_DIR)/shared/netutils.c | $(TEST_DIR)
	$(GCC) $(GCCFLAGS) -I$(SRC_DIR) $^ $(CHECK_LIBS) -o $@

$(TEST_DIR)/selector_test: $(SRC_DIR)/shared/test/selector_test.c | $(TEST_DIR)
	$(GCC) $(GCCFLAGS) -I$(SRC_DIR) $^ $(CHECK_LIBS) -o $@

$(TEST_DIR)/stm_test: $(SRC_DIR)/shared/test/stm_test.c $(SRC_DIR)/shared/stm.c | $(TEST_DIR)
	$(GCC) $(GCCFLAGS) -I$(SRC_DIR) $^ $(CHECK_LIBS) -o $@

$(TEST_DIR)/timer_test: $(SRC_DIR)/shared/test/timer_test.c $(SRC_DIR)/shared/timer.c $(SRC_DIR)/shared/time_utils.c | $(TEST_DIR)
	$(GCC) $(GCCFLAGS) -I$(SRC_DIR) $(filter %.c,$^) $(CHECK_LIBS) -o $@

$(TEST_DIR)/time_utils_test: $(SRC_DIR)/shared/test/time_utils_test.c $(SRC_DIR)/shared/time_utils.c | $(TEST_DIR)
	$(GCC) $(GCCFLAGS) -I$(SRC_DIR) $^ $(CHECK_LIBS) -o $@

CONFIG_TEST_HEADERS = $(wildcard $(SRC_DIR)/server/test/*.h)

CONFIG_TEST_DEPS = $(CONFIG_TEST_HEADERS) $(SRC_DIR)/server/config.c $(SRC_DIR)/server/config.h \
	$(SRC_DIR)/server/auth_store.c $(SRC_DIR)/server/auth_store.h \
	$(SRC_DIR)/shared/auth.c $(SRC_DIR)/shared/auth.h \
	$(SRC_DIR)/shared/hash_map.c $(SRC_DIR)/shared/hash_map.h \
	$(SRC_DIR)/shared/mem.c $(SRC_DIR)/shared/mem.h

$(TEST_DIR)/config_test $(TEST_DIR)/auth_store_test: $(TEST_DIR)/%_test: $(SRC_DIR)/server/test/%_test.c $(CONFIG_TEST_DEPS) | $(TEST_DIR)
	$(GCC) $(GCCFLAGS) -I$(SRC_DIR) $(filter %.c,$^) $(CHECK_LIBS) -o $@

CONFIG_FILE_TEST_DEPS = $(CONFIG_TEST_DEPS) $(SRC_DIR)/server/config_file.c \
	$(SRC_DIR)/server/config_file.h $(SRC_DIR)/server/config_save.c

$(TEST_DIR)/config_file_test $(TEST_DIR)/config_save_test: $(TEST_DIR)/%_test: $(SRC_DIR)/server/test/%_test.c $(CONFIG_FILE_TEST_DEPS) | $(TEST_DIR)
	$(GCC) $(GCCFLAGS) -I$(SRC_DIR) $(filter %.c,$^) $(CHECK_LIBS) -o $@

$(TEST_DIR)/config_startup_test: $(SRC_DIR)/server/test/config_startup_test.c $(SRC_DIR)/server/config_startup.c $(SRC_DIR)/server/config_startup.h $(CONFIG_FILE_TEST_DEPS) | $(TEST_DIR)
	$(GCC) $(GCCFLAGS) -I$(SRC_DIR) $(filter %.c,$^) $(CHECK_LIBS) -o $@

# The argument parser reuses the configuration file's user-record parser, so it
# needs that implementation instead of only the shared sources.
$(TEST_DIR)/args_test: $(SRC_DIR)/server/test/args_test.c $(SRC_DIR)/server/args.c $(SRC_DIR)/server/args.h \
	$(SRC_DIR)/server/config_file.c $(SRC_DIR)/server/config_file.h $(CONFIG_TEST_DEPS) | $(TEST_DIR)
	$(GCC) $(GCCFLAGS) -I$(SRC_DIR) $(filter %.c,$^) $(CHECK_LIBS) -o $@

# Client request-path tests exercise the public client API. The transport setup
# is replaced with a socketpair and send() is wrapped to control partial
# writes, so the test binary links the production client implementation.
$(TEST_DIR)/client_request_test: $(SRC_DIR)/client/test/client_request_test.c $(SRC_DIR)/client_shared/client.c $(CLIENT_SHARED_HEADERS) $(SHARED_SOURCES) $(SHARED_HEADERS) | $(TEST_DIR)
	$(GCC) $(GCCFLAGS) -I$(SRC_DIR) $< $(SRC_DIR)/client_shared/client.c $(SHARED_SOURCES) $(CHECK_LIBS) \
		-Wl,--wrap=socket -Wl,--wrap=connect -Wl,--wrap=send -o $@

$(TEST_DIR)/client_response_test: $(SRC_DIR)/client/test/client_response_test.c $(SRC_DIR)/client/response.c $(SRC_DIR)/client_shared/client.c $(SRC_DIR)/client_shared/response.c $(CLIENT_HEADERS) $(CLIENT_SHARED_HEADERS) $(SHARED_SOURCES) $(SHARED_HEADERS) | $(TEST_DIR)
	$(GCC) $(GCCFLAGS) -I$(SRC_DIR) $< $(SRC_DIR)/client/response.c $(SRC_DIR)/client_shared/client.c $(SRC_DIR)/client_shared/response.c $(SHARED_SOURCES) $(CHECK_LIBS) \
		-Wl,--wrap=socket -Wl,--wrap=connect -o $@

$(TEST_DIR)/client_decode_test: $(SRC_DIR)/client_shared/test/client_decode_test.c $(SRC_DIR)/client_shared/response.c $(CLIENT_SHARED_HEADERS) $(SHARED_SOURCES) $(SHARED_HEADERS) | $(TEST_DIR)
	$(GCC) $(GCCFLAGS) -I$(SRC_DIR) $< $(SRC_DIR)/client_shared/response.c $(SHARED_SOURCES) $(CHECK_LIBS) -o $@

$(TEST_DIR)/tester_args_test: $(SRC_DIR)/tester/test/tester_args_test.c $(SRC_DIR)/tester/args.c $(SRC_DIR)/tester/args.h $(SHARED_SOURCES) $(SHARED_HEADERS) | $(TEST_DIR)
	$(GCC) $(GCCFLAGS) -I$(SRC_DIR) $< $(SRC_DIR)/tester/args.c $(SHARED_SOURCES) $(CHECK_LIBS) -o $@

# Server state tests include their implementation .c file (and possibly other
# server sources) to access internals, so they only need the shared library
# sources linked. The included sources are prerequisites so tests are rebuilt
# when they change, but the recipe must not compile them again (already
# #included): hence the explicit inputs instead of $^.
SERVER_TEST_DEPS = $(filter-out $(SRC_DIR)/server/main.c,$(SERVER_SOURCES))

# Listener integration tests exercise the server through its public API.
$(TEST_DIR)/server_config_test: $(SRC_DIR)/server/test/server_config_test.c $(CONFIG_TEST_HEADERS) $(SERVER_TEST_DEPS) $(SERVER_HEADERS) $(SHARED_SOURCES) | $(TEST_DIR)
	$(GCC) $(GCCFLAGS) -I$(SRC_DIR) $< $(SERVER_TEST_DEPS) $(SHARED_SOURCES) $(CHECK_LIBS) -o $@

# Metrics tests exercise the production store through its public snapshot API.
$(TEST_DIR)/metrics_store_test: $(SRC_DIR)/server/test/metrics_store_test.c $(SRC_DIR)/server/metrics_store.c $(SRC_DIR)/server/metrics_store.h | $(TEST_DIR)
	$(GCC) $(GCCFLAGS) -I$(SRC_DIR) $< $(SRC_DIR)/server/metrics_store.c $(CHECK_LIBS) -o $@

$(TEST_DIR)/%_test: $(SRC_DIR)/server/test/%_test.c $(SHARED_SOURCES) $(SERVER_TEST_DEPS) | $(TEST_DIR)
	$(GCC) $(GCCFLAGS) -I$(SRC_DIR) $< $(SHARED_SOURCES) $(CHECK_LIBS) -o $@

$(CLIENT_DIR)/%.o: $(SRC_DIR)/client/%.c $(CLIENT_HEADERS) $(CLIENT_SHARED_HEADERS) $(SHARED_HEADERS) | $(CLIENT_DIR)
	$(GCC) $(GCCFLAGS) $(shell pkg-config --cflags ncursesw) -I$(SRC_DIR) -c $< -o $@

$(CLIENT_SHARED_DIR)/%.o: $(SRC_DIR)/client_shared/%.c $(CLIENT_SHARED_HEADERS) $(SHARED_HEADERS) | $(CLIENT_SHARED_DIR)
	$(GCC) $(GCCFLAGS) -I$(SRC_DIR) -c $< -o $@

$(TESTER_DIR)/%.o: $(SRC_DIR)/tester/%.c $(TESTER_HEADERS) $(CLIENT_SHARED_HEADERS) $(SHARED_HEADERS) | $(TESTER_DIR)
	$(GCC) $(GCCFLAGS) -I$(SRC_DIR) -c $< -o $@

$(SERVER_DIR)/%.o: $(SRC_DIR)/server/%.c $(SERVER_HEADERS) $(SHARED_HEADERS) | $(SERVER_DIR)
	$(GCC) $(GCCFLAGS) -I$(SRC_DIR) -c $< -o $@

$(SHARED_DIR)/%.o: $(SRC_DIR)/shared/%.c $(SHARED_HEADERS) | $(SHARED_DIR)
	$(GCC) $(GCCFLAGS) -I$(SRC_DIR) -c $< -o $@

$(OUT_DIR):
	mkdir -p $(OUT_DIR)

$(TEST_DIR): $(BUILD_DIR)
	mkdir -p $(TEST_DIR)

$(CLIENT_DIR): $(BUILD_DIR)
	mkdir -p $(CLIENT_DIR)

$(CLIENT_SHARED_DIR): $(BUILD_DIR)
	mkdir -p $(CLIENT_SHARED_DIR)

$(TESTER_DIR): $(BUILD_DIR)
	mkdir -p $(TESTER_DIR)

$(SERVER_DIR): $(BUILD_DIR)
	mkdir -p $(SERVER_DIR)

$(SHARED_DIR): $(BUILD_DIR)
	mkdir -p $(SHARED_DIR)

$(BUILD_DIR):
	mkdir -p $(BUILD_DIR)

clean:
	rm -rf $(OUT_DIR) $(BUILD_DIR)

report:
	make -C doc/report

watch_report:
	make watch -C doc/report

.PHONY: clean serve connect test e2e stats report watch_report remote tester-short tester-ramp tester-persistent tester-combined tester-real-world
