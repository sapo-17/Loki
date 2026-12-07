CC := x86_64-w64-mingw32-gcc
WINDRES := x86_64-w64-mingw32-windres
BUILD_DIR ?= build
CONFIG_DIR ?= $(BUILD_DIR)/generated

CPPFLAGS := -Iinclude -I$(CONFIG_DIR) -DUNICODE -D_UNICODE -D_WIN32_WINNT=0x0A00 -DWINVER=0x0A00
CFLAGS := -std=c17 -O2 -Wall -Wextra -Wpedantic -Werror -Wconversion -Wshadow \
          -ffunction-sections -fdata-sections -fstack-protector-strong
LDFLAGS := -Wl,--gc-sections,--dynamicbase,--nxcompat,--high-entropy-va
AGENT_LDFLAGS := $(LDFLAGS) -mwindows
LDLIBS := -lwinhttp -lbcrypt -lcrypt32 -liphlpapi -ladvapi32 -lws2_32 -lsecur32 -lntdll -Wl,-Bstatic -lssp -Wl,-Bdynamic

SOURCES := src/main.c src/session.c src/command.c src/command_transfer.c \
           src/command_exec.c src/chunk.c src/shellcode.c src/shellcode_exec.c \
           src/persist.c src/exec.c src/sleep_mask.c src/protocol.c \
           src/identity.c src/safety.c src/probe.c src/probe_encode.c \
           src/crypto.c src/sha256.c src/transfer.c src/transport_winhttp.c
ASM_SOURCES := src/sleep_mask_stub.S
OBJECTS := $(patsubst src/%.c,$(BUILD_DIR)/%.o,$(SOURCES)) \
           $(patsubst src/%.S,$(BUILD_DIR)/%.o,$(ASM_SOURCES))
RESOURCE := $(BUILD_DIR)/loki.res

.PHONY: all clean harness observer research transfer-tests sleep-test shellcode-test persist-test exec-test validation

all: $(BUILD_DIR)/loki.exe

$(BUILD_DIR)/loki.exe: $(OBJECTS) $(RESOURCE) $(CONFIG_DIR)/loki_config.h
	$(CC) $(AGENT_LDFLAGS) $(OBJECTS) $(RESOURCE) $(LDLIBS) -o $@

$(BUILD_DIR)/%.o: src/%.c $(CONFIG_DIR)/loki_config.h
	@mkdir -p $(dir $@)
	$(CC) $(CPPFLAGS) $(CFLAGS) -c $< -o $@

$(BUILD_DIR)/%.o: src/%.S $(CONFIG_DIR)/loki_config.h
	@mkdir -p $(dir $@)
	$(CC) $(CPPFLAGS) $(CFLAGS) -c $< -o $@

$(RESOURCE): resources/loki.rc resources/loki.manifest
	@mkdir -p $(dir $@)
	$(WINDRES) -Iresources resources/loki.rc -O coff -o $@

harness: $(BUILD_DIR)/debug_harness.exe

$(BUILD_DIR)/debug_harness.exe: tests/debug_harness.c
	@mkdir -p $(dir $@)
	$(CC) $(CPPFLAGS) $(CFLAGS) $< $(LDFLAGS) -municode -Wl,-Bstatic -lssp -Wl,-Bdynamic -o $@

observer: $(BUILD_DIR)/debug_observer.exe

$(BUILD_DIR)/debug_observer.exe: tests/debug_observer.c
	@mkdir -p $(dir $@)
	$(CC) $(CPPFLAGS) $(CFLAGS) $< $(LDFLAGS) -municode -Wl,-Bstatic -lssp -Wl,-Bdynamic -o $@

research: harness observer

transfer-tests: $(BUILD_DIR)/transfer_tests.exe

$(BUILD_DIR)/transfer_tests.exe: tests/transfer_tests.c src/transfer.c src/sha256.c
	@mkdir -p $(dir $@)
	$(CC) $(CPPFLAGS) $(CFLAGS) $^ $(LDFLAGS) -municode -lbcrypt -Wl,-Bstatic -lssp -Wl,-Bdynamic -o $@

sleep-test: $(BUILD_DIR)/sleep_mask_test.exe

$(BUILD_DIR)/sleep_mask_test.exe: tests/sleep_mask_test.c src/sleep_mask.c $(BUILD_DIR)/sleep_mask_stub.o
	@mkdir -p $(dir $@)
	$(CC) $(CPPFLAGS) $(CFLAGS) tests/sleep_mask_test.c src/sleep_mask.c $(BUILD_DIR)/sleep_mask_stub.o \
		$(LDFLAGS) -lbcrypt -Wl,-Bstatic -lssp -Wl,-Bdynamic -o $@

shellcode-test: $(BUILD_DIR)/shellcode_test.exe

$(BUILD_DIR)/shellcode_test.exe: tests/shellcode_test.c src/shellcode_exec.c
	@mkdir -p $(dir $@)
	$(CC) $(CPPFLAGS) $(CFLAGS) $^ $(LDFLAGS) -Wl,-Bstatic -lssp -Wl,-Bdynamic -o $@

persist-test: $(BUILD_DIR)/persist_test.exe

$(BUILD_DIR)/persist_test.exe: tests/persist_test.c src/persist.c
	@mkdir -p $(dir $@)
	$(CC) $(CPPFLAGS) $(CFLAGS) $^ $(LDFLAGS) -ladvapi32 -Wl,-Bstatic -lssp -Wl,-Bdynamic -o $@

exec-test: $(BUILD_DIR)/exec_test.exe

$(BUILD_DIR)/exec_test.exe: tests/exec_test.c src/exec.c
	@mkdir -p $(dir $@)
	$(CC) $(CPPFLAGS) $(CFLAGS) $^ $(LDFLAGS) -Wl,-Bstatic -lssp -Wl,-Bdynamic -o $@

validation: research transfer-tests sleep-test shellcode-test persist-test exec-test

clean:
	rm -rf $(BUILD_DIR)