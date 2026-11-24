CC := x86_64-w64-mingw32-gcc
WINDRES := x86_64-w64-mingw32-windres
BUILD_DIR ?= build
CONFIG_DIR ?= $(BUILD_DIR)/generated

CPPFLAGS := -Iinclude -I$(CONFIG_DIR) -DUNICODE -D_UNICODE -D_WIN32_WINNT=0x0A00 -DWINVER=0x0A00
CFLAGS := -std=c17 -O2 -Wall -Wextra -Wpedantic -Werror -Wconversion -Wshadow \
          -ffunction-sections -fdata-sections -fstack-protector-strong
LDFLAGS := -Wl,--gc-sections,--dynamicbase,--nxcompat,--high-entropy-va
LDLIBS := -lwinhttp -lbcrypt -lcrypt32 -liphlpapi -ladvapi32 -lws2_32 -lsecur32 -lntdll -Wl,-Bstatic -lssp -Wl,-Bdynamic

SOURCES := src/main.c src/session.c src/command.c src/protocol.c src/identity.c src/safety.c src/probe.c src/probe_encode.c src/crypto.c src/sha256.c src/transfer.c src/transport_winhttp.c
OBJECTS := $(patsubst src/%.c,$(BUILD_DIR)/%.o,$(SOURCES))
RESOURCE := $(BUILD_DIR)/conan-transfer.res

.PHONY: all clean harness observer research transfer-tests validation

all: $(BUILD_DIR)/conan-transfer.exe

$(BUILD_DIR)/conan-transfer.exe: $(OBJECTS) $(RESOURCE) $(CONFIG_DIR)/conan_config.h
	$(CC) $(LDFLAGS) $(OBJECTS) $(RESOURCE) $(LDLIBS) -o $@

$(BUILD_DIR)/%.o: src/%.c $(CONFIG_DIR)/conan_config.h
	@mkdir -p $(dir $@)
	$(CC) $(CPPFLAGS) $(CFLAGS) -c $< -o $@

$(RESOURCE): resources/conan.rc resources/conan.manifest
	@mkdir -p $(dir $@)
	$(WINDRES) -Iresources resources/conan.rc -O coff -o $@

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

validation: research transfer-tests

clean:
	rm -rf $(BUILD_DIR)
