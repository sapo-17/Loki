#include "loki/protocol.h"
#include "loki/probe.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static uint8_t hex_nibble(char value)
{
    if (value >= '0' && value <= '9') {
        return (uint8_t)(value - '0');
    }
    if (value >= 'a' && value <= 'f') {
        return (uint8_t)(value - 'a' + 10);
    }
    if (value >= 'A' && value <= 'F') {
        return (uint8_t)(value - 'A' + 10);
    }
    assert(false);
    return 0U;
}

static size_t load_hex(const char *path, uint8_t *output, size_t capacity)
{
    FILE *file = fopen(path, "rb");
    char text[16384];
    size_t text_length;
    size_t output_length = 0U;
    size_t index = 0U;

    assert(file != NULL);
    text_length = fread(text, 1U, sizeof(text), file);
    assert(ferror(file) == 0);
    assert(feof(file) != 0);
    assert(fclose(file) == 0);

    while (index < text_length) {
        while (index < text_length &&
               (text[index] == ' ' || text[index] == '\n' || text[index] == '\r' || text[index] == '\t')) {
            ++index;
        }
        if (index == text_length) {
            break;
        }
        assert(index + 1U < text_length);
        assert(output_length < capacity);
        output[output_length++] = (uint8_t)((hex_nibble(text[index]) << 4U) |
                                            hex_nibble(text[index + 1U]));
        index += 2U;
    }
    return output_length;
}

static void test_shared_task_fixture(void)
{
    uint8_t fixture[64];
    uint8_t encoded[64];
    uint8_t body[] = {LOKI_MAX_TASKS};
    size_t fixture_length = load_hex("tests/fixtures/task_request_v4.hex", fixture, sizeof(fixture));
    size_t encoded_length = 0U;
    loki_frame_view frame;
    loki_reader reader;
    uint8_t task_count = 0U;

    assert(loki_frame_decode(fixture, fixture_length, &frame));
    assert(frame.kind == LOKI_TASK_REQUEST);
    loki_reader_init(&reader, frame.body, frame.body_length);
    assert(loki_read_u8(&reader, &task_count));
    assert(task_count == LOKI_MAX_TASKS);
    assert(loki_reader_done(&reader));

    assert(loki_frame_encode(LOKI_TASK_REQUEST, body, sizeof(body), encoded,
                              sizeof(encoded), &encoded_length));
    assert(encoded_length == fixture_length);
    assert(memcmp(encoded, fixture, fixture_length) == 0);
}

static void test_shared_probe_fixture(void)
{
    uint8_t fixture[LOKI_PROBE_RESULT_SIZE];
    uint8_t encoded[LOKI_PROBE_RESULT_SIZE];
    size_t encoded_length = 0U;
    loki_probe_result probe = {
        .debugger_flags = 3U,
        .hypervisor_families = LOKI_FAMILY_KVM_QEMU,
        .evidence_flags = LOKI_EVIDENCE_CPUID_HYPERVISOR |
                          LOKI_EVIDENCE_SMBIOS_KVM_QEMU,
        .cpu_bucket = 3U,
        .ram_bucket = 3U,
        .disk_bucket = 4U,
        .error_flags = LOKI_PROBE_ERROR_SERVICES,
    };
    size_t length = load_hex("tests/fixtures/probe_result_v1.hex", fixture, sizeof(fixture));
    loki_reader reader;
    uint8_t schema;
    uint8_t behavior_changed;
    uint8_t debugger;
    uint8_t families;
    uint32_t evidence;
    uint8_t cpu;
    uint8_t ram;
    uint8_t disk;
    uint8_t reserved;
    uint32_t errors;

    assert(length == LOKI_PROBE_RESULT_SIZE);
    assert(loki_probe_encode(&probe, encoded, sizeof(encoded), &encoded_length));
    assert(encoded_length == length);
    assert(memcmp(encoded, fixture, length) == 0);
    loki_reader_init(&reader, fixture, length);
    assert(loki_read_u8(&reader, &schema));
    assert(loki_read_u8(&reader, &behavior_changed));
    assert(loki_read_u8(&reader, &debugger));
    assert(loki_read_u8(&reader, &families));
    assert(loki_read_u32(&reader, &evidence));
    assert(loki_read_u8(&reader, &cpu));
    assert(loki_read_u8(&reader, &ram));
    assert(loki_read_u8(&reader, &disk));
    assert(loki_read_u8(&reader, &reserved));
    assert(loki_read_u32(&reader, &errors));
    assert(loki_reader_done(&reader));
    assert(schema == 1U && behavior_changed == 0U && debugger == 3U);
    assert(families == 1U && evidence == 3U);
    assert(cpu == 3U && ram == 3U && disk == 4U && reserved == 0U);
    assert(errors == 16U);
}

static void test_invalid_frames(void)
{
    uint8_t fixture[64];
    size_t length = load_hex("tests/fixtures/task_request_v4.hex", fixture, sizeof(fixture));
    loki_frame_view frame;

    assert(!loki_frame_decode(fixture, length - 1U, &frame));
    fixture[4] = 2U;
    assert(!loki_frame_decode(fixture, length, &frame));
    fixture[4] = 3U;
    fixture[6] = 1U;
    assert(!loki_frame_decode(fixture, length, &frame));
}

static void test_u64_codec(void)
{
    uint8_t encoded[8];
    uint64_t decoded = 0U;
    loki_writer writer;
    loki_reader reader;

    loki_writer_init(&writer, encoded, sizeof(encoded));
    assert(loki_write_u64(&writer, 0x0102030405060708ULL));
    assert(writer.length == sizeof(encoded));
    loki_reader_init(&reader, encoded, sizeof(encoded));
    assert(loki_read_u64(&reader, &decoded));
    assert(decoded == 0x0102030405060708ULL);
    assert(loki_reader_done(&reader));
}

int main(void)
{
    test_shared_task_fixture();
    test_shared_probe_fixture();
    test_invalid_frames();
    test_u64_codec();
    puts("protocol C tests: ok");
    return EXIT_SUCCESS;
}
