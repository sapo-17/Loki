#include "conan/probe.h"
#include "conan/protocol.h"

bool conan_probe_encode(const conan_probe_result *result,
                        uint8_t *output,
                        size_t output_capacity,
                        size_t *output_length)
{
    conan_writer writer;
    bool success;

    if (result == NULL || output == NULL || output_length == NULL ||
        output_capacity < CONAN_PROBE_RESULT_SIZE) {
        return false;
    }
    conan_writer_init(&writer, output, output_capacity);
    success = conan_write_u8(&writer, 1U) &&
              conan_write_u8(&writer, 0U) &&
              conan_write_u8(&writer, result->debugger_flags) &&
              conan_write_u8(&writer, result->hypervisor_families) &&
              conan_write_u32(&writer, result->evidence_flags) &&
              conan_write_u8(&writer, result->cpu_bucket) &&
              conan_write_u8(&writer, result->ram_bucket) &&
              conan_write_u8(&writer, result->disk_bucket) &&
              conan_write_u8(&writer, 0U) &&
              conan_write_u32(&writer, result->error_flags);
    if (!success || writer.length != CONAN_PROBE_RESULT_SIZE) {
        return false;
    }
    *output_length = writer.length;
    return true;
}
