#include "probe.h"
#include "protocol.h"

bool probe_encode(const probe_result *result,
                        uint8_t *output,
                        size_t output_capacity,
                        size_t *output_length)
{
    wire_writer writer;
    bool success;

    if (result == NULL || output == NULL || output_length == NULL ||
        output_capacity < PROBE_RESULT_SIZE) {
        return false;
    }
    writer_init(&writer, output, output_capacity);
    success = write_u8(&writer, 1U) &&
              write_u8(&writer, 0U) &&
              write_u8(&writer, result->debugger_flags) &&
              write_u8(&writer, result->hypervisor_families) &&
              write_u32(&writer, result->evidence_flags) &&
              write_u8(&writer, result->cpu_bucket) &&
              write_u8(&writer, result->ram_bucket) &&
              write_u8(&writer, result->disk_bucket) &&
              write_u8(&writer, 0U) &&
              write_u32(&writer, result->error_flags);
    if (!success || writer.length != PROBE_RESULT_SIZE) {
        return false;
    }
    *output_length = writer.length;
    return true;
}
