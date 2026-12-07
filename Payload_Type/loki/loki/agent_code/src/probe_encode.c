#include "loki/probe.h"
#include "loki/protocol.h"

bool loki_probe_encode(const loki_probe_result *result,
                        uint8_t *output,
                        size_t output_capacity,
                        size_t *output_length)
{
    loki_writer writer;
    bool success;

    if (result == NULL || output == NULL || output_length == NULL ||
        output_capacity < LOKI_PROBE_RESULT_SIZE) {
        return false;
    }
    loki_writer_init(&writer, output, output_capacity);
    success = loki_write_u8(&writer, 1U) &&
              loki_write_u8(&writer, 0U) &&
              loki_write_u8(&writer, result->debugger_flags) &&
              loki_write_u8(&writer, result->hypervisor_families) &&
              loki_write_u32(&writer, result->evidence_flags) &&
              loki_write_u8(&writer, result->cpu_bucket) &&
              loki_write_u8(&writer, result->ram_bucket) &&
              loki_write_u8(&writer, result->disk_bucket) &&
              loki_write_u8(&writer, 0U) &&
              loki_write_u32(&writer, result->error_flags);
    if (!success || writer.length != LOKI_PROBE_RESULT_SIZE) {
        return false;
    }
    *output_length = writer.length;
    return true;
}
