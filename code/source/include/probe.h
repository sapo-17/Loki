#ifndef PROBE_H
#define PROBE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define FAMILY_KVM_QEMU 0x01U
#define FAMILY_HYPER_V 0x02U
#define FAMILY_VMWARE 0x04U
#define FAMILY_VIRTUALBOX 0x08U
#define FAMILY_XEN 0x10U

#define EVIDENCE_CPUID_HYPERVISOR (1UL << 0U)
#define EVIDENCE_SMBIOS_KVM_QEMU (1UL << 1U)
#define EVIDENCE_SMBIOS_HYPER_V (1UL << 2U)
#define EVIDENCE_SMBIOS_VMWARE (1UL << 3U)
#define EVIDENCE_SMBIOS_VIRTUALBOX (1UL << 4U)
#define EVIDENCE_SMBIOS_XEN (1UL << 5U)
#define EVIDENCE_REGISTRY_KVM_QEMU (1UL << 6U)
#define EVIDENCE_REGISTRY_HYPER_V (1UL << 7U)
#define EVIDENCE_REGISTRY_VMWARE (1UL << 8U)
#define EVIDENCE_REGISTRY_VIRTUALBOX (1UL << 9U)
#define EVIDENCE_REGISTRY_XEN (1UL << 10U)
#define EVIDENCE_SERVICE_KVM_QEMU (1UL << 11U)
#define EVIDENCE_SERVICE_HYPER_V (1UL << 12U)
#define EVIDENCE_SERVICE_VMWARE (1UL << 13U)
#define EVIDENCE_SERVICE_VIRTUALBOX (1UL << 14U)
#define EVIDENCE_SERVICE_XEN (1UL << 15U)
#define EVIDENCE_PROCESS_KVM_QEMU (1UL << 16U)
#define EVIDENCE_PROCESS_HYPER_V (1UL << 17U)
#define EVIDENCE_PROCESS_VMWARE (1UL << 18U)
#define EVIDENCE_PROCESS_VIRTUALBOX (1UL << 19U)
#define EVIDENCE_PROCESS_XEN (1UL << 20U)

#define PROBE_ERROR_DEBUGGER (1UL << 0U)
#define PROBE_ERROR_CPUID (1UL << 1U)
#define PROBE_ERROR_SMBIOS (1UL << 2U)
#define PROBE_ERROR_REGISTRY (1UL << 3U)
#define PROBE_ERROR_SERVICES (1UL << 4U)
#define PROBE_ERROR_PROCESSES (1UL << 5U)
#define PROBE_ERROR_CPU (1UL << 6U)
#define PROBE_ERROR_MEMORY (1UL << 7U)
#define PROBE_ERROR_DISK (1UL << 8U)

typedef struct probe_result {
    uint8_t debugger_flags;
    uint8_t hypervisor_families;
    uint32_t evidence_flags;
    uint8_t cpu_bucket;
    uint8_t ram_bucket;
    uint8_t disk_bucket;
    uint32_t error_flags;
} probe_result;

void probe_collect(probe_result *result);
bool probe_encode(const probe_result *result,
                        uint8_t *output,
                        size_t output_capacity,
                        size_t *output_length);

#endif
