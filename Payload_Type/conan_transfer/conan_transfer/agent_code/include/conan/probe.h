#ifndef CONAN_PROBE_H
#define CONAN_PROBE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define CONAN_FAMILY_KVM_QEMU 0x01U
#define CONAN_FAMILY_HYPER_V 0x02U
#define CONAN_FAMILY_VMWARE 0x04U
#define CONAN_FAMILY_VIRTUALBOX 0x08U
#define CONAN_FAMILY_XEN 0x10U

#define CONAN_EVIDENCE_CPUID_HYPERVISOR (1UL << 0U)
#define CONAN_EVIDENCE_SMBIOS_KVM_QEMU (1UL << 1U)
#define CONAN_EVIDENCE_SMBIOS_HYPER_V (1UL << 2U)
#define CONAN_EVIDENCE_SMBIOS_VMWARE (1UL << 3U)
#define CONAN_EVIDENCE_SMBIOS_VIRTUALBOX (1UL << 4U)
#define CONAN_EVIDENCE_SMBIOS_XEN (1UL << 5U)
#define CONAN_EVIDENCE_REGISTRY_KVM_QEMU (1UL << 6U)
#define CONAN_EVIDENCE_REGISTRY_HYPER_V (1UL << 7U)
#define CONAN_EVIDENCE_REGISTRY_VMWARE (1UL << 8U)
#define CONAN_EVIDENCE_REGISTRY_VIRTUALBOX (1UL << 9U)
#define CONAN_EVIDENCE_REGISTRY_XEN (1UL << 10U)
#define CONAN_EVIDENCE_SERVICE_KVM_QEMU (1UL << 11U)
#define CONAN_EVIDENCE_SERVICE_HYPER_V (1UL << 12U)
#define CONAN_EVIDENCE_SERVICE_VMWARE (1UL << 13U)
#define CONAN_EVIDENCE_SERVICE_VIRTUALBOX (1UL << 14U)
#define CONAN_EVIDENCE_SERVICE_XEN (1UL << 15U)
#define CONAN_EVIDENCE_PROCESS_KVM_QEMU (1UL << 16U)
#define CONAN_EVIDENCE_PROCESS_HYPER_V (1UL << 17U)
#define CONAN_EVIDENCE_PROCESS_VMWARE (1UL << 18U)
#define CONAN_EVIDENCE_PROCESS_VIRTUALBOX (1UL << 19U)
#define CONAN_EVIDENCE_PROCESS_XEN (1UL << 20U)

#define CONAN_PROBE_ERROR_DEBUGGER (1UL << 0U)
#define CONAN_PROBE_ERROR_CPUID (1UL << 1U)
#define CONAN_PROBE_ERROR_SMBIOS (1UL << 2U)
#define CONAN_PROBE_ERROR_REGISTRY (1UL << 3U)
#define CONAN_PROBE_ERROR_SERVICES (1UL << 4U)
#define CONAN_PROBE_ERROR_PROCESSES (1UL << 5U)
#define CONAN_PROBE_ERROR_CPU (1UL << 6U)
#define CONAN_PROBE_ERROR_MEMORY (1UL << 7U)
#define CONAN_PROBE_ERROR_DISK (1UL << 8U)

typedef struct conan_probe_result {
    uint8_t debugger_flags;
    uint8_t hypervisor_families;
    uint32_t evidence_flags;
    uint8_t cpu_bucket;
    uint8_t ram_bucket;
    uint8_t disk_bucket;
    uint32_t error_flags;
} conan_probe_result;

void conan_probe_collect(conan_probe_result *result);
bool conan_probe_encode(const conan_probe_result *result,
                        uint8_t *output,
                        size_t output_capacity,
                        size_t *output_length);

#endif
