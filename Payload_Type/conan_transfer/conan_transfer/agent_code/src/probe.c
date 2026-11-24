#include "conan/probe.h"
#include "conan/protocol.h"

#include <windows.h>
#include <tlhelp32.h>
#include <winsvc.h>
#include <cpuid.h>

#include <string.h>
#include <wchar.h>

#define CONAN_SMBIOS_LIMIT (1024UL * 1024UL)
#define CONAN_FOURCC(a, b, c, d) ((DWORD)(uint8_t)(a) | ((DWORD)(uint8_t)(b) << 8U) | \
                                  ((DWORD)(uint8_t)(c) << 16U) | ((DWORD)(uint8_t)(d) << 24U))

typedef struct registry_indicator {
    const wchar_t *path;
    uint8_t family;
    uint32_t evidence;
} registry_indicator;

typedef struct named_indicator {
    const wchar_t *name;
    uint8_t family;
    uint32_t evidence;
} named_indicator;

static const registry_indicator REGISTRY_INDICATORS[] = {
    {L"SOFTWARE\\Red Hat\\VirtIO-Win", CONAN_FAMILY_KVM_QEMU, CONAN_EVIDENCE_REGISTRY_KVM_QEMU},
    {L"SYSTEM\\CurrentControlSet\\Services\\qemu-ga", CONAN_FAMILY_KVM_QEMU, CONAN_EVIDENCE_REGISTRY_KVM_QEMU},
    {L"SOFTWARE\\Microsoft\\Virtual Machine\\Guest\\Parameters", CONAN_FAMILY_HYPER_V, CONAN_EVIDENCE_REGISTRY_HYPER_V},
    {L"SOFTWARE\\VMware, Inc.\\VMware Tools", CONAN_FAMILY_VMWARE, CONAN_EVIDENCE_REGISTRY_VMWARE},
    {L"SOFTWARE\\Oracle\\VirtualBox Guest Additions", CONAN_FAMILY_VIRTUALBOX, CONAN_EVIDENCE_REGISTRY_VIRTUALBOX},
    {L"SOFTWARE\\Citrix\\XenTools", CONAN_FAMILY_XEN, CONAN_EVIDENCE_REGISTRY_XEN},
};

static const named_indicator SERVICE_INDICATORS[] = {
    {L"qemu-ga", CONAN_FAMILY_KVM_QEMU, CONAN_EVIDENCE_SERVICE_KVM_QEMU},
    {L"BalloonService", CONAN_FAMILY_KVM_QEMU, CONAN_EVIDENCE_SERVICE_KVM_QEMU},
    {L"vmicheartbeat", CONAN_FAMILY_HYPER_V, CONAN_EVIDENCE_SERVICE_HYPER_V},
    {L"vmickvpexchange", CONAN_FAMILY_HYPER_V, CONAN_EVIDENCE_SERVICE_HYPER_V},
    {L"VMTools", CONAN_FAMILY_VMWARE, CONAN_EVIDENCE_SERVICE_VMWARE},
    {L"VBoxService", CONAN_FAMILY_VIRTUALBOX, CONAN_EVIDENCE_SERVICE_VIRTUALBOX},
    {L"xenagent", CONAN_FAMILY_XEN, CONAN_EVIDENCE_SERVICE_XEN},
    {L"xensvc", CONAN_FAMILY_XEN, CONAN_EVIDENCE_SERVICE_XEN},
};

static const named_indicator PROCESS_INDICATORS[] = {
    {L"qemu-ga.exe", CONAN_FAMILY_KVM_QEMU, CONAN_EVIDENCE_PROCESS_KVM_QEMU},
    {L"vdservice.exe", CONAN_FAMILY_KVM_QEMU, CONAN_EVIDENCE_PROCESS_KVM_QEMU},
    {L"vdagent.exe", CONAN_FAMILY_KVM_QEMU, CONAN_EVIDENCE_PROCESS_KVM_QEMU},
    {L"vmtoolsd.exe", CONAN_FAMILY_VMWARE, CONAN_EVIDENCE_PROCESS_VMWARE},
    {L"VBoxService.exe", CONAN_FAMILY_VIRTUALBOX, CONAN_EVIDENCE_PROCESS_VIRTUALBOX},
    {L"VBoxTray.exe", CONAN_FAMILY_VIRTUALBOX, CONAN_EVIDENCE_PROCESS_VIRTUALBOX},
    {L"xenservice.exe", CONAN_FAMILY_XEN, CONAN_EVIDENCE_PROCESS_XEN},
};

static char ascii_lower(char value)
{
    if (value >= 'A' && value <= 'Z') {
        return (char)(value + ('a' - 'A'));
    }
    return value;
}

static bool bytes_contain_ascii(const uint8_t *data, size_t data_length, const char *needle)
{
    size_t needle_length = strlen(needle);
    size_t index;
    size_t offset;

    if (needle_length == 0U || needle_length > data_length) {
        return false;
    }
    for (index = 0U; index <= data_length - needle_length; ++index) {
        for (offset = 0U; offset < needle_length; ++offset) {
            if (ascii_lower((char)data[index + offset]) != ascii_lower(needle[offset])) {
                break;
            }
        }
        if (offset == needle_length) {
            return true;
        }
    }
    return false;
}

static void add_indicator(conan_probe_result *result, uint8_t family, uint32_t evidence)
{
    result->hypervisor_families |= family;
    result->evidence_flags |= evidence;
}

static void probe_debugger(conan_probe_result *result)
{
    BOOL parallel = FALSE;
    if (IsDebuggerPresent() != FALSE) {
        result->debugger_flags |= 0x01U;
    }
    if (CheckRemoteDebuggerPresent(GetCurrentProcess(), &parallel) == FALSE) {
        result->error_flags |= CONAN_PROBE_ERROR_DEBUGGER;
    } else if (parallel != FALSE) {
        result->debugger_flags |= 0x02U;
    }
}

static void classify_cpuid_vendor(conan_probe_result *result, const char vendor[13])
{
    const uint8_t *bytes = (const uint8_t *)vendor;
    if (bytes_contain_ascii(bytes, 12U, "kvm") || bytes_contain_ascii(bytes, 12U, "qemu")) {
        result->hypervisor_families |= CONAN_FAMILY_KVM_QEMU;
    } else if (bytes_contain_ascii(bytes, 12U, "microsoft hv")) {
        result->hypervisor_families |= CONAN_FAMILY_HYPER_V;
    } else if (bytes_contain_ascii(bytes, 12U, "vmware")) {
        result->hypervisor_families |= CONAN_FAMILY_VMWARE;
    } else if (bytes_contain_ascii(bytes, 12U, "vbox")) {
        result->hypervisor_families |= CONAN_FAMILY_VIRTUALBOX;
    } else if (bytes_contain_ascii(bytes, 12U, "xenvmm")) {
        result->hypervisor_families |= CONAN_FAMILY_XEN;
    }
}

static void probe_cpuid(conan_probe_result *result)
{
    unsigned int eax;
    unsigned int ebx;
    unsigned int ecx;
    unsigned int edx;
    char vendor[13];

    if (__get_cpuid(1U, &eax, &ebx, &ecx, &edx) == 0) {
        result->error_flags |= CONAN_PROBE_ERROR_CPUID;
        return;
    }
    if ((ecx & (1U << 31U)) == 0U) {
        return;
    }
    result->evidence_flags |= CONAN_EVIDENCE_CPUID_HYPERVISOR;
    if (__get_cpuid_max(0x40000000U, NULL) < 0x40000000U) {
        return;
    }
    __cpuid(0x40000000U, eax, ebx, ecx, edx);
    memcpy(vendor, &ebx, 4U);
    memcpy(vendor + 4U, &ecx, 4U);
    memcpy(vendor + 8U, &edx, 4U);
    vendor[12] = '\0';
    classify_cpuid_vendor(result, vendor);
}

static void probe_smbios(conan_probe_result *result)
{
    DWORD size = GetSystemFirmwareTable(CONAN_FOURCC('R', 'S', 'M', 'B'), 0U, NULL, 0U);
    uint8_t *data;
    DWORD written;

    if (size == 0U || size > CONAN_SMBIOS_LIMIT) {
        result->error_flags |= CONAN_PROBE_ERROR_SMBIOS;
        return;
    }
    data = (uint8_t *)HeapAlloc(GetProcessHeap(), 0U, size);
    if (data == NULL) {
        result->error_flags |= CONAN_PROBE_ERROR_SMBIOS;
        return;
    }
    written = GetSystemFirmwareTable(CONAN_FOURCC('R', 'S', 'M', 'B'), 0U, data, size);
    if (written != size) {
        result->error_flags |= CONAN_PROBE_ERROR_SMBIOS;
        HeapFree(GetProcessHeap(), 0U, data);
        return;
    }

    if (bytes_contain_ascii(data, size, "qemu") || bytes_contain_ascii(data, size, "kvm")) {
        add_indicator(result, CONAN_FAMILY_KVM_QEMU, CONAN_EVIDENCE_SMBIOS_KVM_QEMU);
    }
    if (bytes_contain_ascii(data, size, "microsoft corporation") &&
        bytes_contain_ascii(data, size, "virtual machine")) {
        add_indicator(result, CONAN_FAMILY_HYPER_V, CONAN_EVIDENCE_SMBIOS_HYPER_V);
    }
    if (bytes_contain_ascii(data, size, "vmware")) {
        add_indicator(result, CONAN_FAMILY_VMWARE, CONAN_EVIDENCE_SMBIOS_VMWARE);
    }
    if (bytes_contain_ascii(data, size, "virtualbox")) {
        add_indicator(result, CONAN_FAMILY_VIRTUALBOX, CONAN_EVIDENCE_SMBIOS_VIRTUALBOX);
    }
    if (bytes_contain_ascii(data, size, "xen")) {
        add_indicator(result, CONAN_FAMILY_XEN, CONAN_EVIDENCE_SMBIOS_XEN);
    }

    SecureZeroMemory(data, size);
    HeapFree(GetProcessHeap(), 0U, data);
}

static void probe_registry(conan_probe_result *result)
{
    size_t index;
    for (index = 0U; index < sizeof(REGISTRY_INDICATORS) / sizeof(REGISTRY_INDICATORS[0]); ++index) {
        HKEY key = NULL;
        LSTATUS status = RegOpenKeyExW(HKEY_LOCAL_MACHINE, REGISTRY_INDICATORS[index].path,
                                       0U, KEY_READ | KEY_WOW64_64KEY, &key);
        if (status == ERROR_SUCCESS) {
            add_indicator(result, REGISTRY_INDICATORS[index].family,
                          REGISTRY_INDICATORS[index].evidence);
            RegCloseKey(key);
        } else if (status != ERROR_FILE_NOT_FOUND && status != ERROR_PATH_NOT_FOUND) {
            result->error_flags |= CONAN_PROBE_ERROR_REGISTRY;
        }
    }
}

static void probe_services(conan_probe_result *result)
{
    SC_HANDLE manager = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
    size_t index;

    if (manager == NULL) {
        result->error_flags |= CONAN_PROBE_ERROR_SERVICES;
        return;
    }
    for (index = 0U; index < sizeof(SERVICE_INDICATORS) / sizeof(SERVICE_INDICATORS[0]); ++index) {
        SC_HANDLE service = OpenServiceW(manager, SERVICE_INDICATORS[index].name,
                                         SERVICE_QUERY_STATUS);
        if (service != NULL) {
            add_indicator(result, SERVICE_INDICATORS[index].family,
                          SERVICE_INDICATORS[index].evidence);
            CloseServiceHandle(service);
        } else if (GetLastError() != ERROR_SERVICE_DOES_NOT_EXIST) {
            result->error_flags |= CONAN_PROBE_ERROR_SERVICES;
        }
    }
    CloseServiceHandle(manager);
}

static void probe_processes(conan_probe_result *result)
{
    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0U);
    PROCESSENTRY32W entry;

    if (snapshot == INVALID_HANDLE_VALUE) {
        result->error_flags |= CONAN_PROBE_ERROR_PROCESSES;
        return;
    }
    ZeroMemory(&entry, sizeof(entry));
    entry.dwSize = sizeof(entry);
    if (Process32FirstW(snapshot, &entry) == FALSE) {
        result->error_flags |= CONAN_PROBE_ERROR_PROCESSES;
        CloseHandle(snapshot);
        return;
    }
    do {
        size_t index;
        for (index = 0U; index < sizeof(PROCESS_INDICATORS) / sizeof(PROCESS_INDICATORS[0]); ++index) {
            if (_wcsicmp(entry.szExeFile, PROCESS_INDICATORS[index].name) == 0) {
                add_indicator(result, PROCESS_INDICATORS[index].family,
                              PROCESS_INDICATORS[index].evidence);
            }
        }
    } while (Process32NextW(snapshot, &entry) != FALSE);
    if (GetLastError() != ERROR_NO_MORE_FILES) {
        result->error_flags |= CONAN_PROBE_ERROR_PROCESSES;
    }
    CloseHandle(snapshot);
}

static uint8_t cpu_bucket(DWORD count)
{
    if (count <= 1U) return 0U;
    if (count == 2U) return 1U;
    if (count <= 4U) return 2U;
    if (count <= 8U) return 3U;
    if (count <= 16U) return 4U;
    if (count <= 32U) return 5U;
    return 6U;
}

static uint8_t size_bucket(ULONGLONG gib, const ULONGLONG limits[5])
{
    uint8_t bucket;
    for (bucket = 0U; bucket < 5U; ++bucket) {
        if (gib < limits[bucket]) {
            return bucket;
        }
    }
    return 5U;
}

static void probe_resources(conan_probe_result *result)
{
    static const ULONGLONG RAM_LIMITS[5] = {2U, 4U, 8U, 16U, 32U};
    static const ULONGLONG DISK_LIMITS[5] = {20U, 40U, 80U, 160U, 320U};
    MEMORYSTATUSEX memory;
    ULARGE_INTEGER total_disk;
    wchar_t windows_directory[MAX_PATH];
    wchar_t root[4];
    DWORD cpu_count = GetActiveProcessorCount(ALL_PROCESSOR_GROUPS);

    if (cpu_count == 0U) {
        result->error_flags |= CONAN_PROBE_ERROR_CPU;
    } else {
        result->cpu_bucket = cpu_bucket(cpu_count);
    }

    ZeroMemory(&memory, sizeof(memory));
    memory.dwLength = sizeof(memory);
    if (GlobalMemoryStatusEx(&memory) == FALSE) {
        result->error_flags |= CONAN_PROBE_ERROR_MEMORY;
    } else {
        result->ram_bucket = size_bucket(memory.ullTotalPhys / (1024ULL * 1024ULL * 1024ULL),
                                         RAM_LIMITS);
    }

    if (GetWindowsDirectoryW(windows_directory, MAX_PATH) < 3U ||
        windows_directory[1] != L':' || windows_directory[2] != L'\\') {
        result->error_flags |= CONAN_PROBE_ERROR_DISK;
        return;
    }
    root[0] = windows_directory[0];
    root[1] = L':';
    root[2] = L'\\';
    root[3] = L'\0';
    if (GetDiskFreeSpaceExW(root, NULL, &total_disk, NULL) == FALSE) {
        result->error_flags |= CONAN_PROBE_ERROR_DISK;
    } else {
        result->disk_bucket = size_bucket(total_disk.QuadPart / (1024ULL * 1024ULL * 1024ULL),
                                          DISK_LIMITS);
    }
}

void conan_probe_collect(conan_probe_result *result)
{
    if (result == NULL) {
        return;
    }
    ZeroMemory(result, sizeof(*result));
    probe_debugger(result);
    probe_cpuid(result);
    probe_smbios(result);
    probe_registry(result);
    probe_services(result);
    probe_processes(result);
    probe_resources(result);
}

