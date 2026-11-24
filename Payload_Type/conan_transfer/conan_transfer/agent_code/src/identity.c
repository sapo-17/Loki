#include "conan/identity.h"

#include <winsock2.h>
#include <windows.h>
#include <iphlpapi.h>
#include <sddl.h>
#include <ws2tcpip.h>

#include <limits.h>
#include <string.h>
#include <wchar.h>

#define CONAN_ADAPTER_BUFFER_LIMIT (1024UL * 1024UL)

static bool wide_to_utf8(const wchar_t *input, char *output, size_t output_capacity)
{
    int required;

    if (input == NULL || output == NULL || output_capacity == 0U ||
        output_capacity > (size_t)INT_MAX) {
        return false;
    }
    required = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, input, -1,
                                   output, (int)output_capacity, NULL, NULL);
    return required > 0;
}

static bool collect_integrity(uint8_t *integrity_level)
{
    HANDLE token = NULL;
    uint8_t buffer[256];
    DWORD required = 0U;
    TOKEN_MANDATORY_LABEL *label;
    DWORD rid;
    bool success = false;

    if (integrity_level == NULL ||
        OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token) == FALSE) {
        return false;
    }
    if (GetTokenInformation(token, TokenIntegrityLevel, buffer, (DWORD)sizeof(buffer),
                            &required) == FALSE) {
        CloseHandle(token);
        return false;
    }
    label = (TOKEN_MANDATORY_LABEL *)buffer;
    if (IsValidSid(label->Label.Sid) == FALSE ||
        *GetSidSubAuthorityCount(label->Label.Sid) == 0U) {
        CloseHandle(token);
        return false;
    }
    rid = *GetSidSubAuthority(label->Label.Sid,
                              (DWORD)(*GetSidSubAuthorityCount(label->Label.Sid) - 1U));
    if (rid < SECURITY_MANDATORY_MEDIUM_RID) {
        *integrity_level = 1U;
    } else if (rid < SECURITY_MANDATORY_HIGH_RID) {
        *integrity_level = 2U;
    } else if (rid < SECURITY_MANDATORY_SYSTEM_RID) {
        *integrity_level = 3U;
    } else {
        *integrity_level = 4U;
    }
    success = true;
    CloseHandle(token);
    return success;
}

static void collect_ips(conan_identity *identity)
{
    ULONG flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST |
                  GAA_FLAG_SKIP_DNS_SERVER;
    ULONG size = 0U;
    IP_ADAPTER_ADDRESSES *adapters = NULL;
    IP_ADAPTER_ADDRESSES *adapter;
    WSADATA winsock;

    if (WSAStartup(MAKEWORD(2, 2), &winsock) != 0) {
        return;
    }
    if (GetAdaptersAddresses(AF_UNSPEC, flags, NULL, NULL, &size) !=
            ERROR_BUFFER_OVERFLOW ||
        size == 0U || size > CONAN_ADAPTER_BUFFER_LIMIT) {
        WSACleanup();
        return;
    }
    adapters = (IP_ADAPTER_ADDRESSES *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, size);
    if (adapters == NULL) {
        WSACleanup();
        return;
    }
    if (GetAdaptersAddresses(AF_UNSPEC, flags, NULL, adapters, &size) != NO_ERROR) {
        HeapFree(GetProcessHeap(), 0U, adapters);
        WSACleanup();
        return;
    }

    for (adapter = adapters;
         adapter != NULL && identity->ip_count < CONAN_MAX_IPS;
         adapter = adapter->Next) {
        IP_ADAPTER_UNICAST_ADDRESS *address;
        if (adapter->IfType == IF_TYPE_SOFTWARE_LOOPBACK ||
            adapter->OperStatus != IfOperStatusUp) {
            continue;
        }
        for (address = adapter->FirstUnicastAddress;
             address != NULL && identity->ip_count < CONAN_MAX_IPS;
             address = address->Next) {
            const void *source = NULL;
            INT family = address->Address.lpSockaddr->sa_family;
            if (family == AF_INET) {
                const SOCKADDR_IN *ipv4 = (const SOCKADDR_IN *)address->Address.lpSockaddr;
                if ((ntohl(ipv4->sin_addr.s_addr) >> 24U) == 127U) {
                    continue;
                }
                source = &ipv4->sin_addr;
            } else if (family == AF_INET6) {
                const SOCKADDR_IN6 *ipv6 = (const SOCKADDR_IN6 *)address->Address.lpSockaddr;
                if (IN6_IS_ADDR_LOOPBACK(&ipv6->sin6_addr)) {
                    continue;
                }
                source = &ipv6->sin6_addr;
            } else {
                continue;
            }
            if (InetNtopA(family, (PVOID)source,
                          identity->ips[identity->ip_count], CONAN_IP_TEXT) != NULL) {
                ++identity->ip_count;
            }
        }
    }

    HeapFree(GetProcessHeap(), 0U, adapters);
    WSACleanup();
}

bool conan_identity_collect(conan_identity *identity)
{
    wchar_t host[CONAN_IDENTITY_TEXT];
    wchar_t user[CONAN_IDENTITY_TEXT];
    wchar_t domain[CONAN_IDENTITY_TEXT];
    wchar_t process_path[MAX_PATH];
    wchar_t *process_name;
    DWORD host_length = CONAN_IDENTITY_TEXT;
    DWORD user_length = CONAN_IDENTITY_TEXT;
    DWORD domain_length = CONAN_IDENTITY_TEXT;
    DWORD process_length;
    OSVERSIONINFOW version;

    if (identity == NULL) {
        return false;
    }
    ZeroMemory(identity, sizeof(*identity));
    ZeroMemory(&version, sizeof(version));
    version.dwOSVersionInfoSize = sizeof(version);

    if (GetComputerNameExW(ComputerNameDnsHostname, host, &host_length) == FALSE ||
        GetUserNameW(user, &user_length) == FALSE ||
        GetVersionExW(&version) == FALSE ||
        !collect_integrity(&identity->integrity_level)) {
        return false;
    }
    if (GetComputerNameExW(ComputerNameDnsDomain, domain, &domain_length) == FALSE) {
        domain[0] = L'\0';
    }
    process_length = GetModuleFileNameW(NULL, process_path, MAX_PATH);
    if (process_length == 0U || process_length >= MAX_PATH) {
        return false;
    }
    process_name = wcsrchr(process_path, L'\\');
    process_name = process_name == NULL ? process_path : process_name + 1;

    if (!wide_to_utf8(host, identity->host, sizeof(identity->host)) ||
        !wide_to_utf8(user, identity->user, sizeof(identity->user)) ||
        !wide_to_utf8(domain, identity->domain, sizeof(identity->domain)) ||
        !wide_to_utf8(process_name, identity->process_name, sizeof(identity->process_name))) {
        return false;
    }

    identity->pid = GetCurrentProcessId();
    identity->os_build = version.dwBuildNumber;
    collect_ips(identity);
    return true;
}
