#include "InspectorCore.h"

#include <Psapi.h>
#include <Shlwapi.h>
#include <TlHelp32.h>
#include <bcrypt.h>
#include <winternl.h>
#include <winsvc.h>
#include <wintrust.h>
#include <Softpub.h>

#include <algorithm>
#include <array>
#include <condition_variable>
#include <cstdint>
#include <cstdio>
#include <fstream>
#include <iomanip>
#include <map>
#include <mutex>
#include <set>
#include <sstream>
#include <thread>
#include <unordered_map>
#include <unordered_set>

#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "psapi.lib")
#pragma comment(lib, "shlwapi.lib")
#pragma comment(lib, "wintrust.lib")

namespace aegisci {

namespace {

struct HandleCloser {
    void operator()(HANDLE handle) const noexcept {
        if (handle != nullptr && handle != INVALID_HANDLE_VALUE) {
            CloseHandle(handle);
        }
    }
};

using UniqueHandle = std::unique_ptr<void, HandleCloser>;

struct ScHandleCloser {
    void operator()(SC_HANDLE handle) const noexcept {
        if (handle != nullptr) {
            CloseServiceHandle(handle);
        }
    }
};

using UniqueScHandle = std::unique_ptr<std::remove_pointer_t<SC_HANDLE>, ScHandleCloser>;

using NtQuerySystemInformationFn = NTSTATUS(NTAPI*)(
    SYSTEM_INFORMATION_CLASS,
    PVOID,
    ULONG,
    PULONG);

using NtDuplicateObjectFn = NTSTATUS(NTAPI*)(
    HANDLE,
    HANDLE,
    HANDLE,
    PHANDLE,
    ACCESS_MASK,
    ULONG,
    ULONG);

using NtQueryObjectFn = NTSTATUS(NTAPI*)(
    HANDLE,
    OBJECT_INFORMATION_CLASS,
    PVOID,
    ULONG,
    PULONG);

using NtOpenDirectoryObjectFn = NTSTATUS(NTAPI*)(
    PHANDLE,
    ACCESS_MASK,
    POBJECT_ATTRIBUTES);

using NtQueryDirectoryObjectFn = NTSTATUS(NTAPI*)(
    HANDLE,
    PVOID,
    ULONG,
    BOOLEAN,
    BOOLEAN,
    PULONG,
    PULONG);

struct OBJECT_DIRECTORY_INFORMATION_WIRE {
    UNICODE_STRING Name;
    UNICODE_STRING TypeName;
};

struct SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX_LOCAL {
    PVOID Object;
    ULONG_PTR UniqueProcessId;
    ULONG_PTR HandleValue;
    ULONG GrantedAccess;
    USHORT CreatorBackTraceIndex;
    USHORT ObjectTypeIndex;
    ULONG HandleAttributes;
    ULONG Reserved;
};

struct SYSTEM_HANDLE_INFORMATION_EX_LOCAL {
    ULONG_PTR NumberOfHandles;
    ULONG_PTR Reserved;
    SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX_LOCAL Handles[1];
};

struct OBJECT_NAME_INFORMATION_LOCAL {
    UNICODE_STRING Name;
    WCHAR Buffer[1];
};

struct OBJECT_TYPE_INFORMATION_LOCAL {
    UNICODE_STRING TypeName;
    WCHAR Buffer[1];
};

struct NamespaceEntry {
    std::wstring name;
    std::wstring type_name;
};

struct TrackedHandle {
    DWORD pid{};
    ULONG_PTR handle_value{};
    std::uint64_t object_ptr{};
    std::wstring device_path;
    ULONG granted_access{};
};

struct ProcessMemoryState {
    std::uint64_t private_executable_bytes{};
    std::uint64_t mapped_section_bytes{};
};

constexpr ACCESS_MASK kDirectoryQueryAccess = 0x0001;
constexpr OBJECT_INFORMATION_CLASS kObjectNameInformationClass =
    static_cast<OBJECT_INFORMATION_CLASS>(1);
constexpr NTSTATUS kStatusInfoLengthMismatch = static_cast<NTSTATUS>(0xC0000004L);

std::wstring ToLower(std::wstring value) {
    std::transform(value.begin(), value.end(), value.begin(), [](wchar_t c) {
        return static_cast<wchar_t>(towlower(c));
    });
    return value;
}

std::wstring TrimNulls(const wchar_t* value) {
    return value == nullptr ? std::wstring() : std::wstring(value, value + wcslen(value));
}

bool IsExecutableProtection(DWORD protect) {
    const DWORD base = protect & 0xff;
    return base == PAGE_EXECUTE ||
        base == PAGE_EXECUTE_READ ||
        base == PAGE_EXECUTE_READWRITE ||
        base == PAGE_EXECUTE_WRITECOPY;
}

bool IsReadableProtection(DWORD protect) {
    const DWORD base = protect & 0xff;
    return base == PAGE_READONLY ||
        base == PAGE_READWRITE ||
        base == PAGE_WRITECOPY ||
        base == PAGE_EXECUTE_READ ||
        base == PAGE_EXECUTE_READWRITE ||
        base == PAGE_EXECUTE_WRITECOPY;
}

std::wstring EscapeJson(const std::wstring& value) {
    std::wstring escaped;
    escaped.reserve(value.size() + 16);
    for (const auto ch : value) {
        switch (ch) {
        case L'\\': escaped += L"\\\\"; break;
        case L'"': escaped += L"\\\""; break;
        case L'\r': escaped += L"\\r"; break;
        case L'\n': escaped += L"\\n"; break;
        case L'\t': escaped += L"\\t"; break;
        default: escaped.push_back(ch); break;
        }
    }
    return escaped;
}

std::wstring PreviewToHex(const std::vector<std::uint8_t>& bytes) {
    if (bytes.empty()) {
        return L"";
    }

    std::wstringstream stream;
    for (std::size_t index = 0; index < bytes.size(); ++index) {
        if (index > 0) {
            stream << L' ';
        }
        stream << std::hex << std::uppercase << std::setw(2) << std::setfill(L'0')
            << static_cast<unsigned int>(bytes[index]);
    }
    return stream.str();
}

std::wstring ExpandDriverPath(std::wstring path) {
    if (path.empty()) {
        return path;
    }

    if (path.size() >= 2 && path.front() == L'"' && path.back() == L'"') {
        path = path.substr(1, path.size() - 2);
    }

    if (path.starts_with(L"\\SystemRoot")) {
        wchar_t windows_dir[MAX_PATH]{};
        GetWindowsDirectoryW(windows_dir, MAX_PATH);
        path = std::wstring(windows_dir) + path.substr(std::wstring(L"\\SystemRoot").size());
    }
    else if (path.find(L'%') != std::wstring::npos) {
        std::wstring expanded(MAX_PATH * 4, L'\0');
        const auto copied = ExpandEnvironmentStringsW(
            path.c_str(),
            expanded.data(),
            static_cast<DWORD>(expanded.size()));
        if (copied > 0 && copied <= expanded.size()) {
            expanded.resize(copied - 1);
            path = expanded;
        }
    }

    return path;
}

std::wstring FileNameOnly(const std::wstring& path) {
    const auto slash = path.find_last_of(L"\\/");
    return slash == std::wstring::npos ? path : path.substr(slash + 1);
}

std::wstring ProcessNameFromPid(DWORD pid) {
    const HANDLE process_raw = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (process_raw == nullptr) {
        return {};
    }

    UniqueHandle process(process_raw);
    std::wstring path(MAX_PATH * 4, L'\0');
    DWORD size = static_cast<DWORD>(path.size());
    if (!QueryFullProcessImageNameW(process.get(), 0, path.data(), &size)) {
        return {};
    }

    path.resize(size);
    return FileNameOnly(path);
}

std::wstring ProcessPathFromPid(DWORD pid) {
    const HANDLE process_raw = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (process_raw == nullptr) {
        return {};
    }

    UniqueHandle process(process_raw);
    std::wstring path(MAX_PATH * 4, L'\0');
    DWORD size = static_cast<DWORD>(path.size());
    if (!QueryFullProcessImageNameW(process.get(), 0, path.data(), &size)) {
        return {};
    }

    path.resize(size);
    return path;
}

std::wstring ServiceStartTypeToString(DWORD value) {
    switch (value) {
    case SERVICE_BOOT_START: return L"Boot";
    case SERVICE_SYSTEM_START: return L"System";
    case SERVICE_AUTO_START: return L"Auto";
    case SERVICE_DEMAND_START: return L"Demand";
    case SERVICE_DISABLED: return L"Disabled";
    default: return L"Unknown";
    }
}

std::wstring ServiceTypeToString(DWORD value) {
    switch (value) {
    case SERVICE_KERNEL_DRIVER: return L"Kernel Driver";
    case SERVICE_FILE_SYSTEM_DRIVER: return L"File System Driver";
    default: return L"Other";
    }
}

std::wstring ComputeFileSha256(const std::wstring& path) {
    const HANDLE file_raw = CreateFileW(
        path.c_str(),
        GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        nullptr);
    if (file_raw == INVALID_HANDLE_VALUE) {
        return {};
    }

    UniqueHandle file(file_raw);
    BCRYPT_ALG_HANDLE algorithm = nullptr;
    BCRYPT_HASH_HANDLE hash = nullptr;
    PUCHAR hash_object = nullptr;
    PUCHAR hash_value = nullptr;
    DWORD object_length = 0;
    DWORD hash_length = 0;
    ULONG bytes = 0;
    std::wstring result;
    std::array<std::uint8_t, 4096> buffer{};

    if (BCryptOpenAlgorithmProvider(&algorithm, BCRYPT_SHA256_ALGORITHM, nullptr, 0) < 0) {
        goto Cleanup;
    }

    if (BCryptGetProperty(
        algorithm,
        BCRYPT_OBJECT_LENGTH,
        reinterpret_cast<PUCHAR>(&object_length),
        sizeof(object_length),
        &bytes,
        0) < 0) {
        goto Cleanup;
    }

    if (BCryptGetProperty(
        algorithm,
        BCRYPT_HASH_LENGTH,
        reinterpret_cast<PUCHAR>(&hash_length),
        sizeof(hash_length),
        &bytes,
        0) < 0) {
        goto Cleanup;
    }

    hash_object = static_cast<PUCHAR>(HeapAlloc(GetProcessHeap(), 0, object_length));
    hash_value = static_cast<PUCHAR>(HeapAlloc(GetProcessHeap(), 0, hash_length));
    if (hash_object == nullptr || hash_value == nullptr) {
        goto Cleanup;
    }

    if (BCryptCreateHash(algorithm, &hash, hash_object, object_length, nullptr, 0, 0) < 0) {
        goto Cleanup;
    }

    while (true) {
        DWORD read = 0;
        if (!ReadFile(file.get(), buffer.data(), static_cast<DWORD>(buffer.size()), &read, nullptr)) {
            goto Cleanup;
        }
        if (read == 0) {
            break;
        }

        if (BCryptHashData(hash, buffer.data(), read, 0) < 0) {
            goto Cleanup;
        }
    }

    if (BCryptFinishHash(hash, hash_value, hash_length, 0) < 0) {
        goto Cleanup;
    }

    {
        std::wstringstream stream;
        for (DWORD index = 0; index < hash_length; ++index) {
            stream << std::hex << std::uppercase << std::setw(2) << std::setfill(L'0')
                << static_cast<unsigned int>(hash_value[index]);
        }
        result = stream.str();
    }

Cleanup:
    if (hash != nullptr) {
        BCryptDestroyHash(hash);
    }
    if (algorithm != nullptr) {
        BCryptCloseAlgorithmProvider(algorithm, 0);
    }
    if (hash_object != nullptr) {
        HeapFree(GetProcessHeap(), 0, hash_object);
    }
    if (hash_value != nullptr) {
        HeapFree(GetProcessHeap(), 0, hash_value);
    }

    return result;
}

std::wstring QuerySignatureStatus(const std::wstring& path) {
    if (path.empty() || !std::filesystem::exists(path)) {
        return L"Missing";
    }

    WINTRUST_FILE_INFO file_info{};
    file_info.cbStruct = sizeof(file_info);
    file_info.pcwszFilePath = path.c_str();

    WINTRUST_DATA trust_data{};
    trust_data.cbStruct = sizeof(trust_data);
    trust_data.dwUIChoice = WTD_UI_NONE;
    trust_data.fdwRevocationChecks = WTD_REVOKE_NONE;
    trust_data.dwUnionChoice = WTD_CHOICE_FILE;
    trust_data.pFile = &file_info;
    trust_data.dwStateAction = WTD_STATEACTION_VERIFY;
    trust_data.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE;

    GUID action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    const auto status = WinVerifyTrust(nullptr, &action, &trust_data);

    trust_data.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust(nullptr, &action, &trust_data);

    switch (status) {
    case ERROR_SUCCESS: return L"Signed";
    case TRUST_E_NOSIGNATURE: return L"Unsigned";
    default: return L"VerifyFailed";
    }
}

std::vector<DriverRecord> EnumerateKernelDriverServices(
    std::unordered_map<std::wstring, std::wstring>* hash_cache,
    std::unordered_map<std::wstring, std::wstring>* signature_cache) {
    std::vector<DriverRecord> drivers;

    UniqueScHandle scm(OpenSCManagerW(nullptr, nullptr, SC_MANAGER_ENUMERATE_SERVICE));
    if (!scm) {
        return drivers;
    }

    DWORD bytes_needed = 0;
    DWORD service_count = 0;
    DWORD resume_handle = 0;
    EnumServicesStatusExW(
        scm.get(),
        SC_ENUM_PROCESS_INFO,
        SERVICE_DRIVER,
        SERVICE_STATE_ALL,
        nullptr,
        0,
        &bytes_needed,
        &service_count,
        &resume_handle,
        nullptr);

    std::vector<std::uint8_t> buffer(bytes_needed + 4096);
    if (!EnumServicesStatusExW(
        scm.get(),
        SC_ENUM_PROCESS_INFO,
        SERVICE_DRIVER,
        SERVICE_STATE_ALL,
        buffer.data(),
        static_cast<DWORD>(buffer.size()),
        &bytes_needed,
        &service_count,
        &resume_handle,
        nullptr)) {
        return drivers;
    }

    const auto* services = reinterpret_cast<const ENUM_SERVICE_STATUS_PROCESSW*>(buffer.data());
    drivers.reserve(service_count);

    for (DWORD index = 0; index < service_count; ++index) {
        UniqueScHandle service(OpenServiceW(
            scm.get(),
            services[index].lpServiceName,
            SERVICE_QUERY_CONFIG));
        if (!service) {
            continue;
        }

        DWORD config_bytes = 0;
        QueryServiceConfigW(service.get(), nullptr, 0, &config_bytes);
        std::vector<std::uint8_t> config_buffer(config_bytes + 256);
        auto* config = reinterpret_cast<QUERY_SERVICE_CONFIGW*>(config_buffer.data());
        if (!QueryServiceConfigW(
            service.get(),
            config,
            static_cast<DWORD>(config_buffer.size()),
            &config_bytes)) {
            continue;
        }

        DriverRecord record{};
        record.driver_name = services[index].lpServiceName;
        record.service_name = services[index].lpServiceName;
        record.display_name = services[index].lpDisplayName;
        record.image_path = ExpandDriverPath(config->lpBinaryPathName != nullptr ? config->lpBinaryPathName : L"");
        record.start_type = ServiceStartTypeToString(config->dwStartType);
        record.service_type = ServiceTypeToString(config->dwServiceType);
        record.last_seen = std::chrono::system_clock::now();

        if (hash_cache != nullptr) {
            const auto cache_it = hash_cache->find(ToLower(record.image_path));
            if (cache_it != hash_cache->end()) {
                record.sha256 = cache_it->second;
            }
            else if (!record.image_path.empty()) {
                record.sha256 = ComputeFileSha256(record.image_path);
                (*hash_cache)[ToLower(record.image_path)] = record.sha256;
            }
        }

        if (signature_cache != nullptr) {
            const auto cache_it = signature_cache->find(ToLower(record.image_path));
            if (cache_it != signature_cache->end()) {
                record.signature_status = cache_it->second;
            }
            else if (!record.image_path.empty()) {
                record.signature_status = QuerySignatureStatus(record.image_path);
                (*signature_cache)[ToLower(record.image_path)] = record.signature_status;
            }
        }

        drivers.push_back(std::move(record));
    }

    std::sort(drivers.begin(), drivers.end(), [](const DriverRecord& left, const DriverRecord& right) {
        return left.driver_name < right.driver_name;
    });

    return drivers;
}

void MergeLoadedDrivers(std::vector<DriverRecord>& drivers) {
    std::array<void*, 2048> modules{};
    DWORD bytes_needed = 0;
    if (!EnumDeviceDrivers(modules.data(), static_cast<DWORD>(modules.size() * sizeof(void*)), &bytes_needed)) {
        return;
    }

    const auto count = std::min<std::size_t>(modules.size(), bytes_needed / sizeof(void*));
    std::unordered_map<std::wstring, std::wstring> loaded_paths;
    for (std::size_t index = 0; index < count; ++index) {
        wchar_t path[MAX_PATH * 4]{};
        if (!GetDeviceDriverFileNameW(modules[index], path, ARRAYSIZE(path))) {
            continue;
        }

        const auto file_name = ToLower(FileNameOnly(path));
        if (!file_name.empty()) {
            loaded_paths[file_name] = path;
        }
    }

    for (auto& driver : drivers) {
        const auto file_name = ToLower(FileNameOnly(driver.image_path));
        const auto it = loaded_paths.find(file_name);
        if (it != loaded_paths.end()) {
            driver.loaded = true;
            driver.loaded_image_path = it->second;
        }
    }
}

std::vector<DeviceRecord> EnumerateDosDevices() {
    std::vector<DeviceRecord> devices;

    DWORD size = 64 * 1024;
    std::vector<wchar_t> buffer(size);
    DWORD copied = QueryDosDeviceW(nullptr, buffer.data(), size);
    while (copied == 0 && GetLastError() == ERROR_INSUFFICIENT_BUFFER) {
        size *= 2;
        buffer.assign(size, L'\0');
        copied = QueryDosDeviceW(nullptr, buffer.data(), size);
    }

    if (copied == 0) {
        return devices;
    }

    for (const wchar_t* current = buffer.data(); *current != L'\0'; current += wcslen(current) + 1) {
        std::wstring target(MAX_PATH * 4, L'\0');
        const DWORD target_copied = QueryDosDeviceW(current, target.data(), static_cast<DWORD>(target.size()));
        if (target_copied == 0) {
            continue;
        }

        const auto first_target_end = target.find(L'\0');
        if (first_target_end != std::wstring::npos) {
            target.resize(first_target_end);
        }
        else {
            target.resize(target_copied);
        }

        DeviceRecord record{};
        record.link_name = std::wstring(L"\\GLOBAL??\\") + current;
        record.dos_path = std::wstring(L"\\\\.\\") + current;
        record.nt_path = target;
        record.active = true;
        record.last_seen = std::chrono::system_clock::now();
        devices.push_back(std::move(record));
    }

    return devices;
}

std::vector<NamespaceEntry> EnumerateDirectoryEntries(const std::wstring& directory_path) {
    std::vector<NamespaceEntry> entries;

    const auto ntdll = GetModuleHandleW(L"ntdll.dll");
    if (ntdll == nullptr) {
        return entries;
    }

    const auto nt_open_directory = reinterpret_cast<NtOpenDirectoryObjectFn>(
        GetProcAddress(ntdll, "NtOpenDirectoryObject"));
    const auto nt_query_directory = reinterpret_cast<NtQueryDirectoryObjectFn>(
        GetProcAddress(ntdll, "NtQueryDirectoryObject"));
    if (nt_open_directory == nullptr || nt_query_directory == nullptr) {
        return entries;
    }

    UNICODE_STRING name{};
    name.Buffer = const_cast<PWSTR>(directory_path.c_str());
    name.Length = static_cast<USHORT>(directory_path.size() * sizeof(wchar_t));
    name.MaximumLength = name.Length;

    OBJECT_ATTRIBUTES attributes{};
    InitializeObjectAttributes(&attributes, &name, OBJ_CASE_INSENSITIVE, nullptr, nullptr);

    HANDLE directory_raw = nullptr;
    if (nt_open_directory(&directory_raw, kDirectoryQueryAccess, &attributes) < 0) {
        return entries;
    }

    UniqueHandle directory(directory_raw);
    ULONG context = 0;
    std::vector<std::uint8_t> buffer(64 * 1024);

    while (true) {
        ULONG returned = 0;
        const auto status = nt_query_directory(
            directory.get(),
            buffer.data(),
            static_cast<ULONG>(buffer.size()),
            TRUE,
            FALSE,
            &context,
            &returned);
        if (status < 0) {
            break;
        }

        const auto* info = reinterpret_cast<const OBJECT_DIRECTORY_INFORMATION_WIRE*>(buffer.data());
        if (info->Name.Buffer == nullptr || info->TypeName.Buffer == nullptr) {
            continue;
        }

        entries.push_back(NamespaceEntry{
            std::wstring(info->Name.Buffer, info->Name.Length / sizeof(wchar_t)),
            std::wstring(info->TypeName.Buffer, info->TypeName.Length / sizeof(wchar_t)),
        });
    }

    return entries;
}

void AddRawDeviceEntries(std::vector<DeviceRecord>& devices) {
    std::unordered_set<std::wstring> known;
    for (const auto& device : devices) {
        known.insert(ToLower(device.nt_path));
    }

    for (const auto& entry : EnumerateDirectoryEntries(L"\\Device")) {
        if (ToLower(entry.type_name) != L"device") {
            continue;
        }

        DeviceRecord record{};
        record.nt_path = L"\\Device\\" + entry.name;
        record.active = true;
        record.last_seen = std::chrono::system_clock::now();
        if (known.insert(ToLower(record.nt_path)).second) {
            devices.push_back(std::move(record));
        }
    }
}

void HeuristicallyMapDevices(
    std::vector<DeviceRecord>& devices,
    const std::vector<DriverRecord>& drivers,
    const std::unordered_set<std::wstring>& watched_paths) {
    for (auto& device : devices) {
        const auto joined = ToLower(device.nt_path + L" " + device.dos_path + L" " + device.link_name);
        for (const auto& driver : drivers) {
            const auto service_key = ToLower(driver.service_name);
            const auto file_key = ToLower(FileNameOnly(driver.image_path));
            const auto stem_key = ToLower(PathFindFileNameW(driver.image_path.c_str()));
            if ((!service_key.empty() && joined.find(service_key) != std::wstring::npos) ||
                (!file_key.empty() && joined.find(file_key) != std::wstring::npos) ||
                (!stem_key.empty() && joined.find(stem_key) != std::wstring::npos)) {
                if (device.driver_name.empty()) {
                    device.driver_name = driver.driver_name;
                }
                if (device.service_name.empty()) {
                    device.service_name = driver.service_name;
                }
                if (device.file_path.empty()) {
                    device.file_path = driver.image_path;
                }
            }
        }

        const auto key = ToLower(device.nt_path.empty() ? device.dos_path : device.nt_path);
        device.watched = watched_paths.count(key) > 0;
    }

    std::sort(devices.begin(), devices.end(), [](const DeviceRecord& left, const DeviceRecord& right) {
        return (left.dos_path.empty() ? left.nt_path : left.dos_path) <
            (right.dos_path.empty() ? right.nt_path : right.dos_path);
    });
}

std::optional<CommunicationEvent> BuildKernelEvent(const AEGISCI_KERNEL_EVENT& kernel_event) {
    CommunicationEvent event{};
    event.timestamp = std::chrono::system_clock::time_point(
        std::chrono::duration_cast<std::chrono::system_clock::duration>(
            std::chrono::nanoseconds(kernel_event.Timestamp.QuadPart * 100)));
    event.source = EventSource::KernelMonitor;
    event.driver_name = TrimNulls(kernel_event.DriverName);
    event.service_name = TrimNulls(kernel_event.ServiceName);
    event.device_path = TrimNulls(kernel_event.DevicePath);
    event.process_name = TrimNulls(kernel_event.ProcessName);
    event.pid = kernel_event.ProcessId;
    event.thread_id = kernel_event.ThreadId;
    event.status = kernel_event.Status;
    event.ioctl_code = kernel_event.IoControlCode;
    event.desired_access = kernel_event.DesiredAccess;
    event.input_size = kernel_event.InputLength;
    event.output_size = kernel_event.OutputLength;
    event.correlation_id = kernel_event.CorrelationId;
    event.preview.assign(
        kernel_event.Preview,
        kernel_event.Preview + std::min<ULONG>(kernel_event.PreviewLength, AEGISCI_MAX_PREVIEW_BYTES));

    switch (kernel_event.Type) {
    case AegisCiEventWatchAttached:
        event.kind = EventKind::WatchAttached;
        event.summary = L"Monitor attached to device";
        break;
    case AegisCiEventWatchDetached:
        event.kind = EventKind::WatchDetached;
        event.summary = L"Monitor detached from device";
        break;
    case AegisCiEventDriverImageLoad:
        event.kind = EventKind::DriverLoaded;
        event.summary = L"Driver image load observed";
        break;
    case AegisCiEventProcessCreate:
        event.kind = EventKind::ProcessCreated;
        event.summary = L"Process created";
        break;
    case AegisCiEventProcessExit:
        event.kind = EventKind::ProcessExited;
        event.summary = L"Process exited";
        break;
    case AegisCiEventThreadCreate:
        event.kind = EventKind::ThreadCreated;
        event.summary = L"Thread created";
        break;
    case AegisCiEventRegistryServiceChange:
        event.kind = EventKind::RegistryObserved;
        event.summary = L"Registry activity related to driver services";
        break;
    case AegisCiEventIrpCreate:
        event.kind = EventKind::DeviceOpen;
        event.summary = L"Device handle opened";
        break;
    case AegisCiEventIrpClose:
        event.kind = EventKind::DeviceClose;
        event.summary = L"Device handle closed";
        break;
    case AegisCiEventIrpDeviceControl:
        event.kind = EventKind::Ioctl;
        event.summary = L"DeviceIoControl observed";
        break;
    case AegisCiEventIrpRead:
        event.kind = EventKind::Read;
        event.summary = L"ReadFile observed";
        break;
    case AegisCiEventIrpWrite:
        event.kind = EventKind::Write;
        event.summary = L"WriteFile observed";
        break;
    case AegisCiEventProcessHandleAccess:
        event.kind = EventKind::HandleOpened;
        event.summary = L"Process/thread handle access observed";
        break;
    default:
        event.kind = EventKind::RawKernel;
        event.summary = L"Kernel monitor event";
        break;
    }

    event.detail = TrimNulls(kernel_event.Detail);
    if (event.process_name.empty() && event.pid != 0) {
        event.process_name = ProcessNameFromPid(event.pid);
    }
    return event;
}

struct HandleKey {
    DWORD pid{};
    ULONG_PTR value{};

    bool operator<(const HandleKey& other) const noexcept {
        return std::tie(pid, value) < std::tie(other.pid, other.value);
    }
};

std::wstring QueryObjectTypeName(HANDLE handle, NtQueryObjectFn nt_query_object) {
    ULONG bytes_needed = 0;
    nt_query_object(handle, ObjectTypeInformation, nullptr, 0, &bytes_needed);
    if (bytes_needed == 0) {
        return {};
    }

    std::vector<std::uint8_t> buffer(bytes_needed + 256);
    if (nt_query_object(
        handle,
        ObjectTypeInformation,
        buffer.data(),
        static_cast<ULONG>(buffer.size()),
        &bytes_needed) < 0) {
        return {};
    }

    const auto* info = reinterpret_cast<const OBJECT_TYPE_INFORMATION_LOCAL*>(buffer.data());
    if (info->TypeName.Buffer == nullptr) {
        return {};
    }

    return std::wstring(info->TypeName.Buffer, info->TypeName.Length / sizeof(wchar_t));
}

std::wstring QueryObjectName(HANDLE handle, NtQueryObjectFn nt_query_object) {
    ULONG bytes_needed = 0;
    nt_query_object(handle, kObjectNameInformationClass, nullptr, 0, &bytes_needed);
    if (bytes_needed == 0) {
        return {};
    }

    std::vector<std::uint8_t> buffer(bytes_needed + 512);
    if (nt_query_object(
        handle,
        kObjectNameInformationClass,
        buffer.data(),
        static_cast<ULONG>(buffer.size()),
        &bytes_needed) < 0) {
        return {};
    }

    const auto* info = reinterpret_cast<const OBJECT_NAME_INFORMATION_LOCAL*>(buffer.data());
    if (info->Name.Buffer == nullptr) {
        return {};
    }

    return std::wstring(info->Name.Buffer, info->Name.Length / sizeof(wchar_t));
}

bool DevicePathMatches(const std::wstring& name, const DeviceRecord& device) {
    const auto lower_name = ToLower(name);
    if (!device.nt_path.empty() && lower_name == ToLower(device.nt_path)) {
        return true;
    }
    if (!device.dos_path.empty() && lower_name == ToLower(device.dos_path)) {
        return true;
    }
    if (!device.link_name.empty() && lower_name == ToLower(device.link_name)) {
        return true;
    }
    return false;
}

std::map<HandleKey, TrackedHandle> EnumerateTrackedHandles(
    const std::vector<DeviceRecord>& devices) {
    std::map<HandleKey, TrackedHandle> handles;
    const auto ntdll = GetModuleHandleW(L"ntdll.dll");
    if (ntdll == nullptr) {
        return handles;
    }

    const auto nt_query_system_information = reinterpret_cast<NtQuerySystemInformationFn>(
        GetProcAddress(ntdll, "NtQuerySystemInformation"));
    const auto nt_duplicate_object = reinterpret_cast<NtDuplicateObjectFn>(
        GetProcAddress(ntdll, "NtDuplicateObject"));
    const auto nt_query_object = reinterpret_cast<NtQueryObjectFn>(
        GetProcAddress(ntdll, "NtQueryObject"));
    if (nt_query_system_information == nullptr ||
        nt_duplicate_object == nullptr ||
        nt_query_object == nullptr) {
        return handles;
    }

    ULONG buffer_size = 1 << 20;
    std::vector<std::uint8_t> buffer(buffer_size);
    ULONG returned = 0;
    NTSTATUS status = kStatusInfoLengthMismatch;
    while (status == kStatusInfoLengthMismatch) {
        status = nt_query_system_information(
            static_cast<SYSTEM_INFORMATION_CLASS>(64),
            buffer.data(),
            buffer_size,
            &returned);
        if (status == kStatusInfoLengthMismatch) {
            buffer_size *= 2;
            buffer.resize(buffer_size);
        }
    }

    if (status < 0) {
        return handles;
    }

    const auto* info = reinterpret_cast<const SYSTEM_HANDLE_INFORMATION_EX_LOCAL*>(buffer.data());
    std::unordered_map<USHORT, std::wstring> type_cache;

    for (ULONG_PTR index = 0; index < info->NumberOfHandles; ++index) {
        const auto& entry = info->Handles[index];
        if (entry.UniqueProcessId == 0 || entry.UniqueProcessId == 4) {
            continue;
        }

        const HANDLE process_raw = OpenProcess(
            PROCESS_DUP_HANDLE | PROCESS_QUERY_LIMITED_INFORMATION,
            FALSE,
            static_cast<DWORD>(entry.UniqueProcessId));
        if (process_raw == nullptr) {
            continue;
        }

        UniqueHandle process(process_raw);
        HANDLE duplicate = nullptr;
        if (nt_duplicate_object(
            process.get(),
            reinterpret_cast<HANDLE>(entry.HandleValue),
            GetCurrentProcess(),
            &duplicate,
            0,
            0,
            DUPLICATE_SAME_ACCESS) < 0) {
            continue;
        }

        UniqueHandle duplicate_handle(duplicate);

        auto type_it = type_cache.find(entry.ObjectTypeIndex);
        if (type_it == type_cache.end()) {
            type_it = type_cache.emplace(
                entry.ObjectTypeIndex,
                QueryObjectTypeName(duplicate_handle.get(), nt_query_object)).first;
        }

        if (ToLower(type_it->second) != L"file") {
            continue;
        }

        const auto object_name = QueryObjectName(duplicate_handle.get(), nt_query_object);
        if (object_name.empty()) {
            continue;
        }

        const auto match_it = std::find_if(
            devices.begin(),
            devices.end(),
            [&object_name](const DeviceRecord& device) { return DevicePathMatches(object_name, device); });
        if (match_it == devices.end()) {
            continue;
        }

        const HandleKey key{
            static_cast<DWORD>(entry.UniqueProcessId),
            entry.HandleValue,
        };
        handles.emplace(key, TrackedHandle{
            static_cast<DWORD>(entry.UniqueProcessId),
            entry.HandleValue,
            reinterpret_cast<std::uint64_t>(entry.Object),
            object_name,
            entry.GrantedAccess,
        });
    }

    return handles;
}

ProcessMemoryState QueryProcessMemoryState(DWORD pid) {
    ProcessMemoryState state{};
    const HANDLE process_raw = OpenProcess(
        PROCESS_QUERY_INFORMATION | PROCESS_VM_READ,
        FALSE,
        pid);
    if (process_raw == nullptr) {
        return state;
    }

    UniqueHandle process(process_raw);
    std::uint64_t cursor = 0;
    MEMORY_BASIC_INFORMATION mbi{};
    while (VirtualQueryEx(
        process.get(),
        reinterpret_cast<LPCVOID>(cursor),
        &mbi,
        sizeof(mbi)) == sizeof(mbi)) {
        const auto base = reinterpret_cast<std::uint64_t>(mbi.BaseAddress);
        if (mbi.State == MEM_COMMIT && !(mbi.Protect & PAGE_GUARD) && IsReadableProtection(mbi.Protect)) {
            if (mbi.Type == MEM_PRIVATE && IsExecutableProtection(mbi.Protect)) {
                state.private_executable_bytes += mbi.RegionSize;
            }
            if (mbi.Type == MEM_MAPPED || mbi.Type == MEM_IMAGE) {
                state.mapped_section_bytes += mbi.RegionSize;
            }
        }

        const auto next = base + mbi.RegionSize;
        if (next <= cursor) {
            break;
        }
        cursor = next;
    }

    return state;
}

bool SameDriverMeaningfullyChanged(const DriverRecord& left, const DriverRecord& right) {
    return left.image_path != right.image_path ||
        left.start_type != right.start_type ||
        left.signature_status != right.signature_status ||
        left.sha256 != right.sha256 ||
        left.loaded != right.loaded ||
        left.loaded_image_path != right.loaded_image_path;
}

bool SameDeviceMeaningfullyChanged(const DeviceRecord& left, const DeviceRecord& right) {
    return left.driver_name != right.driver_name ||
        left.service_name != right.service_name ||
        left.watched != right.watched;
}

std::wstring Join(const std::vector<std::wstring>& values, const wchar_t* separator) {
    std::wstringstream stream;
    for (std::size_t index = 0; index < values.size(); ++index) {
        if (index > 0) {
            stream << separator;
        }
        stream << values[index];
    }
    return stream.str();
}

std::vector<std::wstring> EventJsonLines(const std::vector<CommunicationEvent>& events) {
    std::vector<std::wstring> lines;
    lines.reserve(events.size() + 2);
    lines.push_back(L"[");
    for (std::size_t index = 0; index < events.size(); ++index) {
        const auto& event = events[index];
        std::wstringstream line;
        line << L"  {"
            << L"\"id\":" << event.id << L","
            << L"\"timestamp\":\"" << EscapeJson(FormatTimestamp(event.timestamp)) << L"\","
            << L"\"source\":\"" << EscapeJson(EventSourceToString(event.source)) << L"\","
            << L"\"kind\":\"" << EscapeJson(EventKindToString(event.kind)) << L"\","
            << L"\"summary\":\"" << EscapeJson(event.summary) << L"\","
            << L"\"detail\":\"" << EscapeJson(event.detail) << L"\","
            << L"\"driver\":\"" << EscapeJson(event.driver_name) << L"\","
            << L"\"service\":\"" << EscapeJson(event.service_name) << L"\","
            << L"\"device\":\"" << EscapeJson(event.device_path) << L"\","
            << L"\"process\":\"" << EscapeJson(event.process_name) << L"\","
            << L"\"pid\":" << event.pid << L","
            << L"\"threadId\":" << event.thread_id << L","
            << L"\"status\":\"" << EscapeJson(FormatStatus(event.status)) << L"\","
            << L"\"ioctl\":\"" << EscapeJson(FormatIoctl(event.ioctl_code)) << L"\","
            << L"\"inputSize\":" << event.input_size << L","
            << L"\"outputSize\":" << event.output_size << L","
            << L"\"desiredAccess\":\"" << EscapeJson(FormatHex(event.desired_access)) << L"\","
            << L"\"correlationId\":" << event.correlation_id << L","
            << L"\"previewHex\":\"" << EscapeJson(PreviewToHex(event.preview)) << L"\""
            << L"}" << (index + 1 == events.size() ? L"" : L",");
        lines.push_back(line.str());
    }
    lines.push_back(L"]");
    return lines;
}

bool WriteLines(const fs::path& path, const std::vector<std::wstring>& lines) {
    std::wofstream output(path, std::ios::trunc);
    if (!output) {
        return false;
    }
    for (const auto& line : lines) {
        output << line << L"\n";
    }
    return output.good();
}

fs::path BuildExportPath(const fs::path& output_directory, const std::wstring& suffix) {
    const auto now = std::chrono::system_clock::now();
    const auto time_t = std::chrono::system_clock::to_time_t(now);
    std::tm local_time{};
    localtime_s(&local_time, &time_t);

    std::wstringstream stream;
    stream << L"aegisci_" << std::put_time(&local_time, L"%Y%m%d_%H%M%S") << suffix;
    return output_directory / stream.str();
}

}  // namespace

struct InspectorCore::Impl {
    mutable std::mutex mutex;
    std::condition_variable wake_cv;
    std::thread worker;
    bool running{};
    bool stop_requested{};
    bool manual_refresh_requested{};
    bool has_config{};

    InspectorConfig config{};
    std::wstring status{L"Idle."};

    std::vector<DriverRecord> drivers;
    std::vector<DeviceRecord> devices;
    std::vector<ProcessRecord> processes;
    std::vector<CommunicationEvent> events;
    std::unordered_map<std::wstring, DriverRecord> previous_drivers;
    std::unordered_map<std::wstring, DeviceRecord> previous_devices;
    std::map<HandleKey, TrackedHandle> previous_handles;
    std::unordered_map<DWORD, ProcessMemoryState> previous_memory;
    std::unordered_map<DWORD, ProcessRecord> process_aggregate;
    std::unordered_set<std::wstring> watched_paths;
    std::unordered_map<std::wstring, std::wstring> hash_cache;
    std::unordered_map<std::wstring, std::wstring> signature_cache;
    AEGISCI_DRIVER_STATS driver_stats{};
    std::uint64_t next_event_id{1};

    DriverClient driver_client;
};

InspectorCore::InspectorCore()
    : impl_(std::make_unique<Impl>()) {}

InspectorCore::~InspectorCore() {
    Stop();
}

bool InspectorCore::Start(const InspectorConfig& config) {
    Stop();
    {
        std::lock_guard lock(impl_->mutex);
        impl_->config = config;
        impl_->has_config = true;
        impl_->stop_requested = false;
        impl_->manual_refresh_requested = true;
        impl_->running = true;
        impl_->status = L"Starting inspection session...";
        ResetStateLocked();
    }

    impl_->worker = std::thread(&InspectorCore::WorkerLoop, this);
    return true;
}

void InspectorCore::Stop() {
    {
        std::lock_guard lock(impl_->mutex);
        if (!impl_->running && !impl_->worker.joinable()) {
            return;
        }

        impl_->stop_requested = true;
        impl_->manual_refresh_requested = true;
    }

    impl_->wake_cv.notify_all();
    if (impl_->worker.joinable()) {
        impl_->worker.join();
    }

    std::lock_guard lock(impl_->mutex);
    impl_->running = false;
    impl_->stop_requested = false;
    impl_->manual_refresh_requested = false;
    impl_->status = L"Stopped.";
}

bool InspectorCore::RefreshNow() {
    std::lock_guard lock(impl_->mutex);
    if (!impl_->running) {
        return false;
    }
    impl_->manual_refresh_requested = true;
    impl_->wake_cv.notify_all();
    return true;
}

bool InspectorCore::IsRunning() const {
    std::lock_guard lock(impl_->mutex);
    return impl_->running;
}

std::wstring InspectorCore::SnapshotStatus() const {
    std::lock_guard lock(impl_->mutex);
    return impl_->status + L"  " + impl_->driver_client.LastError();
}

std::optional<InspectorConfig> InspectorCore::SnapshotConfig() const {
    std::lock_guard lock(impl_->mutex);
    if (!impl_->has_config) {
        return std::nullopt;
    }
    return impl_->config;
}

std::vector<DriverRecord> InspectorCore::SnapshotDrivers() const {
    std::lock_guard lock(impl_->mutex);
    return impl_->drivers;
}

std::vector<DeviceRecord> InspectorCore::SnapshotDevices() const {
    std::lock_guard lock(impl_->mutex);
    return impl_->devices;
}

std::vector<ProcessRecord> InspectorCore::SnapshotProcesses() const {
    std::lock_guard lock(impl_->mutex);
    return impl_->processes;
}

std::vector<CommunicationEvent> InspectorCore::SnapshotEvents() const {
    std::lock_guard lock(impl_->mutex);
    return impl_->events;
}

AEGISCI_DRIVER_STATS InspectorCore::SnapshotDriverStats() const {
    std::lock_guard lock(impl_->mutex);
    return impl_->driver_stats;
}

bool InspectorCore::WatchDevice(const DeviceRecord& device) {
    AEGISCI_WATCH_REQUEST request{};
    wcsncpy_s(request.DriverName, device.driver_name.c_str(), _TRUNCATE);
    wcsncpy_s(request.ServiceName, device.service_name.c_str(), _TRUNCATE);
    wcsncpy_s(
        request.DevicePath,
        (!device.nt_path.empty() ? device.nt_path : device.dos_path).c_str(),
        _TRUNCATE);

    const bool ok = impl_->driver_client.AddWatch(request);
    std::lock_guard lock(impl_->mutex);
    if (ok) {
        impl_->watched_paths.insert(ToLower(request.DevicePath));
        impl_->status = L"Watch added for " + std::wstring(request.DevicePath);
    }
    else {
        impl_->status = L"Unable to add device watch.";
    }
    return ok;
}

bool InspectorCore::ClearWatches() {
    const bool ok = impl_->driver_client.ClearWatches();
    std::lock_guard lock(impl_->mutex);
    impl_->watched_paths.clear();
    impl_->status = ok ? L"Watch list cleared." : L"Unable to clear watch list.";
    return ok;
}

std::optional<fs::path> InspectorCore::ExportJsonLogs() const {
    InspectorConfig config{};
    std::vector<CommunicationEvent> events;
    {
        std::lock_guard lock(impl_->mutex);
        if (!impl_->has_config) {
            return std::nullopt;
        }
        config = impl_->config;
        events = impl_->events;
    }

    fs::create_directories(config.output_directory);
    const auto path = BuildExportPath(config.output_directory, L"_events.json");
    return WriteLines(path, EventJsonLines(events)) ? std::optional<fs::path>(path) : std::nullopt;
}

std::optional<fs::path> InspectorCore::ExportTimelineReport() const {
    InspectorConfig config{};
    std::vector<CommunicationEvent> events;
    std::vector<DriverRecord> drivers;
    std::vector<DeviceRecord> devices;
    {
        std::lock_guard lock(impl_->mutex);
        if (!impl_->has_config) {
            return std::nullopt;
        }
        config = impl_->config;
        events = impl_->events;
        drivers = impl_->drivers;
        devices = impl_->devices;
    }

    fs::create_directories(config.output_directory);
    const auto path = BuildExportPath(config.output_directory, L"_timeline.txt");
    std::vector<std::wstring> lines;
    lines.push_back(L"Aegis Driver Communication Inspector Timeline");
    lines.push_back(L"");
    lines.push_back(L"Drivers:");
    for (const auto& driver : drivers) {
        lines.push_back(
            L"  - " + driver.driver_name +
            L" | service=" + driver.service_name +
            L" | loaded=" + (driver.loaded ? L"yes" : L"no") +
            L" | signature=" + driver.signature_status);
    }
    lines.push_back(L"");
    lines.push_back(L"Devices:");
    for (const auto& device : devices) {
        lines.push_back(
            L"  - " + (device.dos_path.empty() ? device.nt_path : device.dos_path) +
            L" | driver=" + device.driver_name +
            L" | service=" + device.service_name +
            L" | watched=" + (device.watched ? L"yes" : L"no"));
    }
    lines.push_back(L"");
    lines.push_back(L"Events:");
    for (const auto& event : events) {
        lines.push_back(
            L"  [" + FormatTimestamp(event.timestamp) + L"] " +
            EventKindToString(event.kind) + L" | " +
            event.summary + L" | driver=" + event.driver_name +
            L" | process=" + event.process_name +
            L" (" + std::to_wstring(event.pid) + L") | device=" + event.device_path);
    }

    return WriteLines(path, lines) ? std::optional<fs::path>(path) : std::nullopt;
}

std::optional<fs::path> InspectorCore::ExportSessionReplay() const {
    return ExportJsonLogs();
}

void InspectorCore::WorkerLoop() {
    while (true) {
        InspectorConfig config{};
        bool should_stop = false;

        {
            std::unique_lock lock(impl_->mutex);
            if (!impl_->has_config) {
                impl_->running = false;
                return;
            }

            config = impl_->config;
            impl_->wake_cv.wait_for(
                lock,
                std::chrono::milliseconds(config.refresh_interval_ms),
                [this] { return impl_->stop_requested || impl_->manual_refresh_requested; });

            should_stop = impl_->stop_requested;
            impl_->manual_refresh_requested = false;
        }

        if (should_stop) {
            break;
        }

        RefreshOnce(false);
    }

    std::lock_guard lock(impl_->mutex);
    impl_->running = false;
}

void InspectorCore::RefreshOnce(bool) {
    InspectorConfig config{};
    std::unordered_map<std::wstring, DriverRecord> previous_drivers;
    std::unordered_map<std::wstring, DeviceRecord> previous_devices;
    std::map<HandleKey, TrackedHandle> previous_handles;
    std::unordered_map<DWORD, ProcessMemoryState> previous_memory;
    std::unordered_set<std::wstring> watched_paths;

    {
        std::lock_guard lock(impl_->mutex);
        if (!impl_->has_config) {
            return;
        }

        config = impl_->config;
        previous_drivers = impl_->previous_drivers;
        previous_devices = impl_->previous_devices;
        previous_handles = impl_->previous_handles;
        previous_memory = impl_->previous_memory;
        watched_paths = impl_->watched_paths;
    }

    // Build a user-mode snapshot of services, loaded driver images, and namespace mappings.
    auto drivers = EnumerateKernelDriverServices(&impl_->hash_cache, &impl_->signature_cache);
    MergeLoadedDrivers(drivers);

    auto devices = EnumerateDosDevices();
    AddRawDeviceEntries(devices);
    HeuristicallyMapDevices(devices, drivers, watched_paths);

    std::vector<CommunicationEvent> new_events;

    for (const auto& driver : drivers) {
        const auto key = ToLower(driver.service_name);
        const auto it = previous_drivers.find(key);
        if (it == previous_drivers.end()) {
            CommunicationEvent event{};
            event.source = EventSource::ServiceTracker;
            event.kind = EventKind::ServiceCreated;
            event.timestamp = std::chrono::system_clock::now();
            event.driver_name = driver.driver_name;
            event.service_name = driver.service_name;
            event.summary = L"Driver service discovered";
            event.detail = L"Image path: " + driver.image_path + L", start type: " + driver.start_type;
            new_events.push_back(std::move(event));
        }
        else if (SameDriverMeaningfullyChanged(it->second, driver)) {
            CommunicationEvent event{};
            event.source = EventSource::ServiceTracker;
            event.kind = EventKind::ServiceUpdated;
            event.timestamp = std::chrono::system_clock::now();
            event.driver_name = driver.driver_name;
            event.service_name = driver.service_name;
            event.summary = L"Driver service changed";
            event.detail = L"Image path: " + driver.image_path + L", signature: " + driver.signature_status;
            new_events.push_back(std::move(event));
        }

        if (driver.loaded) {
            CommunicationEvent event{};
            event.source = EventSource::UserModeSnapshot;
            event.kind = EventKind::DriverLoaded;
            event.timestamp = std::chrono::system_clock::now();
            event.driver_name = driver.driver_name;
            event.service_name = driver.service_name;
            event.summary = L"Loaded kernel driver";
            event.detail = driver.loaded_image_path;
            if (it == previous_drivers.end() || !it->second.loaded) {
                new_events.push_back(std::move(event));
            }
        }
    }

    for (const auto& [key, previous_driver] : previous_drivers) {
        const auto found = std::find_if(drivers.begin(), drivers.end(), [&key](const DriverRecord& current) {
            return ToLower(current.service_name) == key;
        });
        if (found == drivers.end()) {
            CommunicationEvent event{};
            event.source = EventSource::ServiceTracker;
            event.kind = EventKind::ServiceRemoved;
            event.timestamp = std::chrono::system_clock::now();
            event.driver_name = previous_driver.driver_name;
            event.service_name = previous_driver.service_name;
            event.summary = L"Driver service disappeared";
            event.detail = previous_driver.image_path;
            new_events.push_back(std::move(event));
        }
    }

    for (const auto& device : devices) {
        const auto key = ToLower(!device.nt_path.empty() ? device.nt_path : device.dos_path);
        const auto it = previous_devices.find(key);
        if (it == previous_devices.end()) {
            CommunicationEvent event{};
            event.source = EventSource::NamespaceTracker;
            event.kind = EventKind::DeviceDiscovered;
            event.timestamp = std::chrono::system_clock::now();
            event.driver_name = device.driver_name;
            event.service_name = device.service_name;
            event.device_path = !device.dos_path.empty() ? device.dos_path : device.nt_path;
            event.summary = L"Device namespace entry discovered";
            event.detail = device.nt_path + L" via " + device.link_name;
            new_events.push_back(std::move(event));
        }
        else if (SameDeviceMeaningfullyChanged(it->second, device)) {
            CommunicationEvent event{};
            event.source = EventSource::NamespaceTracker;
            event.kind = EventKind::DeviceDiscovered;
            event.timestamp = std::chrono::system_clock::now();
            event.driver_name = device.driver_name;
            event.service_name = device.service_name;
            event.device_path = !device.dos_path.empty() ? device.dos_path : device.nt_path;
            event.summary = L"Device mapping updated";
            event.detail = L"Driver=" + device.driver_name + L", service=" + device.service_name;
            new_events.push_back(std::move(event));
        }
    }

    // Correlate optional kernel monitor events with the user-mode snapshot.
    auto kernel_events = impl_->driver_client.PopEvents();
    const auto driver_stats = impl_->driver_client.QueryStats();
    for (const auto& kernel_event : kernel_events) {
        auto event_opt = BuildKernelEvent(kernel_event);
        if (!event_opt.has_value()) {
            continue;
        }

        auto event = *event_opt;
        if (!event.device_path.empty()) {
            const auto key = ToLower(event.device_path);
            watched_paths.insert(key);
            for (auto& device : devices) {
                if (ToLower(device.nt_path) == key || ToLower(device.dos_path) == key) {
                    device.watched = true;
                    if (device.driver_name.empty()) {
                        device.driver_name = event.driver_name;
                    }
                    if (device.service_name.empty()) {
                        device.service_name = event.service_name;
                    }
                }
            }
        }
        new_events.push_back(std::move(event));
    }

    // Enumerate live device handles so CreateFile/OpenFile activity can be tied back to drivers.
    auto handles = EnumerateTrackedHandles(devices);
    std::unordered_set<DWORD> active_pids;
    for (const auto& [key, handle] : handles) {
        active_pids.insert(handle.pid);
        const auto previous = previous_handles.find(key);
        if (previous == previous_handles.end()) {
            CommunicationEvent event{};
            event.source = EventSource::HandleTracker;
            event.kind = EventKind::HandleOpened;
            event.timestamp = std::chrono::system_clock::now();
            event.process_name = ProcessNameFromPid(handle.pid);
            event.pid = handle.pid;
            event.device_path = handle.device_path;
            event.desired_access = handle.granted_access;
            event.summary = L"Device handle opened";
            event.detail = L"Handle " + FormatHex(handle.handle_value) + L" access=" + FormatHex(handle.granted_access);

            const auto duplicate = std::find_if(
                previous_handles.begin(),
                previous_handles.end(),
                [&handle](const auto& candidate) {
                    return candidate.second.object_ptr == handle.object_ptr &&
                        candidate.second.pid != handle.pid;
                });
            if (duplicate != previous_handles.end()) {
                event.kind = EventKind::ProbableHandleDuplicate;
                event.summary = L"Probable duplicated device handle";
            }

            new_events.push_back(std::move(event));
        }
    }

    for (const auto& [key, handle] : previous_handles) {
        if (handles.find(key) == handles.end()) {
            CommunicationEvent event{};
            event.source = EventSource::HandleTracker;
            event.kind = EventKind::HandleClosed;
            event.timestamp = std::chrono::system_clock::now();
            event.process_name = ProcessNameFromPid(handle.pid);
            event.pid = handle.pid;
            event.device_path = handle.device_path;
            event.desired_access = handle.granted_access;
            event.summary = L"Device handle closed";
            event.detail = L"Handle " + FormatHex(handle.handle_value);
            new_events.push_back(std::move(event));
        }
    }

    // Track memory-profile changes in processes that currently hold driver device handles.
    std::vector<ProcessRecord> processes;
    for (const auto pid : active_pids) {
        ProcessRecord record{};
        record.pid = pid;
        record.process_name = ProcessNameFromPid(pid);
        record.image_path = ProcessPathFromPid(pid);
        record.last_seen = std::chrono::system_clock::now();
        record.device_handle_count = std::count_if(
            handles.begin(),
            handles.end(),
            [pid](const auto& pair) { return pair.second.pid == pid; });

        auto memory = QueryProcessMemoryState(pid);
        record.private_executable_bytes = memory.private_executable_bytes;
        record.mapped_section_bytes = memory.mapped_section_bytes;

        const auto previous_memory_it = previous_memory.find(pid);
        if (previous_memory_it == previous_memory.end() ||
            previous_memory_it->second.private_executable_bytes != memory.private_executable_bytes ||
            previous_memory_it->second.mapped_section_bytes != memory.mapped_section_bytes) {
            CommunicationEvent event{};
            event.source = EventSource::MemoryTracker;
            event.kind = EventKind::MemoryChanged;
            event.timestamp = std::chrono::system_clock::now();
            event.process_name = record.process_name;
            event.pid = pid;
            event.summary = L"Process memory profile changed while interacting with a driver";
            event.detail = L"Private executable bytes=" + std::to_wstring(memory.private_executable_bytes) +
                L", mapped section bytes=" + std::to_wstring(memory.mapped_section_bytes);
            new_events.push_back(std::move(event));
        }

        processes.push_back(std::move(record));
    }

    for (auto& event : new_events) {
        event.id = impl_->next_event_id++;
    }

    {
        std::lock_guard lock(impl_->mutex);
        impl_->drivers = drivers;
        impl_->devices = devices;

        for (auto& process : processes) {
            auto aggregate_it = impl_->process_aggregate.find(process.pid);
            if (aggregate_it != impl_->process_aggregate.end()) {
                process.ioctl_count = aggregate_it->second.ioctl_count;
                process.read_count = aggregate_it->second.read_count;
                process.write_count = aggregate_it->second.write_count;
            }
        }
        impl_->processes = processes;

        for (const auto& event : new_events) {
            auto& process = impl_->process_aggregate[event.pid];
            process.pid = event.pid;
            if (!event.process_name.empty()) {
                process.process_name = event.process_name;
            }
            if (event.kind == EventKind::Ioctl) {
                ++process.ioctl_count;
            }
            else if (event.kind == EventKind::Read) {
                ++process.read_count;
            }
            else if (event.kind == EventKind::Write) {
                ++process.write_count;
            }
        }

        impl_->events.insert(impl_->events.end(), new_events.begin(), new_events.end());
        if (impl_->events.size() > 4096) {
            impl_->events.erase(impl_->events.begin(), impl_->events.begin() + (impl_->events.size() - 4096));
        }

        impl_->previous_drivers.clear();
        for (const auto& driver : drivers) {
            impl_->previous_drivers.emplace(ToLower(driver.service_name), driver);
        }

        impl_->previous_devices.clear();
        for (const auto& device : devices) {
            impl_->previous_devices.emplace(ToLower(!device.nt_path.empty() ? device.nt_path : device.dos_path), device);
        }

        impl_->previous_handles = std::move(handles);
        impl_->previous_memory.clear();
        for (const auto& process : processes) {
            impl_->previous_memory.emplace(process.pid, ProcessMemoryState{
                process.private_executable_bytes,
                process.mapped_section_bytes,
            });
        }

        impl_->driver_stats = driver_stats;
        impl_->watched_paths = std::move(watched_paths);
        impl_->status = L"Collected " + std::to_wstring(impl_->events.size()) +
            L" events across " + std::to_wstring(impl_->drivers.size()) + L" drivers.";
    }
}

void InspectorCore::ResetStateLocked() {
    impl_->drivers.clear();
    impl_->devices.clear();
    impl_->processes.clear();
    impl_->events.clear();
    impl_->previous_drivers.clear();
    impl_->previous_devices.clear();
    impl_->previous_handles.clear();
    impl_->previous_memory.clear();
    impl_->process_aggregate.clear();
    impl_->driver_stats = {};
    impl_->next_event_id = 1;
}

std::string ToUtf8(const std::wstring& value) {
    if (value.empty()) {
        return {};
    }

    const int required = WideCharToMultiByte(
        CP_UTF8,
        0,
        value.c_str(),
        static_cast<int>(value.size()),
        nullptr,
        0,
        nullptr,
        nullptr);
    std::string result(required, '\0');
    WideCharToMultiByte(
        CP_UTF8,
        0,
        value.c_str(),
        static_cast<int>(value.size()),
        result.data(),
        required,
        nullptr,
        nullptr);
    return result;
}

std::wstring ToWide(const std::string& value) {
    if (value.empty()) {
        return {};
    }

    const int required = MultiByteToWideChar(
        CP_UTF8,
        0,
        value.c_str(),
        static_cast<int>(value.size()),
        nullptr,
        0);
    std::wstring result(required, L'\0');
    MultiByteToWideChar(
        CP_UTF8,
        0,
        value.c_str(),
        static_cast<int>(value.size()),
        result.data(),
        required);
    return result;
}

std::wstring FormatTimestamp(const std::chrono::system_clock::time_point& value) {
    const auto time_t = std::chrono::system_clock::to_time_t(value);
    std::tm local_time{};
    localtime_s(&local_time, &time_t);
    std::wstringstream stream;
    stream << std::put_time(&local_time, L"%Y-%m-%d %H:%M:%S");
    return stream.str();
}

std::wstring FormatHex(std::uint64_t value) {
    std::wstringstream stream;
    stream << L"0x" << std::hex << std::uppercase << value;
    return stream.str();
}

std::wstring FormatStatus(ULONG status) {
    return FormatHex(status);
}

std::wstring FormatIoctl(ULONG ioctl_code) {
    return ioctl_code == 0 ? L"" : FormatHex(ioctl_code);
}

std::wstring EventSourceToString(EventSource source) {
    switch (source) {
    case EventSource::UserModeSnapshot: return L"Snapshot";
    case EventSource::HandleTracker: return L"Handles";
    case EventSource::MemoryTracker: return L"Memory";
    case EventSource::ServiceTracker: return L"Services";
    case EventSource::NamespaceTracker: return L"Namespace";
    case EventSource::KernelMonitor: return L"Kernel";
    default: return L"Unknown";
    }
}

std::wstring EventKindToString(EventKind kind) {
    switch (kind) {
    case EventKind::ServiceCreated: return L"ServiceCreated";
    case EventKind::ServiceUpdated: return L"ServiceUpdated";
    case EventKind::ServiceRemoved: return L"ServiceRemoved";
    case EventKind::DriverLoaded: return L"DriverLoaded";
    case EventKind::DeviceDiscovered: return L"DeviceDiscovered";
    case EventKind::WatchAttached: return L"WatchAttached";
    case EventKind::WatchDetached: return L"WatchDetached";
    case EventKind::HandleOpened: return L"HandleOpened";
    case EventKind::HandleClosed: return L"HandleClosed";
    case EventKind::ProbableHandleDuplicate: return L"ProbableHandleDuplicate";
    case EventKind::Ioctl: return L"DeviceIoControl";
    case EventKind::Read: return L"Read";
    case EventKind::Write: return L"Write";
    case EventKind::DeviceOpen: return L"CreateFile";
    case EventKind::DeviceClose: return L"CloseHandle";
    case EventKind::ProcessCreated: return L"ProcessCreated";
    case EventKind::ProcessExited: return L"ProcessExited";
    case EventKind::ThreadCreated: return L"ThreadCreated";
    case EventKind::RegistryObserved: return L"RegistryObserved";
    case EventKind::MemoryChanged: return L"MemoryChanged";
    case EventKind::RawKernel: return L"RawKernel";
    default: return L"Unknown";
    }
}

}  // namespace aegisci
