#pragma once

#include "DriverClient.h"

#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include <Windows.h>

#include <chrono>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace aegisci {

namespace fs = std::filesystem;

enum class EventSource {
    UserModeSnapshot,
    HandleTracker,
    MemoryTracker,
    ServiceTracker,
    NamespaceTracker,
    KernelMonitor,
};

enum class EventKind {
    ServiceCreated,
    ServiceUpdated,
    ServiceRemoved,
    DriverLoaded,
    DeviceDiscovered,
    WatchAttached,
    WatchDetached,
    HandleOpened,
    HandleClosed,
    ProbableHandleDuplicate,
    Ioctl,
    Read,
    Write,
    DeviceOpen,
    DeviceClose,
    ProcessCreated,
    ProcessExited,
    ThreadCreated,
    RegistryObserved,
    MemoryChanged,
    RawKernel,
};

struct DriverRecord {
    std::wstring driver_name;
    std::wstring service_name;
    std::wstring display_name;
    std::wstring image_path;
    std::wstring loaded_image_path;
    std::wstring start_type;
    std::wstring service_type;
    std::wstring signature_status;
    std::wstring sha256;
    bool loaded{};
    bool watched{};
    std::chrono::system_clock::time_point last_seen{};
};

struct DeviceRecord {
    std::wstring nt_path;
    std::wstring dos_path;
    std::wstring link_name;
    std::wstring driver_name;
    std::wstring service_name;
    std::wstring file_path;
    bool watched{};
    bool active{};
    std::chrono::system_clock::time_point last_seen{};
};

struct ProcessRecord {
    DWORD pid{};
    std::wstring process_name;
    std::wstring image_path;
    std::uint64_t device_handle_count{};
    std::uint64_t ioctl_count{};
    std::uint64_t read_count{};
    std::uint64_t write_count{};
    std::uint64_t private_executable_bytes{};
    std::uint64_t mapped_section_bytes{};
    std::chrono::system_clock::time_point last_seen{};
};

struct CommunicationEvent {
    std::uint64_t id{};
    std::chrono::system_clock::time_point timestamp{};
    EventSource source{EventSource::UserModeSnapshot};
    EventKind kind{EventKind::RawKernel};
    std::wstring summary;
    std::wstring detail;
    std::wstring driver_name;
    std::wstring service_name;
    std::wstring device_path;
    std::wstring process_name;
    DWORD pid{};
    DWORD thread_id{};
    ULONG status{};
    ULONG ioctl_code{};
    ULONG desired_access{};
    ULONG input_size{};
    ULONG output_size{};
    std::uint64_t correlation_id{};
    std::vector<std::uint8_t> preview;
};

struct InspectorConfig {
    fs::path output_directory;
    std::uint32_t refresh_interval_ms{1200};
};

std::string ToUtf8(const std::wstring& value);
std::wstring ToWide(const std::string& value);
std::wstring FormatTimestamp(const std::chrono::system_clock::time_point& value);
std::wstring FormatHex(std::uint64_t value);
std::wstring FormatStatus(ULONG status);
std::wstring FormatIoctl(ULONG ioctl_code);
std::wstring EventSourceToString(EventSource source);
std::wstring EventKindToString(EventKind kind);

class InspectorCore {
public:
    InspectorCore();
    ~InspectorCore();

    InspectorCore(const InspectorCore&) = delete;
    InspectorCore& operator=(const InspectorCore&) = delete;

    bool Start(const InspectorConfig& config);
    void Stop();
    bool RefreshNow();
    bool IsRunning() const;

    std::wstring SnapshotStatus() const;
    std::optional<InspectorConfig> SnapshotConfig() const;
    std::vector<DriverRecord> SnapshotDrivers() const;
    std::vector<DeviceRecord> SnapshotDevices() const;
    std::vector<ProcessRecord> SnapshotProcesses() const;
    std::vector<CommunicationEvent> SnapshotEvents() const;
    AEGISCI_DRIVER_STATS SnapshotDriverStats() const;

    bool WatchDevice(const DeviceRecord& device);
    bool ClearWatches();

    std::optional<fs::path> ExportJsonLogs() const;
    std::optional<fs::path> ExportTimelineReport() const;
    std::optional<fs::path> ExportSessionReplay() const;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;

    void WorkerLoop();
    void RefreshOnce(bool manual_trigger);
    void ResetStateLocked();
};

}  // namespace aegisci
