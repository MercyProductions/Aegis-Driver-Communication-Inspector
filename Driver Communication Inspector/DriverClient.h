#pragma once

#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include <Windows.h>

#include "..\Shared\AegisCommShared.h"

#include <chrono>
#include <mutex>
#include <string>
#include <vector>

namespace aegisci {

class DriverClient {
public:
    DriverClient();
    ~DriverClient();

    DriverClient(const DriverClient&) = delete;
    DriverClient& operator=(const DriverClient&) = delete;

    bool AddWatch(const AEGISCI_WATCH_REQUEST& request);
    bool ClearWatches();
    std::vector<AEGISCI_KERNEL_EVENT> PopEvents();
    AEGISCI_DRIVER_STATS QueryStats();
    void Disconnect();

    bool IsConnected() const;
    std::wstring LastError() const;

private:
    bool EnsureConnectedLocked();
    void SetLastErrorLocked(const std::wstring& message);

    HANDLE device_handle_;
    std::chrono::steady_clock::time_point next_retry_at_;
    mutable std::mutex mutex_;
    std::wstring last_error_;
};

}  // namespace aegisci
