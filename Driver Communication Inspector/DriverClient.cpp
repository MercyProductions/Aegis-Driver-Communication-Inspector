#include "DriverClient.h"

#include <algorithm>

namespace aegisci {

namespace {

constexpr auto kReconnectDelay = std::chrono::seconds(5);

void CloseHandleIfNeeded(HANDLE* handle) {
    if (*handle != INVALID_HANDLE_VALUE) {
        CloseHandle(*handle);
        *handle = INVALID_HANDLE_VALUE;
    }
}

}  // namespace

DriverClient::DriverClient()
    : device_handle_(INVALID_HANDLE_VALUE),
      next_retry_at_(std::chrono::steady_clock::now()) {}

DriverClient::~DriverClient() {
    Disconnect();
}

bool DriverClient::EnsureConnectedLocked() {
    if (device_handle_ != INVALID_HANDLE_VALUE) {
        return true;
    }

    const auto now = std::chrono::steady_clock::now();
    if (now < next_retry_at_) {
        return false;
    }

    device_handle_ = CreateFileW(
        AEGISCI_DEVICE_NAME,
        GENERIC_READ | GENERIC_WRITE,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        nullptr,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        nullptr);

    next_retry_at_ = now + kReconnectDelay;
    if (device_handle_ == INVALID_HANDLE_VALUE) {
        SetLastErrorLocked(L"Monitor driver unavailable. User-mode-only inspection remains active.");
        return false;
    }

    last_error_ = L"Monitor driver connected.";
    return true;
}

bool DriverClient::AddWatch(const AEGISCI_WATCH_REQUEST& request) {
    std::lock_guard lock(mutex_);
    if (!EnsureConnectedLocked()) {
        return false;
    }

    DWORD bytes_returned = 0;
    if (!DeviceIoControl(
        device_handle_,
        IOCTL_AEGISCI_ADD_WATCH,
        const_cast<AEGISCI_WATCH_REQUEST*>(&request),
        sizeof(request),
        nullptr,
        0,
        &bytes_returned,
        nullptr)) {
        SetLastErrorLocked(L"IOCTL_AEGISCI_ADD_WATCH failed.");
        CloseHandleIfNeeded(&device_handle_);
        return false;
    }

    last_error_ = L"Watch registered in monitor driver.";
    return true;
}

bool DriverClient::ClearWatches() {
    std::lock_guard lock(mutex_);
    if (!EnsureConnectedLocked()) {
        return false;
    }

    DWORD bytes_returned = 0;
    if (!DeviceIoControl(
        device_handle_,
        IOCTL_AEGISCI_CLEAR_WATCHES,
        nullptr,
        0,
        nullptr,
        0,
        &bytes_returned,
        nullptr)) {
        SetLastErrorLocked(L"IOCTL_AEGISCI_CLEAR_WATCHES failed.");
        CloseHandleIfNeeded(&device_handle_);
        return false;
    }

    last_error_ = L"Watch list cleared.";
    return true;
}

std::vector<AEGISCI_KERNEL_EVENT> DriverClient::PopEvents() {
    std::lock_guard lock(mutex_);
    if (!EnsureConnectedLocked()) {
        return {};
    }

    AEGISCI_EVENT_BATCH batch{};
    DWORD bytes_returned = 0;
    if (!DeviceIoControl(
        device_handle_,
        IOCTL_AEGISCI_POP_EVENTS,
        nullptr,
        0,
        &batch,
        sizeof(batch),
        &bytes_returned,
        nullptr)) {
        SetLastErrorLocked(L"IOCTL_AEGISCI_POP_EVENTS failed.");
        CloseHandleIfNeeded(&device_handle_);
        return {};
    }

    const auto count = std::min<ULONG>(batch.EventCount, AEGISCI_MAX_EVENT_BATCH);
    return std::vector<AEGISCI_KERNEL_EVENT>(batch.Events, batch.Events + count);
}

AEGISCI_DRIVER_STATS DriverClient::QueryStats() {
    std::lock_guard lock(mutex_);
    AEGISCI_DRIVER_STATS stats{};
    if (!EnsureConnectedLocked()) {
        return stats;
    }

    DWORD bytes_returned = 0;
    if (!DeviceIoControl(
        device_handle_,
        IOCTL_AEGISCI_QUERY_STATS,
        nullptr,
        0,
        &stats,
        sizeof(stats),
        &bytes_returned,
        nullptr)) {
        SetLastErrorLocked(L"IOCTL_AEGISCI_QUERY_STATS failed.");
        CloseHandleIfNeeded(&device_handle_);
        return {};
    }

    return stats;
}

void DriverClient::Disconnect() {
    std::lock_guard lock(mutex_);
    CloseHandleIfNeeded(&device_handle_);
}

bool DriverClient::IsConnected() const {
    std::lock_guard lock(mutex_);
    return device_handle_ != INVALID_HANDLE_VALUE;
}

std::wstring DriverClient::LastError() const {
    std::lock_guard lock(mutex_);
    return last_error_;
}

void DriverClient::SetLastErrorLocked(const std::wstring& message) {
    last_error_ = message;
}

}  // namespace aegisci
