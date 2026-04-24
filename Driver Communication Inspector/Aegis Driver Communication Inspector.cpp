#include "InspectorCore.h"

#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include <Windows.h>
#include <d3d11.h>
#include <shellapi.h>

#include "..\imgui\imgui.h"
#include "..\imgui\backends\imgui_impl_dx11.h"
#include "..\imgui\backends\imgui_impl_win32.h"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstring>
#include <filesystem>
#include <optional>
#include <string>
#include <vector>

#pragma comment(lib, "d3d11.lib")
#pragma comment(lib, "dxgi.lib")
#pragma comment(lib, "shell32.lib")

extern IMGUI_IMPL_API LRESULT ImGui_ImplWin32_WndProcHandler(
    HWND hwnd,
    UINT msg,
    WPARAM w_param,
    LPARAM l_param);

namespace {

ID3D11Device* g_device = nullptr;
ID3D11DeviceContext* g_context = nullptr;
IDXGISwapChain* g_swap_chain = nullptr;
ID3D11RenderTargetView* g_main_render_target_view = nullptr;
UINT g_pending_width = 0;
UINT g_pending_height = 0;

struct UiState {
    std::array<char, MAX_PATH> output{};
    std::array<char, 128> driver_filter{};
    std::array<char, 128> process_filter{};
    std::array<char, 64> ioctl_filter{};
    int refresh_interval_ms{1200};
    std::uint64_t selected_event_id{};
    int selected_driver_index{-1};
    int selected_device_index{-1};
    std::wstring last_action;
};

void CopyString(const std::string& source, char* destination, std::size_t capacity) {
    if (capacity == 0) {
        return;
    }

    std::memset(destination, 0, capacity);
    const auto copy_length = std::min(source.size(), capacity - 1);
    std::memcpy(destination, source.data(), copy_length);
}

void CreateRenderTarget() {
    ID3D11Texture2D* back_buffer = nullptr;
    g_swap_chain->GetBuffer(0, IID_PPV_ARGS(&back_buffer));
    if (back_buffer != nullptr) {
        g_device->CreateRenderTargetView(back_buffer, nullptr, &g_main_render_target_view);
        back_buffer->Release();
    }
}

void CleanupRenderTarget() {
    if (g_main_render_target_view != nullptr) {
        g_main_render_target_view->Release();
        g_main_render_target_view = nullptr;
    }
}

bool CreateDeviceD3D(HWND window) {
    DXGI_SWAP_CHAIN_DESC swap_chain_desc{};
    swap_chain_desc.BufferCount = 2;
    swap_chain_desc.BufferDesc.Format = DXGI_FORMAT_R8G8B8A8_UNORM;
    swap_chain_desc.BufferUsage = DXGI_USAGE_RENDER_TARGET_OUTPUT;
    swap_chain_desc.OutputWindow = window;
    swap_chain_desc.SampleDesc.Count = 1;
    swap_chain_desc.Windowed = TRUE;
    swap_chain_desc.SwapEffect = DXGI_SWAP_EFFECT_DISCARD;

    UINT flags = 0;
#if defined(_DEBUG)
    flags |= D3D11_CREATE_DEVICE_DEBUG;
#endif

    constexpr D3D_FEATURE_LEVEL levels[] = {
        D3D_FEATURE_LEVEL_11_0,
        D3D_FEATURE_LEVEL_10_0,
    };

    D3D_FEATURE_LEVEL created_level{};
    const auto result = D3D11CreateDeviceAndSwapChain(
        nullptr,
        D3D_DRIVER_TYPE_HARDWARE,
        nullptr,
        flags,
        levels,
        ARRAYSIZE(levels),
        D3D11_SDK_VERSION,
        &swap_chain_desc,
        &g_swap_chain,
        &g_device,
        &created_level,
        &g_context);

    if (FAILED(result)) {
        return false;
    }

    CreateRenderTarget();
    return true;
}

void CleanupDeviceD3D() {
    CleanupRenderTarget();
    if (g_swap_chain != nullptr) {
        g_swap_chain->Release();
        g_swap_chain = nullptr;
    }
    if (g_context != nullptr) {
        g_context->Release();
        g_context = nullptr;
    }
    if (g_device != nullptr) {
        g_device->Release();
        g_device = nullptr;
    }
}

bool PassesTextFilter(const std::wstring& value, const char* filter) {
    if (filter == nullptr || filter[0] == '\0') {
        return true;
    }
    const auto lower_value = aegisci::ToUtf8(value);
    const std::string lower_filter(filter);
    auto hay = lower_value;
    auto needle = lower_filter;
    std::transform(hay.begin(), hay.end(), hay.begin(), ::tolower);
    std::transform(needle.begin(), needle.end(), needle.begin(), ::tolower);
    return hay.find(needle) != std::string::npos;
}

std::optional<aegisci::CommunicationEvent> FindEvent(
    const std::vector<aegisci::CommunicationEvent>& events,
    std::uint64_t id) {
    for (const auto& event : events) {
        if (event.id == id) {
            return event;
        }
    }
    return std::nullopt;
}

void DrawEventDetail(const std::optional<aegisci::CommunicationEvent>& event) {
    if (!event.has_value()) {
        ImGui::TextUnformatted("Select an event to inspect its details.");
        return;
    }

    ImGui::Text("Kind: %s", aegisci::ToUtf8(aegisci::EventKindToString(event->kind)).c_str());
    ImGui::Text("Source: %s", aegisci::ToUtf8(aegisci::EventSourceToString(event->source)).c_str());
    ImGui::Text("Time: %s", aegisci::ToUtf8(aegisci::FormatTimestamp(event->timestamp)).c_str());
    ImGui::Text("Driver: %s", aegisci::ToUtf8(event->driver_name).c_str());
    ImGui::Text("Service: %s", aegisci::ToUtf8(event->service_name).c_str());
    ImGui::Text("Process: %s (%lu)", aegisci::ToUtf8(event->process_name).c_str(), event->pid);
    ImGui::Text("Thread: %lu", event->thread_id);
    ImGui::Text("Device: %s", aegisci::ToUtf8(event->device_path).c_str());
    ImGui::Text("IOCTL: %s", aegisci::ToUtf8(aegisci::FormatIoctl(event->ioctl_code)).c_str());
    ImGui::Text("Status: %s", aegisci::ToUtf8(aegisci::FormatStatus(event->status)).c_str());
    ImGui::Text("Input / Output: %lu / %lu", event->input_size, event->output_size);
    ImGui::Text("Access: %s", aegisci::ToUtf8(aegisci::FormatHex(event->desired_access)).c_str());
    ImGui::Text("Correlation: %llu", event->correlation_id);
    ImGui::Separator();
    ImGui::TextWrapped("%s", aegisci::ToUtf8(event->summary).c_str());
    ImGui::TextWrapped("%s", aegisci::ToUtf8(event->detail).c_str());
    if (!event->preview.empty()) {
        ImGui::SeparatorText("Hex Preview");
        ImGui::Text("Preview Length: %zu bytes", event->preview.size());
        std::wstring preview;
        for (std::size_t index = 0; index < event->preview.size(); ++index) {
            if (index > 0) {
                preview += L" ";
            }
            wchar_t byte_text[8]{};
            swprintf_s(byte_text, L"%02X", event->preview[index]);
            preview += byte_text;
        }
        ImGui::TextWrapped("%s", aegisci::ToUtf8(preview).c_str());
    }
}

}  // namespace

static LRESULT WINAPI WindowProc(HWND hwnd, UINT msg, WPARAM w_param, LPARAM l_param) {
    if (ImGui_ImplWin32_WndProcHandler(hwnd, msg, w_param, l_param)) {
        return true;
    }

    switch (msg) {
    case WM_SIZE:
        if (w_param != SIZE_MINIMIZED) {
            g_pending_width = LOWORD(l_param);
            g_pending_height = HIWORD(l_param);
        }
        return 0;
    case WM_SYSCOMMAND:
        if ((w_param & 0xfff0) == SC_KEYMENU) {
            return 0;
        }
        break;
    case WM_DESTROY:
        PostQuitMessage(0);
        return 0;
    default:
        break;
    }

    return DefWindowProcW(hwnd, msg, w_param, l_param);
}

int WINAPI wWinMain(HINSTANCE instance, HINSTANCE, PWSTR, int show_cmd) {
    WNDCLASSEXW window_class{};
    window_class.cbSize = sizeof(window_class);
    window_class.style = CS_CLASSDC;
    window_class.lpfnWndProc = WindowProc;
    window_class.hInstance = instance;
    window_class.lpszClassName = L"AegisDriverCommInspectorWindow";
    RegisterClassExW(&window_class);

    HWND window = CreateWindowW(
        window_class.lpszClassName,
        L"Aegis Driver Communication Inspector",
        WS_OVERLAPPEDWINDOW,
        80,
        80,
        1680,
        980,
        nullptr,
        nullptr,
        window_class.hInstance,
        nullptr);

    if (window == nullptr || !CreateDeviceD3D(window)) {
        CleanupDeviceD3D();
        UnregisterClassW(window_class.lpszClassName, window_class.hInstance);
        return 1;
    }

    ShowWindow(window, show_cmd);
    UpdateWindow(window);

    IMGUI_CHECKVERSION();
    ImGui::CreateContext();
    ImGuiIO& io = ImGui::GetIO();
    io.ConfigFlags |= ImGuiConfigFlags_NavEnableKeyboard;
    ImGui::StyleColorsDark();

    ImGui_ImplWin32_Init(window);
    ImGui_ImplDX11_Init(g_device, g_context);

    UiState state{};
    CopyString(
        aegisci::ToUtf8((std::filesystem::current_path() / "Exports").wstring()),
        state.output.data(),
        state.output.size());

    aegisci::InspectorCore inspector;
    bool done = false;

    while (!done) {
        MSG msg{};
        while (PeekMessageW(&msg, nullptr, 0, 0, PM_REMOVE)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
            if (msg.message == WM_QUIT) {
                done = true;
            }
        }
        if (done) {
            break;
        }

        if (g_pending_width != 0 && g_pending_height != 0) {
            CleanupRenderTarget();
            g_swap_chain->ResizeBuffers(0, g_pending_width, g_pending_height, DXGI_FORMAT_UNKNOWN, 0);
            g_pending_width = 0;
            g_pending_height = 0;
            CreateRenderTarget();
        }

        const auto status = inspector.SnapshotStatus();
        const auto config = inspector.SnapshotConfig();
        const auto drivers = inspector.SnapshotDrivers();
        const auto devices = inspector.SnapshotDevices();
        const auto processes = inspector.SnapshotProcesses();
        const auto events = inspector.SnapshotEvents();
        const auto driver_stats = inspector.SnapshotDriverStats();

        std::vector<aegisci::CommunicationEvent> filtered_events;
        filtered_events.reserve(events.size());
        for (const auto& event : events) {
            if (!PassesTextFilter(event.driver_name + L" " + event.service_name, state.driver_filter.data())) {
                continue;
            }
            if (!PassesTextFilter(event.process_name, state.process_filter.data())) {
                continue;
            }
            if (state.ioctl_filter[0] != '\0') {
                const auto ioctl_text = aegisci::ToUtf8(aegisci::FormatIoctl(event.ioctl_code));
                if (ioctl_text.find(state.ioctl_filter.data()) == std::string::npos) {
                    continue;
                }
            }
            filtered_events.push_back(event);
        }

        auto selected_event = FindEvent(events, state.selected_event_id);
        if (!selected_event.has_value() && !filtered_events.empty()) {
            state.selected_event_id = filtered_events.back().id;
            selected_event = filtered_events.back();
        }

        ImGui_ImplDX11_NewFrame();
        ImGui_ImplWin32_NewFrame();
        ImGui::NewFrame();

        ImGui::SetNextWindowPos(ImVec2(0, 0), ImGuiCond_Always);
        ImGui::SetNextWindowSize(io.DisplaySize, ImGuiCond_Always);
        ImGui::Begin(
            "Aegis Driver Communication Inspector",
            nullptr,
            ImGuiWindowFlags_NoResize |
            ImGuiWindowFlags_NoMove |
            ImGuiWindowFlags_NoCollapse |
            ImGuiWindowFlags_NoTitleBar);

        ImGui::InputText("Export Folder", state.output.data(), state.output.size());
        ImGui::InputInt("Refresh Interval (ms)", &state.refresh_interval_ms, 100, 500);
        ImGui::InputText("Driver Filter", state.driver_filter.data(), state.driver_filter.size());
        ImGui::SameLine();
        ImGui::InputText("Process Filter", state.process_filter.data(), state.process_filter.size());
        ImGui::SameLine();
        ImGui::InputText("IOCTL Search", state.ioctl_filter.data(), state.ioctl_filter.size());

        if (!inspector.IsRunning()) {
            if (ImGui::Button("Start Session")) {
                aegisci::InspectorConfig start_config{};
                start_config.output_directory = aegisci::ToWide(state.output.data());
                start_config.refresh_interval_ms = static_cast<std::uint32_t>(std::max(state.refresh_interval_ms, 250));
                inspector.Start(start_config);
            }
        }
        else {
            if (ImGui::Button("Stop Session")) {
                inspector.Stop();
            }
            ImGui::SameLine();
            if (ImGui::Button("Refresh Now")) {
                inspector.RefreshNow();
            }
        }

        ImGui::SameLine();
        if (ImGui::Button("Clear Watches")) {
            state.last_action = inspector.ClearWatches()
                ? L"Cleared all active device watches."
                : L"Unable to clear watches. The monitor driver may not be loaded.";
        }

        ImGui::SameLine();
        if (ImGui::Button("Open Export Folder")) {
            ShellExecuteW(
                nullptr,
                L"open",
                (config.has_value() ? config->output_directory : std::filesystem::path(aegisci::ToWide(state.output.data()))).c_str(),
                nullptr,
                nullptr,
                SW_SHOWNORMAL);
        }

        ImGui::SameLine();
        if (ImGui::Button("Export JSON")) {
            const auto path = inspector.ExportJsonLogs();
            state.last_action = path.has_value()
                ? L"Exported JSON logs to " + path->wstring()
                : L"Unable to export JSON logs.";
        }

        ImGui::SameLine();
        if (ImGui::Button("Export Timeline")) {
            const auto path = inspector.ExportTimelineReport();
            state.last_action = path.has_value()
                ? L"Exported timeline report to " + path->wstring()
                : L"Unable to export timeline report.";
        }

        ImGui::SameLine();
        if (ImGui::Button("Export Replay")) {
            const auto path = inspector.ExportSessionReplay();
            state.last_action = path.has_value()
                ? L"Exported replay data to " + path->wstring()
                : L"Unable to export replay data.";
        }

        ImGui::TextWrapped("Status: %s", aegisci::ToUtf8(status).c_str());
        ImGui::Text(
            "Driver monitor stats: watches=%lu queue=%lu dropped=%llu totalQueued=%llu",
            driver_stats.WatchCount,
            driver_stats.QueueDepth,
            driver_stats.EventsDropped,
            driver_stats.TotalEventsQueued);
        if (!state.last_action.empty()) {
            ImGui::TextWrapped("%s", aegisci::ToUtf8(state.last_action).c_str());
        }

        if (ImGui::BeginTable("Layout", 2, ImGuiTableFlags_Resizable | ImGuiTableFlags_BordersInnerV)) {
            ImGui::TableNextColumn();
            if (ImGui::BeginTabBar("InspectorTabs")) {
                if (ImGui::BeginTabItem("Drivers")) {
                    if (ImGui::BeginTable("DriversTable", 7, ImGuiTableFlags_RowBg | ImGuiTableFlags_Borders | ImGuiTableFlags_ScrollY, ImVec2(0, 650))) {
                        ImGui::TableSetupColumn("Driver");
                        ImGui::TableSetupColumn("Service");
                        ImGui::TableSetupColumn("Loaded");
                        ImGui::TableSetupColumn("Start");
                        ImGui::TableSetupColumn("Signature");
                        ImGui::TableSetupColumn("Hash");
                        ImGui::TableSetupColumn("Image Path");
                        ImGui::TableHeadersRow();

                        for (std::size_t index = 0; index < drivers.size(); ++index) {
                            const auto& driver = drivers[index];
                            if (!PassesTextFilter(driver.driver_name + L" " + driver.service_name, state.driver_filter.data())) {
                                continue;
                            }

                            ImGui::TableNextRow();
                            ImGui::TableNextColumn();
                            const auto label = aegisci::ToUtf8(driver.driver_name) + "##driver_" + std::to_string(index);
                            if (ImGui::Selectable(label.c_str(), state.selected_driver_index == static_cast<int>(index), ImGuiSelectableFlags_SpanAllColumns)) {
                                state.selected_driver_index = static_cast<int>(index);
                            }
                            ImGui::TableNextColumn();
                            ImGui::TextUnformatted(aegisci::ToUtf8(driver.service_name).c_str());
                            ImGui::TableNextColumn();
                            ImGui::TextUnformatted(driver.loaded ? "Yes" : "No");
                            ImGui::TableNextColumn();
                            ImGui::TextUnformatted(aegisci::ToUtf8(driver.start_type).c_str());
                            ImGui::TableNextColumn();
                            ImGui::TextUnformatted(aegisci::ToUtf8(driver.signature_status).c_str());
                            ImGui::TableNextColumn();
                            ImGui::TextWrapped("%s", aegisci::ToUtf8(driver.sha256.empty() ? L"<none>" : driver.sha256).c_str());
                            ImGui::TableNextColumn();
                            ImGui::TextWrapped("%s", aegisci::ToUtf8(driver.image_path).c_str());
                        }

                        ImGui::EndTable();
                    }

                    if (state.selected_driver_index >= 0 && state.selected_driver_index < static_cast<int>(drivers.size())) {
                        const auto& selected_driver = drivers[state.selected_driver_index];
                        if (ImGui::Button("Watch Devices Matching Selected Driver")) {
                            bool watched_any = false;
                            for (const auto& device : devices) {
                                const bool matches =
                                    (!selected_driver.driver_name.empty() && device.driver_name == selected_driver.driver_name) ||
                                    (!selected_driver.service_name.empty() && device.service_name == selected_driver.service_name);
                                if (!matches) {
                                    continue;
                                }
                                watched_any = inspector.WatchDevice(device) || watched_any;
                            }
                            state.last_action = watched_any
                                ? L"Registered watches for the selected driver's mapped devices."
                                : L"No mappable devices were available for the selected driver, or the monitor driver is unavailable.";
                        }
                    }

                    ImGui::EndTabItem();
                }

                if (ImGui::BeginTabItem("Devices")) {
                    if (ImGui::BeginTable("DevicesTable", 6, ImGuiTableFlags_RowBg | ImGuiTableFlags_Borders | ImGuiTableFlags_ScrollY, ImVec2(0, 650))) {
                        ImGui::TableSetupColumn("DOS Path");
                        ImGui::TableSetupColumn("NT Path");
                        ImGui::TableSetupColumn("Driver");
                        ImGui::TableSetupColumn("Service");
                        ImGui::TableSetupColumn("Watched");
                        ImGui::TableSetupColumn("File");
                        ImGui::TableHeadersRow();

                        for (std::size_t index = 0; index < devices.size(); ++index) {
                            const auto& device = devices[index];
                            if (!PassesTextFilter(device.driver_name + L" " + device.service_name + L" " + device.nt_path + L" " + device.dos_path, state.driver_filter.data())) {
                                continue;
                            }

                            ImGui::TableNextRow();
                            ImGui::TableNextColumn();
                            const auto label = aegisci::ToUtf8(device.dos_path.empty() ? device.nt_path : device.dos_path) +
                                "##device_" + std::to_string(index);
                            if (ImGui::Selectable(label.c_str(), state.selected_device_index == static_cast<int>(index), ImGuiSelectableFlags_SpanAllColumns)) {
                                state.selected_device_index = static_cast<int>(index);
                            }
                            ImGui::TableNextColumn();
                            ImGui::TextWrapped("%s", aegisci::ToUtf8(device.nt_path).c_str());
                            ImGui::TableNextColumn();
                            ImGui::TextUnformatted(aegisci::ToUtf8(device.driver_name).c_str());
                            ImGui::TableNextColumn();
                            ImGui::TextUnformatted(aegisci::ToUtf8(device.service_name).c_str());
                            ImGui::TableNextColumn();
                            ImGui::TextUnformatted(device.watched ? "Yes" : "No");
                            ImGui::TableNextColumn();
                            ImGui::TextWrapped("%s", aegisci::ToUtf8(device.file_path).c_str());
                        }

                        ImGui::EndTable();
                    }

                    if (state.selected_device_index >= 0 && state.selected_device_index < static_cast<int>(devices.size())) {
                        if (ImGui::Button("Watch Selected Device")) {
                            const bool ok = inspector.WatchDevice(devices[state.selected_device_index]);
                            state.last_action = ok
                                ? L"Registered a monitor watch for the selected device."
                                : L"Unable to watch the selected device. The monitor driver may not be loaded.";
                        }
                    }

                    ImGui::EndTabItem();
                }

                if (ImGui::BeginTabItem("Processes")) {
                    if (ImGui::BeginTable("ProcessesTable", 8, ImGuiTableFlags_RowBg | ImGuiTableFlags_Borders | ImGuiTableFlags_ScrollY, ImVec2(0, 650))) {
                        ImGui::TableSetupColumn("PID", ImGuiTableColumnFlags_WidthFixed, 70.0f);
                        ImGui::TableSetupColumn("Process");
                        ImGui::TableSetupColumn("Handles");
                        ImGui::TableSetupColumn("IOCTLs");
                        ImGui::TableSetupColumn("Reads");
                        ImGui::TableSetupColumn("Writes");
                        ImGui::TableSetupColumn("Private Exec");
                        ImGui::TableSetupColumn("Mapped");
                        ImGui::TableHeadersRow();

                        for (const auto& process : processes) {
                            if (!PassesTextFilter(process.process_name, state.process_filter.data())) {
                                continue;
                            }

                            ImGui::TableNextRow();
                            ImGui::TableNextColumn();
                            ImGui::Text("%lu", process.pid);
                            ImGui::TableNextColumn();
                            ImGui::TextUnformatted(aegisci::ToUtf8(process.process_name).c_str());
                            ImGui::TableNextColumn();
                            ImGui::Text("%llu", process.device_handle_count);
                            ImGui::TableNextColumn();
                            ImGui::Text("%llu", process.ioctl_count);
                            ImGui::TableNextColumn();
                            ImGui::Text("%llu", process.read_count);
                            ImGui::TableNextColumn();
                            ImGui::Text("%llu", process.write_count);
                            ImGui::TableNextColumn();
                            ImGui::Text("%llu", process.private_executable_bytes);
                            ImGui::TableNextColumn();
                            ImGui::Text("%llu", process.mapped_section_bytes);
                        }

                        ImGui::EndTable();
                    }
                    ImGui::EndTabItem();
                }

                if (ImGui::BeginTabItem("Communication")) {
                    if (ImGui::BeginTable("CommTable", 9, ImGuiTableFlags_RowBg | ImGuiTableFlags_Borders | ImGuiTableFlags_ScrollY, ImVec2(0, 650))) {
                        ImGui::TableSetupColumn("Time", ImGuiTableColumnFlags_WidthFixed, 140.0f);
                        ImGui::TableSetupColumn("Kind");
                        ImGui::TableSetupColumn("Driver");
                        ImGui::TableSetupColumn("Process");
                        ImGui::TableSetupColumn("Device");
                        ImGui::TableSetupColumn("IOCTL");
                        ImGui::TableSetupColumn("In");
                        ImGui::TableSetupColumn("Out");
                        ImGui::TableSetupColumn("Summary");
                        ImGui::TableHeadersRow();

                        for (const auto& event : filtered_events) {
                            ImGui::TableNextRow();
                            ImGui::TableNextColumn();
                            ImGui::TextUnformatted(aegisci::ToUtf8(aegisci::FormatTimestamp(event.timestamp)).c_str());
                            ImGui::TableNextColumn();
                            ImGui::TextUnformatted(aegisci::ToUtf8(aegisci::EventKindToString(event.kind)).c_str());
                            ImGui::TableNextColumn();
                            ImGui::TextUnformatted(aegisci::ToUtf8(event.driver_name).c_str());
                            ImGui::TableNextColumn();
                            ImGui::Text("%s (%lu)", aegisci::ToUtf8(event.process_name).c_str(), event.pid);
                            ImGui::TableNextColumn();
                            ImGui::TextWrapped("%s", aegisci::ToUtf8(event.device_path).c_str());
                            ImGui::TableNextColumn();
                            ImGui::TextUnformatted(aegisci::ToUtf8(aegisci::FormatIoctl(event.ioctl_code)).c_str());
                            ImGui::TableNextColumn();
                            ImGui::Text("%lu", event.input_size);
                            ImGui::TableNextColumn();
                            ImGui::Text("%lu", event.output_size);
                            ImGui::TableNextColumn();
                            const auto label = aegisci::ToUtf8(event.summary) + "##event_" + std::to_string(event.id);
                            if (ImGui::Selectable(label.c_str(), state.selected_event_id == event.id, ImGuiSelectableFlags_SpanAllColumns)) {
                                state.selected_event_id = event.id;
                                selected_event = event;
                            }
                        }

                        ImGui::EndTable();
                    }
                    ImGui::EndTabItem();
                }

                if (ImGui::BeginTabItem("Timeline")) {
                    if (ImGui::BeginTable("TimelineTable", 5, ImGuiTableFlags_RowBg | ImGuiTableFlags_Borders | ImGuiTableFlags_ScrollY, ImVec2(0, 650))) {
                        ImGui::TableSetupColumn("Time", ImGuiTableColumnFlags_WidthFixed, 140.0f);
                        ImGui::TableSetupColumn("Source");
                        ImGui::TableSetupColumn("Kind");
                        ImGui::TableSetupColumn("Correlation");
                        ImGui::TableSetupColumn("Detail");
                        ImGui::TableHeadersRow();

                        for (const auto& event : filtered_events) {
                            ImGui::TableNextRow();
                            ImGui::TableNextColumn();
                            ImGui::TextUnformatted(aegisci::ToUtf8(aegisci::FormatTimestamp(event.timestamp)).c_str());
                            ImGui::TableNextColumn();
                            ImGui::TextUnformatted(aegisci::ToUtf8(aegisci::EventSourceToString(event.source)).c_str());
                            ImGui::TableNextColumn();
                            ImGui::TextUnformatted(aegisci::ToUtf8(aegisci::EventKindToString(event.kind)).c_str());
                            ImGui::TableNextColumn();
                            ImGui::Text("%llu", event.correlation_id);
                            ImGui::TableNextColumn();
                            const auto label = aegisci::ToUtf8(event.summary + L" | " + event.detail) + "##timeline_" + std::to_string(event.id);
                            if (ImGui::Selectable(label.c_str(), state.selected_event_id == event.id, ImGuiSelectableFlags_SpanAllColumns)) {
                                state.selected_event_id = event.id;
                                selected_event = event;
                            }
                        }

                        ImGui::EndTable();
                    }
                    ImGui::EndTabItem();
                }

                if (ImGui::BeginTabItem("Raw Events")) {
                    if (ImGui::BeginChild("RawEventsChild", ImVec2(0, 650), true)) {
                        for (const auto& event : filtered_events) {
                            ImGui::Separator();
                            ImGui::TextWrapped(
                                "[%s] %s | driver=%s | process=%s (%lu) | device=%s | ioctl=%s | preview=%zu bytes",
                                aegisci::ToUtf8(aegisci::FormatTimestamp(event.timestamp)).c_str(),
                                aegisci::ToUtf8(aegisci::EventKindToString(event.kind)).c_str(),
                                aegisci::ToUtf8(event.driver_name).c_str(),
                                aegisci::ToUtf8(event.process_name).c_str(),
                                event.pid,
                                aegisci::ToUtf8(event.device_path).c_str(),
                                aegisci::ToUtf8(aegisci::FormatIoctl(event.ioctl_code)).c_str(),
                                event.preview.size());
                            ImGui::TextWrapped("%s", aegisci::ToUtf8(event.detail).c_str());
                        }
                    }
                    ImGui::EndChild();
                    ImGui::EndTabItem();
                }

                ImGui::EndTabBar();
            }

            ImGui::TableNextColumn();
            ImGui::TextUnformatted("Event Details");
            DrawEventDetail(selected_event);
            ImGui::EndTable();
        }

        ImGui::End();

        ImGui::Render();
        constexpr float clear_color[4] = { 0.07f, 0.08f, 0.10f, 1.0f };
        g_context->OMSetRenderTargets(1, &g_main_render_target_view, nullptr);
        g_context->ClearRenderTargetView(g_main_render_target_view, clear_color);
        ImGui_ImplDX11_RenderDrawData(ImGui::GetDrawData());
        g_swap_chain->Present(1, 0);
    }

    inspector.Stop();
    ImGui_ImplDX11_Shutdown();
    ImGui_ImplWin32_Shutdown();
    ImGui::DestroyContext();
    CleanupDeviceD3D();
    DestroyWindow(window);
    UnregisterClassW(window_class.lpszClassName, window_class.hInstance);
    return 0;
}
