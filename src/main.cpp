#include "common.h"
#include "windivert_loader.h"
#include "interceptor.h"
#include "relay.h"

#include <tlhelp32.h>
#include <cstdio>
#include <cstdlib>
#include <string>
#include <thread>

#define DBG(msg) OutputDebugStringA("[ProcessProxy] " msg "\n")

static void dbg_fmt(const char* fmt, ...) {
    char buf[512];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    OutputDebugStringA(buf);
}

static GlobalState g_state;

// ---------------------------------------------------------------------------
// Find PID by process name (case-insensitive)
// ---------------------------------------------------------------------------
static DWORD find_pid_by_name(const std::string& name) {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return 0;

    PROCESSENTRY32 pe{};
    pe.dwSize = sizeof(pe);
    DWORD result = 0;

    if (Process32First(snap, &pe)) {
        do {
            if (_stricmp(pe.szExeFile, name.c_str()) == 0) {
                result = pe.th32ProcessID;
                break;
            }
        } while (Process32Next(snap, &pe));
    }
    CloseHandle(snap);
    return result;
}

// ---------------------------------------------------------------------------
// Exported DLL entry: run()
// ---------------------------------------------------------------------------
extern "C" __declspec(dllexport) int run() {
    DBG(">>> run() entered");

    DBG("  [1] creating std::string for proc_name");
    std::string proc_name  = "Telegram.exe";
    DBG("  [2] creating std::string for proxy_str");
    std::string proxy_str  = "192.168.50.127:10808";

    DBG("  [3] parse_host_port");
    if (!parse_host_port(proxy_str, g_state.proxy_host, g_state.proxy_port)) {
        DBG("  [!] parse_host_port failed");
        return 1;
    }
    dbg_fmt("[ProcessProxy]   [3] proxy=%s:%u\n", g_state.proxy_host.c_str(), g_state.proxy_port);

    DBG("  [4] windivert_init");
    if (!windivert_init()) {
        DBG("  [!] windivert_init failed");
        return 1;
    }

    DBG("  [5] WSAStartup");
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        DBG("  [!] WSAStartup failed");
        return 1;
    }

    DBG("  [6] find_pid_by_name");
    DWORD target_pid = find_pid_by_name(proc_name);
    if (target_pid == 0) {
        DBG("  [!] process not found");
        WSACleanup();
        return 1;
    }
    dbg_fmt("[ProcessProxy]   [6] target PID=%lu\n", target_pid);

    g_state.target_pid = target_pid;
    g_state.self_pid   = GetCurrentProcessId();
    g_state.running.store(true);

    DBG("  [7] OpenProcess verify");
    HANDLE hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, target_pid);
    if (!hProc) {
        dbg_fmt("[ProcessProxy]   [!] OpenProcess failed, err=%lu\n", GetLastError());
        WSACleanup();
        return 1;
    }
    CloseHandle(hProc);

    DBG("  [8] starting relay thread");
    std::thread relay_thread([&]() {
        DBG("  [relay] thread started");
        relay_start(g_state);
        DBG("  [relay] thread exiting");
    });

    Sleep(100);

    DBG("  [9] starting interceptor (blocking)");
    interceptor_start(g_state);

    DBG("  [10] cleanup");
    g_state.running.store(false);
    relay_stop();
    if (relay_thread.joinable()) relay_thread.join();

    WinDivertCleanup();
    WSACleanup();
    DBG("<<< run() finished");
    return 0;
}

// ---------------------------------------------------------------------------
// Exported: stop()
// ---------------------------------------------------------------------------
extern "C" __declspec(dllexport) void stop() {
    DBG(">>> stop() called");
    g_state.running.store(false);
    interceptor_stop();
    relay_stop();
}

// ---------------------------------------------------------------------------
// DllMain
// ---------------------------------------------------------------------------
static DWORD WINAPI run_thread(LPVOID) {
    DBG(">>> run_thread started");
    run();
    DBG("<<< run_thread finished");
    return 0;
}

BOOL APIENTRY DllMain(HMODULE hModule, DWORD reason, LPVOID reserved) {
    (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) {
        DBG(">>> DllMain DLL_PROCESS_ATTACH");
        g_dll_module = hModule;
        DisableThreadLibraryCalls(hModule);
        HANDLE h = CreateThread(NULL, 0, run_thread, NULL, 0, NULL);
        if (h) {
            DBG("  CreateThread OK, waiting for run_thread...");
            WaitForSingleObject(h, INFINITE);
            CloseHandle(h);
        } else {
            DBG("  [!] CreateThread FAILED, calling run() directly");
            run();
        }
        DBG("<<< DllMain DLL_PROCESS_ATTACH done");
    }
    return TRUE;
}
