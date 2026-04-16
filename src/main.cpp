#include "common.h"
#include "windivert_loader.h"
#include "interceptor.h"
#include "relay.h"

#include <tlhelp32.h>
#include <cstdio>
#include <cstdlib>
#include <string>
#include <thread>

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
// Ctrl+C handler
// ---------------------------------------------------------------------------
static BOOL WINAPI ctrl_handler(DWORD type) {
    if (type == CTRL_C_EVENT || type == CTRL_CLOSE_EVENT) {
        printf("\n[*] Shutting down...\n");
        g_state.running.store(false);
        interceptor_stop();
        relay_stop();
        return TRUE;
    }
    return FALSE;
}

// ---------------------------------------------------------------------------
// Usage
// ---------------------------------------------------------------------------
static void print_usage(const char* prog) {
    printf("ProcessProxy - Per-process SOCKS5 transparent proxy (WinDivert)\n\n");
    printf("Usage:\n");
    printf("  %s --pid <PID> --proxy <host:port> [options]\n", prog);
    printf("  %s --name <process.exe> --proxy <host:port> [options]\n\n", prog);
    printf("Options:\n");
    printf("  --pid <PID>            Target process ID\n");
    printf("  --name <name.exe>      Target process name (finds first match)\n");
    printf("  --proxy <host:port>    SOCKS5 proxy address\n");
    printf("  --user <username>      SOCKS5 proxy username (optional)\n");
    printf("  --pass <password>      SOCKS5 proxy password (optional)\n");
    printf("  --relay-port <port>    Local relay port (default: %u)\n", LOCAL_RELAY_PORT);
    printf("  --driver-dir <path>    Directory containing WinDivert64.sys\n");
    printf("                         (default: same directory as this exe)\n");
    printf("  --help                 Show this help\n\n");
    printf("Example:\n");
    printf("  %s --name chrome.exe --proxy 127.0.0.1:1080\n", prog);
    printf("  %s --pid 12345 --proxy socks.example.com:1080 --user admin --pass secret\n", prog);
}

// ---------------------------------------------------------------------------
// main
// ---------------------------------------------------------------------------
int main(int argc, char* argv[]) {
    std::string proc_name;
    DWORD       target_pid = 0;
    std::string proxy_str;
    std::string driver_dir;

    // Parse arguments
    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        auto next = [&]() -> const char* {
            if (i + 1 < argc) return argv[++i];
            fprintf(stderr, "[!] Missing value for %s\n", arg.c_str());
            exit(1);
            return nullptr;
        };

        if (arg == "--pid")         target_pid = std::stoul(next());
        else if (arg == "--name")   proc_name = next();
        else if (arg == "--proxy")  proxy_str = next();
        else if (arg == "--user")   g_state.proxy_user = next();
        else if (arg == "--pass")   g_state.proxy_pass = next();
        else if (arg == "--relay-port") g_state.relay_port = static_cast<uint16_t>(std::stoi(next()));
        else if (arg == "--driver-dir") driver_dir = next();
        else if (arg == "--help" || arg == "-h") { print_usage(argv[0]); return 0; }
        else { fprintf(stderr, "[!] Unknown option: %s\n", arg.c_str()); print_usage(argv[0]); return 1; }
    }

    // Validate
    if (proxy_str.empty()) {
        fprintf(stderr, "[!] --proxy is required\n\n");
        print_usage(argv[0]);
        return 1;
    }
    if (target_pid == 0 && proc_name.empty()) {
        fprintf(stderr, "[!] Either --pid or --name is required\n\n");
        print_usage(argv[0]);
        return 1;
    }

    // Parse proxy address
    if (!parse_host_port(proxy_str, g_state.proxy_host, g_state.proxy_port)) {
        fprintf(stderr, "[!] Invalid proxy address: %s\n", proxy_str.c_str());
        return 1;
    }

    // Initialize WinDivert (static) and verify .sys exists
    if (!windivert_init(driver_dir)) {
        return 1;
    }

    // Initialize Winsock
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        fprintf(stderr, "[!] WSAStartup failed\n");
        return 1;
    }

    // Resolve PID from name
    if (target_pid == 0) {
        target_pid = find_pid_by_name(proc_name);
        if (target_pid == 0) {
            fprintf(stderr, "[!] Process not found: %s\n", proc_name.c_str());
            WSACleanup();
            return 1;
        }
    }

    g_state.target_pid = target_pid;
    g_state.self_pid   = GetCurrentProcessId();
    g_state.running.store(true);

    // Verify target process exists
    HANDLE hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, target_pid);
    if (!hProc) {
        fprintf(stderr, "[!] Cannot access process PID %lu (error %lu)\n",
            target_pid, GetLastError());
        WSACleanup();
        return 1;
    }
    CloseHandle(hProc);

    std::string target_name = get_process_name(target_pid);
    printf("[*] ProcessProxy v1.0\n");
    printf("[*] Target:  %s (PID %lu)\n", target_name.c_str(), target_pid);
    printf("[*] Proxy:   SOCKS5://%s:%u\n", g_state.proxy_host.c_str(), g_state.proxy_port);
    if (!g_state.proxy_user.empty())
        printf("[*] Auth:    %s:***\n", g_state.proxy_user.c_str());
    printf("[*] Relay:   0.0.0.0:%u\n", g_state.relay_port);
    printf("[*] Press Ctrl+C to stop\n\n");

    SetConsoleCtrlHandler(ctrl_handler, TRUE);

    // Start relay server in a separate thread
    std::thread relay_thread([&]() {
        relay_start(g_state);
    });

    Sleep(100);

    // Start interceptor (blocks until stopped)
    interceptor_start(g_state);

    // Cleanup
    g_state.running.store(false);
    relay_stop();
    if (relay_thread.joinable()) relay_thread.join();

    WinDivertCleanup();
    WSACleanup();
    printf("[*] Stopped.\n");
    return 0;
}
