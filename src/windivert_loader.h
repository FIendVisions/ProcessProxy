#pragma once

#include <windows.h>
#include "windivert.h"

#include <cstdio>
#include <string>

inline HMODULE g_dll_module = nullptr;

// Get a usable directory for finding WinDivert64.sys.
// Try DLL module path first; if that fails (shellcode), fall back to exe path.
inline std::string get_module_dir() {
    char path[MAX_PATH]{};

    // Try DLL module handle first
    if (g_dll_module != nullptr) {
        DWORD len = GetModuleFileNameA(g_dll_module, path, MAX_PATH);
        if (len > 0 && len < MAX_PATH) {
            std::string s(path);
            auto pos = s.find_last_of("\\/");
            if (pos != std::string::npos && pos > 0)
                return s.substr(0, pos);
        }
    }

    // Fallback: exe directory
    DWORD len = GetModuleFileNameA(nullptr, path, MAX_PATH);
    if (len > 0 && len < MAX_PATH) {
        std::string s(path);
        auto pos = s.find_last_of("\\/");
        if (pos != std::string::npos)
            return s.substr(0, pos);
    }

    return ".";
}

inline bool windivert_init() {
    OutputDebugStringA("[ProcessProxy]     windivert_init: get_module_dir\n");
    std::string base = get_module_dir();

    char dbg[512];
    snprintf(dbg, sizeof(dbg), "[ProcessProxy]     windivert_init: dir=%s\n", base.c_str());
    OutputDebugStringA(dbg);

    std::string sys_path = base + "\\WinDivert64.sys";

    OutputDebugStringA("[ProcessProxy]     windivert_init: checking .sys exists\n");
    if (GetFileAttributesA(sys_path.c_str()) == INVALID_FILE_ATTRIBUTES) {
        snprintf(dbg, sizeof(dbg), "[ProcessProxy]     [!] Missing: %s\n", sys_path.c_str());
        OutputDebugStringA(dbg);
        return false;
    }

    // Use NULL (exe path) for driver lookup — shellcode has no valid HMODULE
    OutputDebugStringA("[ProcessProxy]     windivert_init: WinDivertSetModule(NULL) for exe-relative .sys\n");
    WinDivertSetModule(nullptr);

    OutputDebugStringA("[ProcessProxy]     windivert_init: WinDivertInit (TLS)\n");
    if (!WinDivertInit()) {
        OutputDebugStringA("[ProcessProxy]     [!] WinDivertInit TLS failed\n");
        return false;
    }

    OutputDebugStringA("[ProcessProxy]     windivert_init: OK\n");
    return true;
}
