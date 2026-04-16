#pragma once
//
// WinDivert static embedding support.
// The DLL code is compiled directly into the exe.
// Only WinDivert64.sys needs to be placed next to the exe.
//

#include <windows.h>
#include "windivert.h"

#include <cstdio>
#include <string>

// Get the directory where the current exe resides
inline std::string get_exe_dir() {
    char path[MAX_PATH]{};
    GetModuleFileNameA(nullptr, path, MAX_PATH);
    std::string s(path);
    auto pos = s.find_last_of("\\/");
    return (pos != std::string::npos) ? s.substr(0, pos) : ".";
}

// Initialize WinDivert and verify .sys driver file exists.
// Returns true on success.
inline bool windivert_init(const std::string& driver_dir = {}) {
    std::string base = driver_dir.empty() ? get_exe_dir() : driver_dir;

    // Remove trailing slash
    while (!base.empty() && (base.back() == '\\' || base.back() == '/'))
        base.pop_back();

    std::string sys_path = base + "\\WinDivert64.sys";

    if (GetFileAttributesA(sys_path.c_str()) == INVALID_FILE_ATTRIBUTES) {
        fprintf(stderr, "[!] Missing: %s\n", sys_path.c_str());
        fprintf(stderr, "[!] Place WinDivert64.sys next to the exe.\n");
        return false;
    }

    // Initialize WinDivert TLS (replaces DllEntry)
    if (!WinDivertInit()) {
        fprintf(stderr, "[!] WinDivertInit failed (TLS allocation error)\n");
        return false;
    }

    printf("[*] WinDivert initialized (static), driver: %s\n", sys_path.c_str());
    return true;
}
