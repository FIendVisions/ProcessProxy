#pragma once
//
// Embeds WinDivert.dll + WinDivert64.sys as byte arrays,
// extracts them to a temp directory at runtime, then loads via LoadLibrary.
//

#include <windows.h>
#include "windivert.h"
#include "windivert_dll.h"
#include "windivert_sys.h"

#include <cstdio>
#include <string>

// Function pointer types
using pfn_WinDivertOpen   = HANDLE (WINAPI*)(const char*, WINDIVERT_LAYER, INT16, UINT64);
using pfn_WinDivertRecv   = BOOL   (WINAPI*)(HANDLE, VOID*, UINT, UINT*, WINDIVERT_ADDRESS*);
using pfn_WinDivertSend   = BOOL   (WINAPI*)(HANDLE, const VOID*, UINT, UINT*, const WINDIVERT_ADDRESS*);
using pfn_WinDivertClose  = BOOL   (WINAPI*)(HANDLE);
using pfn_WinDivertShutdown = BOOL (WINAPI*)(HANDLE, WINDIVERT_SHUTDOWN);
using pfn_WinDivertSetParam = BOOL (WINAPI*)(HANDLE, WINDIVERT_PARAM, UINT64);
using pfn_WinDivertHelperParsePacket = BOOL (WINAPI*)(
    const VOID*, UINT, PWINDIVERT_IPHDR*, PWINDIVERT_IPV6HDR*, UINT8*,
    PWINDIVERT_ICMPHDR*, PWINDIVERT_ICMPV6HDR*, PWINDIVERT_TCPHDR*,
    PWINDIVERT_UDPHDR*, PVOID*, UINT*, PVOID*, UINT*);
using pfn_WinDivertHelperCalcChecksums = BOOL (WINAPI*)(VOID*, UINT, WINDIVERT_ADDRESS*, UINT64);

struct WinDivertAPI {
    HMODULE hModule = nullptr;
    pfn_WinDivertOpen                Open = nullptr;
    pfn_WinDivertRecv                Recv = nullptr;
    pfn_WinDivertSend                Send = nullptr;
    pfn_WinDivertClose               Close = nullptr;
    pfn_WinDivertShutdown            Shutdown = nullptr;
    pfn_WinDivertSetParam            SetParam = nullptr;
    pfn_WinDivertHelperParsePacket   ParsePacket = nullptr;
    pfn_WinDivertHelperCalcChecksums CalcChecksums = nullptr;

    std::string extract_dir;  // where DLL+SYS were written

    // Write embedded bytes to file. Returns true on success or if file already exists
    // with correct size.
    static bool write_file(const std::string& path, const unsigned char* data, unsigned int size) {
        // Skip if already exists with correct size
        WIN32_FILE_ATTRIBUTE_DATA fa;
        if (GetFileAttributesExA(path.c_str(), GetFileExInfoStandard, &fa)) {
            if (fa.nFileSizeLow == size && fa.nFileSizeHigh == 0)
                return true;
        }
        HANDLE h = CreateFileA(path.c_str(), GENERIC_WRITE, 0, nullptr,
                               CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (h == INVALID_HANDLE_VALUE) {
            fprintf(stderr, "[!] Cannot create %s (error %lu)\n", path.c_str(), GetLastError());
            return false;
        }
        DWORD written = 0;
        BOOL ok = WriteFile(h, data, size, &written, nullptr);
        CloseHandle(h);
        if (!ok || written != size) {
            fprintf(stderr, "[!] Failed to write %s\n", path.c_str());
            DeleteFileA(path.c_str());
            return false;
        }
        return true;
    }

    // Extract embedded DLL+SYS to a directory and load the DLL.
    // driver_dir: override path. Empty = C:\Users\Public\Downloads
    bool load(const std::string& driver_dir = {}) {
        if (!driver_dir.empty()) {
            extract_dir = driver_dir;
        } else {
            extract_dir = "C:\\Users\\Public\\Downloads";
        }

        // Remove trailing slash for path joining
        while (!extract_dir.empty() &&
               (extract_dir.back() == '\\' || extract_dir.back() == '/'))
            extract_dir.pop_back();

        std::string dll_path = extract_dir + "\\WinDivert.dll";
        std::string sys_path = extract_dir + "\\WinDivert64.sys";

        // Extract files
        printf("[*] Extracting WinDivert to %s\n", extract_dir.c_str());
        if (!write_file(dll_path, kWinDivertDll, kWinDivertDll_size)) return false;
        if (!write_file(sys_path, kWinDivertSys, kWinDivertSys_size)) return false;

        // Tell the OS to also search this directory for dependent DLLs
        // (WinDivert.dll loads WinDivert64.sys from its own directory)
        SetDllDirectoryA(extract_dir.c_str());

        // Load the DLL
        hModule = LoadLibraryA(dll_path.c_str());
        if (!hModule) {
            fprintf(stderr, "[!] LoadLibrary failed for %s (error %lu)\n",
                    dll_path.c_str(), GetLastError());
            return false;
        }

        // Resolve all function pointers
#define LOAD(name) \
    name = reinterpret_cast<pfn_WinDivert##name>( \
        GetProcAddress(hModule, "WinDivert" #name)); \
    if (!name) { fprintf(stderr, "[!] Missing: WinDivert" #name "\n"); return false; }

        LOAD(Open)
        LOAD(Recv)
        LOAD(Send)
        LOAD(Close)
        LOAD(Shutdown)
        LOAD(SetParam)
#undef LOAD

        ParsePacket = reinterpret_cast<pfn_WinDivertHelperParsePacket>(
            GetProcAddress(hModule, "WinDivertHelperParsePacket"));
        CalcChecksums = reinterpret_cast<pfn_WinDivertHelperCalcChecksums>(
            GetProcAddress(hModule, "WinDivertHelperCalcChecksums"));

        if (!ParsePacket || !CalcChecksums) {
            fprintf(stderr, "[!] Missing WinDivert helper exports\n");
            return false;
        }
        return true;
    }

    void unload() {
        if (hModule) {
            FreeLibrary(hModule);
            hModule = nullptr;
        }
    }

    // Optional: clean up extracted files (call after unload + driver stop)
    void cleanup_files() {
        if (extract_dir.empty()) return;
        DeleteFileA((extract_dir + "\\WinDivert.dll").c_str());
        DeleteFileA((extract_dir + "\\WinDivert64.sys").c_str());
    }
};

inline WinDivertAPI g_wd;
