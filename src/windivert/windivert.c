/*
 * windivert.c
 * (C) 2019, all rights reserved,
 *
 * This file is part of WinDivert.
 *
 * Modified for static embedding into ProcessProxy.exe.
 * Changes:
 *   - Removed custom memcpy/memset (conflict with CRT)
 *   - Replaced DllEntry with WinDivertInit() for manual TLS initialization
 *   - module = NULL so GetModuleFileName finds .sys relative to exe
 *
 * Original license: GNU Lesser General Public License v3+ / GNU GPL v2+
 */

#ifndef UNICODE
#define UNICODE
#endif

/* Suppress macro redefinition warnings (ntohs/htons/IPPROTO_* from winsock) */
#ifdef _MSC_VER
#pragma warning(push)
#pragma warning(disable: 4005)
#pragma warning(disable: 4028)
#pragma warning(disable: 4244)
#endif

#include <winsock2.h>
#include <windows.h>
#include <winioctl.h>

#include <stdio.h>
#include <stdlib.h>

#ifndef WINDIVERTEXPORT
#define WINDIVERTEXPORT extern
#endif
#include "windivert.h"
#include "windivert_device.h"

#define WINDIVERT_DRIVER_NAME           L"WinDivert"
#define WINDIVERT_DRIVER32_SYS          L"\\" WINDIVERT_DRIVER_NAME L"32.sys"
#define WINDIVERT_DRIVER64_SYS          L"\\" WINDIVERT_DRIVER_NAME L"64.sys"
#define WINDIVERT_VERSION_MAJOR_MIN     2

#ifndef ERROR_DRIVER_FAILED_PRIOR_UNLOAD
#define ERROR_DRIVER_FAILED_PRIOR_UNLOAD    ((DWORD)654)
#endif

static BOOLEAN WinDivertIsDigit(char c);
static BOOLEAN WinDivertIsXDigit(char c);
static BOOLEAN WinDivertIsSpace(char c);
static BOOLEAN WinDivertIsAlNum(char c);
static char WinDivertToLower(char c);
static BOOLEAN WinDivertStrLen(const wchar_t *s, size_t maxlen,
    size_t *lenptr);
static BOOLEAN WinDivertStrCpy(wchar_t *dst, size_t dstlen,
    const wchar_t *src);
static int WinDivertStrCmp(const char *s, const char *t);
static BOOLEAN WinDivertAToI(const char *str, char **endptr, UINT32 *intptr,
    UINT size);
static BOOLEAN WinDivertAToX(const char *str, char **endptr, UINT32 *intptr,
    UINT size, BOOL prefix);
static UINT32 WinDivertDivTen128(UINT32 *a);

/*
 * Misc.
 */
#ifndef UINT8_MAX
#define UINT8_MAX       0xFF
#endif
#ifndef UINT16_MAX
#define UINT16_MAX      0xFFFF
#endif
#ifndef UINT32_MAX
#define UINT32_MAX      0xFFFFFFFF
#endif

#define IPPROTO_MH      135

/*
 * NOTE: Removed custom memcpy/memset implementations.
 * When compiled as part of an exe with CRT, the CRT versions are used.
 */

#ifdef _MSC_VER
#define WINDIVERT_INLINE    __forceinline
#else
#define WINDIVERT_INLINE    __attribute__((__always_inline__)) inline
#endif

/*
 * Filter interpreter config.
 */
static BOOL WinDivertGetData(const VOID *packet, UINT packet_len, INT min,
    INT max, INT idx, PVOID data, UINT size);
#define WINDIVERT_GET_DATA(packet, packet_len, min, max, index, data, size) \
    WinDivertGetData((packet), (packet_len), (min), (max), (index), (data), \
        (size))

/*
 * Prototypes.
 */
static BOOLEAN WinDivertUse32Bit(void);
static BOOLEAN WinDivertGetDriverFileName(LPWSTR sys_str);
static BOOLEAN WinDivertDriverInstall(VOID);

/*
 * Include the helper API implementation.
 */
#include "windivert_shared.c"
#include "windivert_helper.c"

/*
 * Thread local.
 */
static DWORD windivert_tls_idx = TLS_OUT_OF_INDEXES;

/*
 * Current module handle.
 * NULL = use exe path for driver file lookup.
 * Set via WinDivertSetModule() to use DLL path instead.
 */
static HMODULE module = NULL;

/*
 * Set the module handle for driver file lookup.
 * Call before WinDivertOpen() if .sys is next to a DLL, not the exe.
 */
void WinDivertSetModule(HMODULE hModule)
{
    module = hModule;
}

/*
 * Initialization function - replaces DllEntry.
 * Must be called once before any WinDivert API call.
 * Returns TRUE on success.
 */
BOOL WinDivertInit(void)
{
    if (windivert_tls_idx != TLS_OUT_OF_INDEXES)
        return TRUE;  /* Already initialized */

    windivert_tls_idx = TlsAlloc();
    if (windivert_tls_idx == TLS_OUT_OF_INDEXES)
        return FALSE;

    /* Create event for the calling thread */
    HANDLE event = CreateEvent(NULL, FALSE, FALSE, NULL);
    if (event != NULL)
        TlsSetValue(windivert_tls_idx, (LPVOID)event);

    return TRUE;
}

/*
 * Cleanup function - call before process exit (optional).
 */
void WinDivertCleanup(void)
{
    if (windivert_tls_idx == TLS_OUT_OF_INDEXES)
        return;
    HANDLE event = (HANDLE)TlsGetValue(windivert_tls_idx);
    if (event != NULL)
        CloseHandle(event);
    TlsFree(windivert_tls_idx);
    windivert_tls_idx = TLS_OUT_OF_INDEXES;
}

/*
 * Test if we should use the 32-bit or 64-bit driver.
 */
static BOOLEAN WinDivertUse32Bit(void)
{
    BOOL is_wow64;

    if (sizeof(void *) == sizeof(UINT64))
    {
        return FALSE;
    }
    if (!IsWow64Process(GetCurrentProcess(), &is_wow64))
    {
        // Just guess:
        return FALSE;
    }
    return (is_wow64? FALSE: TRUE);
}

/*
 * Locate the WinDivert driver files.
 */
static BOOLEAN WinDivertGetDriverFileName(LPWSTR sys_str)
{
    size_t dir_len, sys_len;
    BOOLEAN is_32bit;
    char dbg[512];

    OutputDebugStringA("[WinDivert] GetDriverFileName: enter\n");

    is_32bit = WinDivertUse32Bit();
    snprintf(dbg, sizeof(dbg), "[WinDivert] GetDriverFileName: is_32bit=%d, module=%p\n",
        (int)is_32bit, (void*)module);
    OutputDebugStringA(dbg);

    if (is_32bit)
    {
        if (!WinDivertStrLen(WINDIVERT_DRIVER32_SYS, MAX_PATH, &sys_len))
        {
            OutputDebugStringA("[WinDivert] GetDriverFileName: FAIL bad 32-bit sys name\n");
            SetLastError(ERROR_BAD_PATHNAME);
            return FALSE;
        }
    }
    else
    {
        if (!WinDivertStrLen(WINDIVERT_DRIVER64_SYS, MAX_PATH, &sys_len))
        {
            OutputDebugStringA("[WinDivert] GetDriverFileName: FAIL bad 64-bit sys name\n");
            SetLastError(ERROR_BAD_PATHNAME);
            return FALSE;
        }
    }

    dir_len = (size_t)GetModuleFileName(module, sys_str, MAX_PATH);
    snprintf(dbg, sizeof(dbg), "[WinDivert] GetDriverFileName: GetModuleFileName returned len=%zu\n", dir_len);
    OutputDebugStringA(dbg);
    if (dir_len == 0)
    {
        snprintf(dbg, sizeof(dbg), "[WinDivert] GetDriverFileName: FAIL GetModuleFileName err=%lu\n", GetLastError());
        OutputDebugStringA(dbg);
        return FALSE;
    }

    /* Log the wide path as ASCII for debug */
    {
        char narrow[MAX_PATH];
        WideCharToMultiByte(CP_ACP, 0, sys_str, -1, narrow, MAX_PATH, NULL, NULL);
        snprintf(dbg, sizeof(dbg), "[WinDivert] GetDriverFileName: module_path=%s\n", narrow);
        OutputDebugStringA(dbg);
    }

    for (; dir_len > 0 && sys_str[dir_len] != L'\\'; dir_len--)
        ;
    if (sys_str[dir_len] != L'\\' || dir_len + sys_len + 1 >= MAX_PATH)
    {
        OutputDebugStringA("[WinDivert] GetDriverFileName: FAIL bad path after trim\n");
        SetLastError(ERROR_BAD_PATHNAME);
        return FALSE;
    }
    if (!WinDivertStrCpy(sys_str + dir_len, MAX_PATH-dir_len-1,
            (is_32bit? WINDIVERT_DRIVER32_SYS: WINDIVERT_DRIVER64_SYS)))
    {
        OutputDebugStringA("[WinDivert] GetDriverFileName: FAIL StrCpy\n");
        SetLastError(ERROR_BAD_PATHNAME);
        return FALSE;
    }

    {
        char narrow[MAX_PATH];
        WideCharToMultiByte(CP_ACP, 0, sys_str, -1, narrow, MAX_PATH, NULL, NULL);
        snprintf(dbg, sizeof(dbg), "[WinDivert] GetDriverFileName: result=%s\n", narrow);
        OutputDebugStringA(dbg);
    }
    return TRUE;
}

/*
 * Register event log.  It is not an error if this function fails.
 */
static void WinDivertRegisterEventSource(const wchar_t *windivert_sys)
{
    HKEY key;
    size_t len;
    DWORD types = 7;

    if (!WinDivertStrLen(windivert_sys, MAX_PATH, &len))
    {
        return;
    }
    if (RegCreateKeyExA(HKEY_LOCAL_MACHINE,
            "System\\CurrentControlSet\\Services\\EventLog\\System\\WinDivert",
            0, NULL, REG_OPTION_VOLATILE, KEY_SET_VALUE, NULL, &key, NULL)
                != ERROR_SUCCESS)
    {
        return;
    }
    RegSetValueExW(key, L"EventMessageFile", 0, REG_SZ, (LPBYTE)windivert_sys,
            (DWORD)((len + 1) * sizeof(wchar_t)));
    RegSetValueExA(key, "TypesSupported", 0, REG_DWORD, (LPBYTE)&types,
            sizeof(types));
    RegCloseKey(key);
}

/*
 * Install the WinDivert driver.
 */
static BOOLEAN WinDivertDriverInstall(VOID)
{
    DWORD err;
    SC_HANDLE manager = NULL, service = NULL;
    wchar_t windivert_sys[MAX_PATH+1];
    HANDLE mutex = NULL;
    BOOL success = TRUE;
    char dbg[512];

    OutputDebugStringA("[WinDivert] DriverInstall: enter\n");

    mutex = CreateMutex(NULL, FALSE, L"WinDivertDriverInstallMutex");
    if (mutex == NULL)
    {
        snprintf(dbg, sizeof(dbg), "[WinDivert] DriverInstall: CreateMutex failed err=%lu\n", GetLastError());
        OutputDebugStringA(dbg);
        return FALSE;
    }
    switch (WaitForSingleObject(mutex, INFINITE))
    {
        case WAIT_OBJECT_0: case WAIT_ABANDONED:
            break;
        default:
            OutputDebugStringA("[WinDivert] DriverInstall: WaitForSingleObject failed\n");
            return FALSE;
    }

    OutputDebugStringA("[WinDivert] DriverInstall: OpenSCManager\n");
    manager = OpenSCManager(NULL, NULL, SC_MANAGER_ALL_ACCESS);
    if (manager == NULL)
    {
        snprintf(dbg, sizeof(dbg), "[WinDivert] DriverInstall: OpenSCManager FAILED err=%lu\n", GetLastError());
        OutputDebugStringA(dbg);
        goto WinDivertDriverInstallExit;
    }

    OutputDebugStringA("[WinDivert] DriverInstall: GetDriverFileName\n");
    if (!WinDivertGetDriverFileName(windivert_sys))
    {
        snprintf(dbg, sizeof(dbg), "[WinDivert] DriverInstall: GetDriverFileName FAILED err=%lu\n", GetLastError());
        OutputDebugStringA(dbg);
        goto WinDivertDriverInstallExit;
    }

    OutputDebugStringA("[WinDivert] DriverInstall: OpenService (existing?)\n");
    service = OpenService(manager, WINDIVERT_DEVICE_NAME, SERVICE_ALL_ACCESS);
    if (service != NULL)
    {
        /* Service exists — update binary path and start type */
        OutputDebugStringA("[WinDivert] DriverInstall: service exists, reconfiguring\n");
        if (!ChangeServiceConfigW(service,
                SERVICE_KERNEL_DRIVER, SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL,
                windivert_sys, NULL, NULL, NULL, NULL, NULL, NULL))
        {
            snprintf(dbg, sizeof(dbg), "[WinDivert] DriverInstall: ChangeServiceConfig err=%lu\n", GetLastError());
            OutputDebugStringA(dbg);
        }
        goto WinDivertDriverInstallExit;
    }

    OutputDebugStringA("[WinDivert] DriverInstall: CreateService\n");
    service = CreateService(manager, WINDIVERT_DEVICE_NAME,
        WINDIVERT_DEVICE_NAME, SERVICE_ALL_ACCESS, SERVICE_KERNEL_DRIVER,
        SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL, windivert_sys, NULL, NULL,
        NULL, NULL, NULL);
    if (service == NULL)
    {
        snprintf(dbg, sizeof(dbg), "[WinDivert] DriverInstall: CreateService FAILED err=%lu\n", GetLastError());
        OutputDebugStringA(dbg);
        if (GetLastError() == ERROR_SERVICE_EXISTS)
        {
            service = OpenService(manager, WINDIVERT_DEVICE_NAME,
                SERVICE_ALL_ACCESS);
        }
        if (service == NULL)
            goto WinDivertDriverInstallExit;
    }
    else
    {
        WinDivertRegisterEventSource(windivert_sys);
    }

WinDivertDriverInstallExit:

    success = (service != NULL);
    if (service != NULL)
    {
        OutputDebugStringA("[WinDivert] DriverInstall: StartService\n");
        success = StartService(service, 0, NULL);
        if (!success)
        {
            snprintf(dbg, sizeof(dbg), "[WinDivert] DriverInstall: StartService FAILED err=%lu\n", GetLastError());
            OutputDebugStringA(dbg);
            success = (GetLastError() == ERROR_SERVICE_ALREADY_RUNNING);
        }
        else
        {
            OutputDebugStringA("[WinDivert] DriverInstall: StartService OK\n");
        }
    }
    else
    {
        snprintf(dbg, sizeof(dbg), "[WinDivert] DriverInstall: no service handle, err=%lu\n", GetLastError());
        OutputDebugStringA(dbg);
    }

    err = GetLastError();
    if (manager != NULL)
    {
        CloseServiceHandle(manager);
    }
    if (service != NULL)
    {
        CloseServiceHandle(service);
    }
    ReleaseMutex(mutex);
    CloseHandle(mutex);
    SetLastError(err);

    snprintf(dbg, sizeof(dbg), "[WinDivert] DriverInstall: returning success=%d, err=%lu\n", (int)success, err);
    OutputDebugStringA(dbg);
    return success;
}

/*
 * Perform an (overlapped) DeviceIoControl.
 */
static BOOL WinDivertIoControlEx(HANDLE handle, DWORD code,
    PWINDIVERT_IOCTL ioctl, PVOID buf, UINT len, UINT *iolen,
    LPOVERLAPPED overlapped)
{
    BOOL result;
    DWORD iolen0;

    result = DeviceIoControl(handle, code, ioctl, sizeof(WINDIVERT_IOCTL), buf,
        (DWORD)len, &iolen0, overlapped);
    if (result && iolen != NULL)
    {
        *iolen = (UINT)iolen0;
    }
    return result;
}

/*
 * Perform a DeviceIoControl.
 */
static BOOL WinDivertIoControl(HANDLE handle, DWORD code,
    PWINDIVERT_IOCTL ioctl, PVOID buf, UINT len, UINT *iolen)
{
    OVERLAPPED overlapped;
    DWORD iolen0;
    HANDLE event;

    event = (HANDLE)TlsGetValue(windivert_tls_idx);
    if (event == (HANDLE)NULL)
    {
        event = CreateEvent(NULL, FALSE, FALSE, NULL);
        if (event == NULL)
        {
            return FALSE;
        }
        TlsSetValue(windivert_tls_idx, (LPVOID)event);
    }

    memset(&overlapped, 0, sizeof(overlapped));
    overlapped.hEvent = event;
    if (!WinDivertIoControlEx(handle, code, ioctl, buf, len, iolen,
            &overlapped))
    {
        if (GetLastError() != ERROR_IO_PENDING ||
            !GetOverlappedResult(handle, &overlapped, &iolen0, TRUE))
        {
            return FALSE;
        }
        if (iolen != NULL)
        {
            *iolen = (UINT)iolen0;
        }
    }
    return TRUE;
}

/*
 * Open a WinDivert handle.
 */
HANDLE WinDivertOpen(const char *filter, WINDIVERT_LAYER layer, INT16 priority,
    UINT64 flags)
{
    WINDIVERT_FILTER *object;
    UINT obj_len;
    ERROR comp_err;
    DWORD err;
    HANDLE handle, pool;
    UINT64 filter_flags;
    WINDIVERT_IOCTL ioctl;
    WINDIVERT_VERSION version;

    if (sizeof(WINDIVERT_ADDRESS) != 80 ||
        sizeof(WINDIVERT_DATA_NETWORK) != 8 ||
        offsetof(WINDIVERT_DATA_FLOW, Protocol) != 56 ||
        offsetof(WINDIVERT_DATA_SOCKET, Protocol) != 56 ||
        offsetof(WINDIVERT_DATA_REFLECT, Priority) != 24 ||
        sizeof(WINDIVERT_FILTER) != 24 ||
        offsetof(WINDIVERT_ADDRESS, Reserved3) != 16)
    {
        SetLastError(ERROR_INVALID_PARAMETER);
        return INVALID_HANDLE_VALUE;
    }

    switch (layer)
    {
        case WINDIVERT_LAYER_NETWORK:
        case WINDIVERT_LAYER_NETWORK_FORWARD:
        case WINDIVERT_LAYER_FLOW:
        case WINDIVERT_LAYER_SOCKET:
        case WINDIVERT_LAYER_REFLECT:
            break;
        default:
            SetLastError(ERROR_INVALID_PARAMETER);
            return INVALID_HANDLE_VALUE;
    }
    if (!WINDIVERT_FLAGS_VALID(flags))
    {
        SetLastError(ERROR_INVALID_PARAMETER);
        return INVALID_HANDLE_VALUE;
    }

    if (priority < WINDIVERT_PRIORITY_MIN ||
        priority > WINDIVERT_PRIORITY_MAX)
    {
        SetLastError(ERROR_INVALID_PARAMETER);
        return INVALID_HANDLE_VALUE;
    }

    pool = HeapCreate(HEAP_NO_SERIALIZE, WINDIVERT_MIN_POOL_SIZE,
        WINDIVERT_MAX_POOL_SIZE);
    if (pool == NULL)
    {
        return FALSE;
    }
    object = HeapAlloc(pool, 0,
        WINDIVERT_FILTER_MAXLEN * sizeof(WINDIVERT_FILTER));
    if (object == NULL)
    {
        err = GetLastError();
        HeapDestroy(pool);
        SetLastError(err);
        return FALSE;
    }
    comp_err = WinDivertCompileFilter(filter, pool, layer, object, &obj_len);
    if (IS_ERROR(comp_err))
    {
        HeapDestroy(pool);
        SetLastError(ERROR_INVALID_PARAMETER);
        return INVALID_HANDLE_VALUE;
    }
    filter_flags = WinDivertAnalyzeFilter(layer, object, obj_len);

    OutputDebugStringA("[WinDivert] Open: CreateFile device\n");
    handle = CreateFile(L"\\\\.\\" WINDIVERT_DEVICE_NAME,
        GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OVERLAPPED, INVALID_HANDLE_VALUE);
    if (handle == INVALID_HANDLE_VALUE)
    {
        err = GetLastError();
        {
            char dbg[256];
            snprintf(dbg, sizeof(dbg), "[WinDivert] Open: device not found, err=%lu, installing driver\n", err);
            OutputDebugStringA(dbg);
        }
        if (err != ERROR_FILE_NOT_FOUND && err != ERROR_PATH_NOT_FOUND)
        {
            HeapDestroy(pool);
            SetLastError(err);
            return INVALID_HANDLE_VALUE;
        }

        if ((flags & WINDIVERT_FLAG_NO_INSTALL) != 0)
        {
            HeapDestroy(pool);
            SetLastError(ERROR_SERVICE_DOES_NOT_EXIST);
            return INVALID_HANDLE_VALUE;
        }
        SetLastError(0);
        if (!WinDivertDriverInstall())
        {
            err = GetLastError();
            err = (err == 0? ERROR_OPEN_FAILED: err);
            HeapDestroy(pool);
            SetLastError(err);
            return INVALID_HANDLE_VALUE;
        }
        handle = CreateFile(L"\\\\.\\" WINDIVERT_DEVICE_NAME,
            GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OVERLAPPED,
            INVALID_HANDLE_VALUE);
        if (handle == INVALID_HANDLE_VALUE)
        {
            err = GetLastError();
            HeapDestroy(pool);
            SetLastError(err);
            return INVALID_HANDLE_VALUE;
        }
    }

    memset(&ioctl, 0, sizeof(ioctl));
    ioctl.initialize.layer    = layer;
    ioctl.initialize.priority = (INT32)priority + WINDIVERT_PRIORITY_MAX;
    ioctl.initialize.flags    = flags;
    memset(&version, 0, sizeof(version));
    version.magic             = WINDIVERT_MAGIC_DLL;
    version.major             = WINDIVERT_VERSION_MAJOR;
    version.minor             = WINDIVERT_VERSION_MINOR;
    version.bits              = 8 * sizeof(void *);
    if (!WinDivertIoControl(handle, IOCTL_WINDIVERT_INITIALIZE, &ioctl,
            &version, sizeof(version), NULL))
    {
        err = GetLastError();
        CloseHandle(handle);
        HeapDestroy(pool);
        SetLastError(err);
        return INVALID_HANDLE_VALUE;
    }
    if (version.magic != WINDIVERT_MAGIC_SYS ||
        version.major < WINDIVERT_VERSION_MAJOR_MIN)
    {
        CloseHandle(handle);
        HeapDestroy(pool);
        SetLastError(ERROR_DRIVER_FAILED_PRIOR_UNLOAD);
        return INVALID_HANDLE_VALUE;
    }

    memset(&ioctl, 0, sizeof(ioctl));
    ioctl.startup.flags = filter_flags;
    if (!WinDivertIoControl(handle, IOCTL_WINDIVERT_STARTUP, &ioctl,
            object, obj_len * sizeof(WINDIVERT_FILTER), NULL))
    {
        err = GetLastError();
        CloseHandle(handle);
        HeapDestroy(pool);
        SetLastError(err);
        return INVALID_HANDLE_VALUE;
    }
    HeapDestroy(pool);

    return handle;
}

/*
 * Receive a WinDivert packet.
 */
BOOL WinDivertRecv(HANDLE handle, PVOID pPacket, UINT packetLen, UINT *readLen,
    PWINDIVERT_ADDRESS addr)
{
    WINDIVERT_IOCTL ioctl;
    memset(&ioctl, 0, sizeof(ioctl));
    ioctl.recv.addr = (UINT64)(ULONG_PTR)addr;
    ioctl.recv.addr_len_ptr = (UINT64)(ULONG_PTR)NULL;
    return WinDivertIoControl(handle, IOCTL_WINDIVERT_RECV, &ioctl,
        pPacket, packetLen, readLen);
}

/*
 * Receive a WinDivert packet.
 */
BOOL WinDivertRecvEx(HANDLE handle, PVOID pPacket, UINT packetLen,
    UINT *readLen, UINT64 flags, PWINDIVERT_ADDRESS addr, UINT *pAddrLen,
    LPOVERLAPPED overlapped)
{
    WINDIVERT_IOCTL ioctl;
    memset(&ioctl, 0, sizeof(ioctl));
    ioctl.recv.addr = (UINT64)(ULONG_PTR)addr;
    ioctl.recv.addr_len_ptr = (UINT64)(ULONG_PTR)pAddrLen;
    if (flags != 0)
    {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (overlapped == NULL)
    {
        return WinDivertIoControl(handle, IOCTL_WINDIVERT_RECV, &ioctl,
            pPacket, packetLen, readLen);
    }
    else
    {
        return WinDivertIoControlEx(handle, IOCTL_WINDIVERT_RECV, &ioctl,
            pPacket, packetLen, readLen, overlapped);
    }
}

/*
 * Send a WinDivert packet.
 */
BOOL WinDivertSend(HANDLE handle, const VOID *pPacket, UINT packetLen,
    UINT *writeLen, const WINDIVERT_ADDRESS *addr)
{
    WINDIVERT_IOCTL ioctl;
    memset(&ioctl, 0, sizeof(ioctl));
    ioctl.send.addr = (UINT64)(ULONG_PTR)addr;
    ioctl.send.addr_len = sizeof(WINDIVERT_ADDRESS);
    return WinDivertIoControl(handle, IOCTL_WINDIVERT_SEND, &ioctl,
        (PVOID)pPacket, packetLen, writeLen);
}

/*
 * Send a WinDivert packet.
 */
BOOL WinDivertSendEx(HANDLE handle, const VOID *pPacket, UINT packetLen,
    UINT *writeLen, UINT64 flags, const WINDIVERT_ADDRESS *addr, UINT addrLen,
    LPOVERLAPPED overlapped)
{
    WINDIVERT_IOCTL ioctl;
    memset(&ioctl, 0, sizeof(ioctl));
    ioctl.send.addr = (UINT64)(ULONG_PTR)addr;
    ioctl.send.addr_len = addrLen;
    if (flags != 0)
    {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (overlapped == NULL)
    {
        return WinDivertIoControl(handle, IOCTL_WINDIVERT_SEND, &ioctl,
            (PVOID)pPacket, packetLen, writeLen);
    }
    else
    {
        return WinDivertIoControlEx(handle, IOCTL_WINDIVERT_SEND, &ioctl,
            (PVOID)pPacket, packetLen, writeLen, overlapped);
    }
}

/*
 * Shutdown a WinDivert handle.
 */
BOOL WinDivertShutdown(HANDLE handle, WINDIVERT_SHUTDOWN how)
{
    WINDIVERT_IOCTL ioctl;
    memset(&ioctl, 0, sizeof(ioctl));
    ioctl.shutdown.how = (UINT32)how;
    return WinDivertIoControl(handle, IOCTL_WINDIVERT_SHUTDOWN, &ioctl, NULL,
        0, NULL);
}

/*
 * Close a WinDivert handle.
 */
BOOL WinDivertClose(HANDLE handle)
{
    return CloseHandle(handle);
}

/*
 * Set a WinDivert parameter.
 */
BOOL WinDivertSetParam(HANDLE handle, WINDIVERT_PARAM param, UINT64 value)
{
    WINDIVERT_IOCTL ioctl;
    memset(&ioctl, 0, sizeof(ioctl));
    ioctl.set_param.param = (UINT32)param;
    ioctl.set_param.val   = value;
    return WinDivertIoControl(handle, IOCTL_WINDIVERT_SET_PARAM, &ioctl, NULL,
        0, NULL);
}

/*
 * Get a WinDivert parameter.
 */
BOOL WinDivertGetParam(HANDLE handle, WINDIVERT_PARAM param, UINT64 *pValue)
{
    WINDIVERT_IOCTL ioctl;
    memset(&ioctl, 0, sizeof(ioctl));
    ioctl.get_param.param = (UINT32)param;
    return WinDivertIoControl(handle, IOCTL_WINDIVERT_GET_PARAM, &ioctl,
        pValue, sizeof(UINT64), NULL);
}

/*****************************************************************************/
/* REPLACEMENTS                                                              */
/*****************************************************************************/

static BOOLEAN WinDivertIsDigit(char c)
{
    return (c >= '0' && c <= '9');
}

static BOOLEAN WinDivertIsXDigit(char c)
{
    return (c >= '0' && c <= '9') ||
           (c >= 'a' && c <= 'f') ||
           (c >= 'A' && c <= 'F');
}

static BOOLEAN WinDivertIsSpace(char c)
{
    return (c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' ||
            c == '\v');
}

static BOOLEAN WinDivertIsAlNum(char c)
{
    return (c >= 'a' && c <= 'z') ||
           (c >= 'A' && c <= 'Z') ||
           (c >= '0' && c <= '9');
}

static char WinDivertToLower(char c)
{
    if (c >= 'A' && c <= 'Z')
        return 'a' + (c - 'A');
    return c;
}

static BOOLEAN WinDivertStrLen(const wchar_t *s, size_t maxlen,
    size_t *lenptr)
{
    size_t i;
    for (i = 0; s[i]; i++)
    {
        if (i > maxlen)
        {
            return FALSE;
        }
    }
    *lenptr = i;
    return TRUE;
}

static BOOLEAN WinDivertStrCpy(wchar_t *dst, size_t dstlen, const wchar_t *src)
{
    size_t i;
    for (i = 0; src[i]; i++)
    {
        if (i > dstlen)
        {
            return FALSE;
        }
        dst[i] = src[i];
    }
    if (i > dstlen)
    {
        return FALSE;
    }
    dst[i] = src[i];
    return TRUE;
}

static int WinDivertStrCmp(const char *s, const char *t)
{
    int cmp;
    size_t i;
    for (i = 0; ; i++)
    {
        cmp = s[i] - t[i];
        if (cmp != 0)
        {
            return cmp;
        }
        if (s[i] == '\0')
        {
            return 0;
        }
    }
}

static BOOLEAN WinDivertMul128(UINT32 *n, UINT32 m)
{
    UINT64 n64 = (UINT64)n[0] * (UINT64)m;
    n[0] = (UINT32)n64;
    n64 = (UINT64)n[1] * (UINT64)m + (n64 >> 32);
    n[1] = (UINT32)n64;
    n64 = (UINT64)n[2] * (UINT64)m + (n64 >> 32);
    n[2] = (UINT32)n64;
    n64 = (UINT64)n[3] * (UINT64)m + (n64 >> 32);
    n[3] = (UINT32)n64;
    return ((n64 >> 32) == 0);
}

static BOOLEAN WinDivertAdd128(UINT32 *n, UINT32 a)
{
    UINT64 n64 = (UINT64)n[0] + (UINT64)a;
    n[0] = (UINT32)n64;
    n64 = (UINT64)n[1] + (n64 >> 32);
    n[1] = (UINT32)n64;
    n64 = (UINT64)n[2] + (n64 >> 32);
    n[2] = (UINT32)n64;
    n64 = (UINT64)n[3] + (n64 >> 32);
    n[3] = (UINT32)n64;
    return ((n64 >> 32) == 0);
}

static BOOLEAN WinDivertAToI(const char *str, char **endptr, UINT32 *intptr,
    UINT size)
{
    size_t i = 0;
    UINT32 n[4] = {0};
    BOOLEAN result = TRUE;
    for (; str[i] && WinDivertIsDigit(str[i]); i++)
    {
        if (!WinDivertMul128(n, 10) || !WinDivertAdd128(n, str[i] - '0'))
        {
            return FALSE;
        }
    }
    if (i == 0)
    {
        return FALSE;
    }
    if (endptr != NULL)
    {
        *endptr = (char *)str + i;
    }
    for (i = 0; i < size; i++)
    {
        intptr[i] = n[i];
    }
    for (; result && i < size && i < 4; i++)
    {
        result = result && (n[i] == 0);
    }
    return result;
}

static BOOLEAN WinDivertAToX(const char *str, char **endptr, UINT32 *intptr,
    UINT size, BOOL prefix)
{
    size_t i = 0;
    UINT32 n[4] = {0}, dig;
    BOOLEAN result = TRUE;
    if (prefix)
    {
        if (str[i] == '0' && str[i+1] == 'x')
        {
            i += 2;
        }
        else
        {
            return FALSE;
        }
    }
    for (; str[i] && WinDivertIsXDigit(str[i]); i++)
    {
        if (WinDivertIsDigit(str[i]))
        {
            dig = (UINT32)(str[i] - '0');
        }
        else
        {
            dig = (UINT32)(WinDivertToLower(str[i]) - 'a') + 0x0A;
        }
        if (!WinDivertMul128(n, 16) || !WinDivertAdd128(n, dig))
        {
            return FALSE;
        }
    }
    if (i == 0)
    {
        return FALSE;
    }
    if (endptr != NULL)
    {
        *endptr = (char *)str + i;
    }
    for (i = 0; i < size; i++)
    {
        intptr[i] = n[i];
    }
    for (; result && i < size && i < 4; i++)
    {
        result = result && (n[i] == 0);
    }
    return result;
}

/*
 * Divide by 10 and return the remainder.
 */
#define WINDIVERT_BIG_MUL_ROUND(a, c, r, i)                                 \
    do {                                                                    \
        UINT64 t = WINDIVERT_MUL64((UINT64)(a), (UINT64)(c));               \
        UINT k;                                                             \
        for (k = (i); k < 9 && t != 0; k++)                                 \
        {                                                                   \
            UINT64 s = (UINT64)(r)[k] + (t & 0xFFFFFFFF);                   \
            (r)[k] = (UINT32)s;                                             \
            t = (t >> 32) + (s >> 32);                                      \
        }                                                                   \
    } while (FALSE)
static UINT32 WinDivertDivTen128(UINT32 *a)
{
    const UINT32 c[5] =
    {
        0x9999999A, 0x99999999, 0x99999999, 0x99999999, 0x19999999
    };
    UINT32 r[9] = {0}, m[6] = {0};
    UINT i, j;

    for (i = 0; i < 4; i++)
    {
        for (j = 0; j < 5; j++)
        {
            WINDIVERT_BIG_MUL_ROUND(a[i], c[j], r, i+j);
        }
    }

    a[0] = r[5];
    a[1] = r[6];
    a[2] = r[7];
    a[3] = r[8];

    for (i = 0; i < 5; i++)
    {
        WINDIVERT_BIG_MUL_ROUND(r[i], 10, m, i);
    }

    return m[5];
}

#ifdef _MSC_VER
#pragma warning(pop)
#endif
