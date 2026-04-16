#pragma once

#include <winsock2.h>
#include <windows.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <tcpmib.h>
#include <psapi.h>

#include <cstdio>
#include <cstdint>
#include <cstring>
#include <string>
#include <mutex>
#include <atomic>
#include <unordered_map>
#include <vector>

#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "iphlpapi.lib")

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------
constexpr uint16_t LOCAL_RELAY_PORT   = 34010;
constexpr size_t   MAXBUF            = 0xFFFF;
constexpr size_t   RELAY_BUF_SIZE    = 131072; // 128 KB relay buffer
constexpr int      CONNECTION_TIMEOUT_SEC = 60;
constexpr int      PID_CACHE_TTL_MS  = 1000;

// ---------------------------------------------------------------------------
// Connection entry (NAT table)
// ---------------------------------------------------------------------------
struct ConnEntry {
    uint32_t orig_dst_ip;
    uint16_t orig_dst_port;
    uint64_t last_activity; // GetTickCount64
};

// ---------------------------------------------------------------------------
// Thread-safe NAT table   key = local ephemeral port
// ---------------------------------------------------------------------------
class NatTable {
public:
    void add(uint16_t local_port, uint32_t orig_ip, uint16_t orig_port) {
        std::lock_guard<std::mutex> lk(mtx_);
        auto& e    = table_[local_port];
        e.orig_dst_ip   = orig_ip;
        e.orig_dst_port  = orig_port;
        e.last_activity  = GetTickCount64();
    }

    bool get(uint16_t local_port, uint32_t& ip, uint16_t& port) {
        std::lock_guard<std::mutex> lk(mtx_);
        auto it = table_.find(local_port);
        if (it == table_.end()) return false;
        it->second.last_activity = GetTickCount64();
        ip   = it->second.orig_dst_ip;
        port = it->second.orig_dst_port;
        return true;
    }

    bool contains(uint16_t local_port) {
        std::lock_guard<std::mutex> lk(mtx_);
        return table_.count(local_port) > 0;
    }

    void remove(uint16_t local_port) {
        std::lock_guard<std::mutex> lk(mtx_);
        table_.erase(local_port);
    }

    void cleanup_stale() {
        std::lock_guard<std::mutex> lk(mtx_);
        uint64_t now = GetTickCount64();
        for (auto it = table_.begin(); it != table_.end(); ) {
            if (now - it->second.last_activity > CONNECTION_TIMEOUT_SEC * 1000ULL)
                it = table_.erase(it);
            else
                ++it;
        }
    }

private:
    std::mutex mtx_;
    std::unordered_map<uint16_t, ConnEntry> table_;
};

// ---------------------------------------------------------------------------
// PID cache  key = local port
// ---------------------------------------------------------------------------
struct PidCacheEntry {
    DWORD   pid;
    DWORD   timestamp; // GetTickCount()
};

class PidCache {
public:
    bool get(uint16_t port, DWORD& pid) {
        std::lock_guard<std::mutex> lk(mtx_);
        auto it = cache_.find(port);
        if (it == cache_.end()) return false;
        if (GetTickCount() - it->second.timestamp > PID_CACHE_TTL_MS) {
            cache_.erase(it);
            return false;
        }
        pid = it->second.pid;
        return true;
    }

    void put(uint16_t port, DWORD pid) {
        std::lock_guard<std::mutex> lk(mtx_);
        cache_[port] = { pid, GetTickCount() };
    }

    void cleanup() {
        std::lock_guard<std::mutex> lk(mtx_);
        DWORD now = GetTickCount();
        for (auto it = cache_.begin(); it != cache_.end(); ) {
            if (now - it->second.timestamp > PID_CACHE_TTL_MS * 10)
                it = cache_.erase(it);
            else
                ++it;
        }
    }

private:
    std::mutex mtx_;
    std::unordered_map<uint16_t, PidCacheEntry> cache_;
};

// ---------------------------------------------------------------------------
// Global shared state
// ---------------------------------------------------------------------------
struct GlobalState {
    std::atomic<bool> running{false};

    // Target
    DWORD   target_pid = 0;

    // SOCKS5 proxy
    std::string proxy_host;
    uint16_t    proxy_port = 0;
    std::string proxy_user;
    std::string proxy_pass;

    // Local relay port
    uint16_t relay_port = LOCAL_RELAY_PORT;

    // Our own PID (to avoid self-proxying)
    DWORD self_pid = 0;

    // Shared tables
    NatTable  nat;
    PidCache  pid_cache;
};

// ---------------------------------------------------------------------------
// Utility: format IPv4 in network byte order to string
// ---------------------------------------------------------------------------
inline std::string ip_to_string(uint32_t ip) {
    char buf[32];
    snprintf(buf, sizeof(buf), "%u.%u.%u.%u",
        (ip >>  0) & 0xFF, (ip >>  8) & 0xFF,
        (ip >> 16) & 0xFF, (ip >> 24) & 0xFF);
    return buf;
}

// ---------------------------------------------------------------------------
// Utility: parse "host:port"
// ---------------------------------------------------------------------------
inline bool parse_host_port(const std::string& s, std::string& host, uint16_t& port) {
    auto pos = s.rfind(':');
    if (pos == std::string::npos) return false;
    host = s.substr(0, pos);
    int p = std::stoi(s.substr(pos + 1));
    if (p <= 0 || p > 65535) return false;
    port = static_cast<uint16_t>(p);
    return true;
}

// ---------------------------------------------------------------------------
// Utility: resolve hostname to IPv4 (network byte order)
// ---------------------------------------------------------------------------
inline uint32_t resolve_host(const std::string& hostname) {
    // Try as dotted IP first
    uint32_t addr = inet_addr(hostname.c_str());
    if (addr != INADDR_NONE) return addr;

    struct addrinfo hints{}, *result = nullptr;
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(hostname.c_str(), nullptr, &hints, &result) != 0 || !result)
        return INADDR_NONE;
    auto* sa = reinterpret_cast<sockaddr_in*>(result->ai_addr);
    addr = sa->sin_addr.s_addr;
    freeaddrinfo(result);
    return addr;
}

// ---------------------------------------------------------------------------
// Utility: get PID that owns a TCP connection (src_ip:src_port)
// ---------------------------------------------------------------------------
inline DWORD get_tcp_pid(uint32_t src_ip, uint16_t src_port) {
    DWORD size = 0;
    GetExtendedTcpTable(nullptr, &size, FALSE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0);
    if (size == 0) return 0;

    std::vector<uint8_t> buf(size);
    if (GetExtendedTcpTable(buf.data(), &size, FALSE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0) != NO_ERROR)
        return 0;

    auto* table = reinterpret_cast<MIB_TCPTABLE_OWNER_PID*>(buf.data());
    for (DWORD i = 0; i < table->dwNumEntries; ++i) {
        auto& row = table->table[i];
        if (row.dwLocalAddr == src_ip && ntohs(static_cast<uint16_t>(row.dwLocalPort)) == src_port)
            return row.dwOwningPid;
    }
    return 0;
}

// ---------------------------------------------------------------------------
// Utility: get process name from PID
// ---------------------------------------------------------------------------
inline std::string get_process_name(DWORD pid) {
    if (pid == 4) return "System";
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!h) return {};
    char name[MAX_PATH]{};
    DWORD len = MAX_PATH;
    QueryFullProcessImageNameA(h, 0, name, &len);
    CloseHandle(h);

    // Extract filename only
    const char* p = strrchr(name, '\\');
    return p ? (p + 1) : name;
}
