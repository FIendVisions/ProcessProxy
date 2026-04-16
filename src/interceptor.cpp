#include "interceptor.h"
#include "windivert.h"

#include <thread>
#include <vector>
#include <cstdio>

static HANDLE wd_handle = INVALID_HANDLE_VALUE;
static GlobalState* g_state_ptr = nullptr;

constexpr int NUM_THREADS = 2;

// ---------------------------------------------------------------------------
// Lookup PID for a packet's source, with caching
// ---------------------------------------------------------------------------
static DWORD lookup_pid(uint32_t src_ip, uint16_t src_port) {
    DWORD pid = 0;
    if (g_state_ptr->pid_cache.get(src_port, pid))
        return pid;
    pid = get_tcp_pid(src_ip, src_port);
    if (pid != 0)
        g_state_ptr->pid_cache.put(src_port, pid);
    return pid;
}

// ---------------------------------------------------------------------------
// Packet processing loop  (runs in N threads)
// ---------------------------------------------------------------------------
static void packet_loop() {
    auto& g = *g_state_ptr;
    unsigned char packet[MAXBUF];
    UINT pkt_len;
    WINDIVERT_ADDRESS addr;

    while (g.running.load()) {
        if (!WinDivertRecv(wd_handle, packet, sizeof(packet), &pkt_len, &addr)) {
            if (GetLastError() == ERROR_INVALID_HANDLE) break;
            continue;
        }

        PWINDIVERT_IPHDR    ip_hdr  = nullptr;
        PWINDIVERT_IPV6HDR  ip6_hdr = nullptr;
        PWINDIVERT_TCPHDR   tcp_hdr = nullptr;

        WinDivertHelperParsePacket(packet, pkt_len,
            &ip_hdr, &ip6_hdr, nullptr,
            nullptr, nullptr, &tcp_hdr, nullptr,
            nullptr, nullptr, nullptr, nullptr);

        // Pass through: IPv6 or non-IPv4
        if (!ip_hdr) {
            WinDivertSend(wd_handle, packet, pkt_len, nullptr, &addr);
            continue;
        }
        // Pass through: non-TCP
        if (!tcp_hdr) {
            WinDivertSend(wd_handle, packet, pkt_len, nullptr, &addr);
            continue;
        }

        uint16_t src_port  = ntohs(tcp_hdr->SrcPort);
        uint16_t dst_port  = ntohs(tcp_hdr->DstPort);

        // === Outbound packets ===
        if (addr.Outbound) {

            // --- Case 1: Response from our relay back to the app ---
            if (src_port == g.relay_port) {
                uint32_t orig_ip;
                uint16_t orig_port;
                if (g.nat.get(dst_port, orig_ip, orig_port)) {
                    tcp_hdr->SrcPort = htons(orig_port);
                }

                uint8_t src_oct = (ntohl(ip_hdr->SrcAddr) >> 24) & 0xFF;
                uint8_t dst_oct = (ntohl(ip_hdr->DstAddr) >> 24) & 0xFF;
                if (!(src_oct == 127 && dst_oct == 127)) {
                    uint32_t tmp      = ip_hdr->DstAddr;
                    ip_hdr->DstAddr   = ip_hdr->SrcAddr;
                    ip_hdr->SrcAddr   = tmp;
                    addr.Outbound     = FALSE;
                }

                if (tcp_hdr->Fin || tcp_hdr->Rst)
                    g.nat.remove(dst_port);

                WinDivertHelperCalcChecksums(packet, pkt_len, &addr, 0);
                WinDivertSend(wd_handle, packet, pkt_len, nullptr, &addr);
                continue;
            }

            // --- Case 2: Already-tracked connection (subsequent data) ---
            if (g.nat.contains(src_port)) {
                if (tcp_hdr->Fin || tcp_hdr->Rst)
                    g.nat.remove(src_port);

                tcp_hdr->DstPort = htons(g.relay_port);

                uint8_t src_oct = (ntohl(ip_hdr->SrcAddr) >> 24) & 0xFF;
                uint8_t dst_oct = (ntohl(ip_hdr->DstAddr) >> 24) & 0xFF;
                if (!(src_oct == 127 && dst_oct == 127)) {
                    uint32_t tmp      = ip_hdr->DstAddr;
                    ip_hdr->DstAddr   = ip_hdr->SrcAddr;
                    ip_hdr->SrcAddr   = tmp;
                    addr.Outbound     = FALSE;
                }

                WinDivertHelperCalcChecksums(packet, pkt_len, &addr, 0);
                WinDivertSend(wd_handle, packet, pkt_len, nullptr, &addr);
                continue;
            }

            // --- Case 3: New outbound packet - decide whether to proxy ---
            {
                uint32_t src_ip   = ip_hdr->SrcAddr;
                uint32_t dst_ip   = ip_hdr->DstAddr;

                DWORD pid = lookup_pid(src_ip, src_port);

                if (pid == g.self_pid || pid == 0 || pid != g.target_pid) {
                    WinDivertSend(wd_handle, packet, pkt_len, nullptr, &addr);
                    continue;
                }

                // Skip localhost destinations
                uint8_t dst_oct = (dst_ip >> 0) & 0xFF;
                if (dst_oct == 127) {
                    WinDivertSend(wd_handle, packet, pkt_len, nullptr, &addr);
                    continue;
                }

                if (tcp_hdr->Syn && !tcp_hdr->Ack) {
                    printf("[+] %s:%u -> %s:%u (PID %lu)\n",
                        ip_to_string(src_ip).c_str(), src_port,
                        ip_to_string(dst_ip).c_str(), dst_port, pid);
                }

                g.nat.add(src_port, dst_ip, dst_port);

                tcp_hdr->DstPort = htons(g.relay_port);

                uint8_t src_oct = (ntohl(ip_hdr->SrcAddr) >> 24) & 0xFF;
                uint8_t dst_first = (ntohl(ip_hdr->DstAddr) >> 24) & 0xFF;
                if (src_oct == 127 && dst_first == 127) {
                    // loopback -> loopback: just change port, keep outbound
                } else {
                    uint32_t tmp      = ip_hdr->DstAddr;
                    ip_hdr->DstAddr   = ip_hdr->SrcAddr;
                    ip_hdr->SrcAddr   = tmp;
                    addr.Outbound     = FALSE;
                }

                WinDivertHelperCalcChecksums(packet, pkt_len, &addr, 0);
                WinDivertSend(wd_handle, packet, pkt_len, nullptr, &addr);
                continue;
            }
        }
        // === Inbound packets ===
        else {
            if (dst_port != g.relay_port) {
                WinDivertSend(wd_handle, packet, pkt_len, nullptr, &addr);
                continue;
            }
            WinDivertSend(wd_handle, packet, pkt_len, nullptr, &addr);
        }
    }
}

// ---------------------------------------------------------------------------
// Stale connection / cache cleanup thread
// ---------------------------------------------------------------------------
static void cleanup_loop() {
    auto& g = *g_state_ptr;
    while (g.running.load()) {
        Sleep(10000);
        g.nat.cleanup_stale();
        g.pid_cache.cleanup();
    }
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------
void interceptor_start(GlobalState& g) {
    OutputDebugStringA("[ProcessProxy]   interceptor_start: enter\n");
    g_state_ptr = &g;

    char filter[512];
    snprintf(filter, sizeof(filter),
        "tcp and (outbound or loopback or tcp.DstPort == %u or tcp.SrcPort == %u)",
        g.relay_port, g.relay_port);

    OutputDebugStringA("[ProcessProxy]   interceptor_start: WinDivertOpen\n");
    wd_handle = WinDivertOpen(filter, WINDIVERT_LAYER_NETWORK, 123, 0);
    if (wd_handle == INVALID_HANDLE_VALUE) {
        char dbg[256];
        snprintf(dbg, sizeof(dbg), "[ProcessProxy]   [!] WinDivertOpen failed err=%lu\n", GetLastError());
        OutputDebugStringA(dbg);
        return;
    }
    OutputDebugStringA("[ProcessProxy]   interceptor_start: WinDivertOpen OK\n");

    WinDivertSetParam(wd_handle, WINDIVERT_PARAM_QUEUE_LENGTH, 8192);
    WinDivertSetParam(wd_handle, WINDIVERT_PARAM_QUEUE_TIME, 8);

    OutputDebugStringA("[ProcessProxy]   interceptor_start: spawning packet threads\n");
    std::vector<std::thread> threads;
    for (int i = 0; i < NUM_THREADS; ++i)
        threads.emplace_back(packet_loop);

    std::thread cleaner(cleanup_loop);
    OutputDebugStringA("[ProcessProxy]   interceptor_start: all threads running, waiting\n");

    for (auto& t : threads) t.join();
    cleaner.join();
    OutputDebugStringA("[ProcessProxy]   interceptor_start: all threads joined\n");
}

void interceptor_stop() {
    if (wd_handle != INVALID_HANDLE_VALUE) {
        WinDivertShutdown(wd_handle, WINDIVERT_SHUTDOWN_BOTH);
        WinDivertClose(wd_handle);
        wd_handle = INVALID_HANDLE_VALUE;
    }
}
