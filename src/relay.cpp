#include "relay.h"

#include <thread>
#include <cstdio>
#include <vector>

static SOCKET listen_sock = INVALID_SOCKET;
static GlobalState* g_ptr = nullptr;

// ---------------------------------------------------------------------------
// SOCKS5 handshake: connect through proxy to (dest_ip, dest_port)
// Returns connected proxy socket or INVALID_SOCKET on failure.
// ---------------------------------------------------------------------------
static SOCKET socks5_connect(uint32_t dest_ip, uint16_t dest_port) {
    auto& g = *g_ptr;

    // Resolve proxy address
    uint32_t proxy_addr = resolve_host(g.proxy_host);
    if (proxy_addr == INADDR_NONE) {
        fprintf(stderr, "[!] Cannot resolve proxy host: %s\n", g.proxy_host.c_str());
        return INVALID_SOCKET;
    }

    SOCKET sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (sock == INVALID_SOCKET) return INVALID_SOCKET;

    // TCP tuning
    int nodelay = 1;
    setsockopt(sock, IPPROTO_TCP, TCP_NODELAY, (char*)&nodelay, sizeof(nodelay));
    DWORD timeout = 10000;
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, (char*)&timeout, sizeof(timeout));
    setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, (char*)&timeout, sizeof(timeout));

    sockaddr_in proxy{};
    proxy.sin_family      = AF_INET;
    proxy.sin_addr.s_addr = proxy_addr;
    proxy.sin_port        = htons(g.proxy_port);

    if (connect(sock, (sockaddr*)&proxy, sizeof(proxy)) != 0) {
        fprintf(stderr, "[!] Cannot connect to SOCKS5 proxy %s:%u\n",
            g.proxy_host.c_str(), g.proxy_port);
        closesocket(sock);
        return INVALID_SOCKET;
    }

    // --- SOCKS5 auth negotiation ---
    bool need_auth = !g.proxy_user.empty();
    uint8_t greeting[4];
    int glen;
    if (need_auth) {
        greeting[0] = 0x05; // version
        greeting[1] = 0x02; // 2 methods
        greeting[2] = 0x00; // no auth
        greeting[3] = 0x02; // username/password
        glen = 4;
    } else {
        greeting[0] = 0x05;
        greeting[1] = 0x01;
        greeting[2] = 0x00;
        glen = 3;
    }

    if (send(sock, (char*)greeting, glen, 0) != glen) goto fail;

    {
        uint8_t resp[2];
        if (recv(sock, (char*)resp, 2, 0) != 2) goto fail;
        if (resp[0] != 0x05) goto fail;

        if (resp[1] == 0x02 && need_auth) {
            // Username/password auth (RFC 1929)
            uint8_t auth_buf[515]; // 1+1+255+1+255
            int pos = 0;
            auth_buf[pos++] = 0x01; // sub-negotiation version
            uint8_t ulen = static_cast<uint8_t>(g.proxy_user.size());
            auth_buf[pos++] = ulen;
            memcpy(auth_buf + pos, g.proxy_user.data(), ulen); pos += ulen;
            uint8_t plen = static_cast<uint8_t>(g.proxy_pass.size());
            auth_buf[pos++] = plen;
            memcpy(auth_buf + pos, g.proxy_pass.data(), plen); pos += plen;

            if (send(sock, (char*)auth_buf, pos, 0) != pos) goto fail;

            uint8_t auth_resp[2];
            if (recv(sock, (char*)auth_resp, 2, 0) != 2) goto fail;
            if (auth_resp[1] != 0x00) {
                fprintf(stderr, "[!] SOCKS5 authentication failed\n");
                goto fail;
            }
        } else if (resp[1] != 0x00) {
            fprintf(stderr, "[!] SOCKS5 no acceptable auth method\n");
            goto fail;
        }
    }

    // --- SOCKS5 CONNECT request ---
    {
        uint8_t req[10];
        req[0] = 0x05; // version
        req[1] = 0x01; // CONNECT
        req[2] = 0x00; // reserved
        req[3] = 0x01; // IPv4
        memcpy(req + 4, &dest_ip, 4); // dest IP (already network order)
        uint16_t np = htons(dest_port);
        memcpy(req + 8, &np, 2);

        if (send(sock, (char*)req, 10, 0) != 10) goto fail;

        // Read reply header: VER(1) + REP(1) + RSV(1) + ATYP(1)
        uint8_t reply_hdr[4];
        if (recv(sock, (char*)reply_hdr, 4, 0) != 4) goto fail;
        if (reply_hdr[0] != 0x05 || reply_hdr[1] != 0x00) {
            fprintf(stderr, "[!] SOCKS5 CONNECT failed (reply code %02x)\n", reply_hdr[1]);
            goto fail;
        }
        // Consume remaining BND.ADDR + BND.PORT based on ATYP
        uint8_t discard[260];
        int remain = 0;
        switch (reply_hdr[3]) {
            case 0x01: remain = 4 + 2; break;  // IPv4 + port
            case 0x04: remain = 16 + 2; break; // IPv6 + port
            case 0x03: {                        // Domain: 1-byte len + name + port
                uint8_t dlen;
                if (recv(sock, (char*)&dlen, 1, 0) != 1) goto fail;
                remain = dlen + 2;
                break;
            }
            default: goto fail;
        }
        if (remain > 0 && recv(sock, (char*)discard, remain, 0) != remain)
            goto fail;
    }

    // Reset timeouts for data relay (longer)
    {
        DWORD relay_timeout = 60000;
        setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, (char*)&relay_timeout, sizeof(relay_timeout));
        setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, (char*)&relay_timeout, sizeof(relay_timeout));
    }

    return sock;

fail:
    closesocket(sock);
    return INVALID_SOCKET;
}

// ---------------------------------------------------------------------------
// Bidirectional relay between client and SOCKS5 proxy
// ---------------------------------------------------------------------------
static void data_relay(SOCKET client, SOCKET proxy_sock) {
    char buf[RELAY_BUF_SIZE];

    while (g_ptr->running.load()) {
        fd_set fds;
        FD_ZERO(&fds);
        FD_SET(client, &fds);
        FD_SET(proxy_sock, &fds);

        timeval tv{};
        tv.tv_sec = 0;
        tv.tv_usec = 50000; // 50ms

        int n = select(0, &fds, nullptr, nullptr, &tv);
        if (n <= 0) continue;

        // client → proxy
        if (FD_ISSET(client, &fds)) {
            int r = recv(client, buf, sizeof(buf), 0);
            if (r <= 0) break;
            int sent = 0;
            while (sent < r) {
                int s = send(proxy_sock, buf + sent, r - sent, 0);
                if (s <= 0) goto done;
                sent += s;
            }
        }

        // proxy → client
        if (FD_ISSET(proxy_sock, &fds)) {
            int r = recv(proxy_sock, buf, sizeof(buf), 0);
            if (r <= 0) break;
            int sent = 0;
            while (sent < r) {
                int s = send(client, buf + sent, r - sent, 0);
                if (s <= 0) goto done;
                sent += s;
            }
        }
    }

done:
    shutdown(client, SD_BOTH);
    shutdown(proxy_sock, SD_BOTH);
    closesocket(proxy_sock);
    closesocket(client);
}

// ---------------------------------------------------------------------------
// Per-connection handler
// ---------------------------------------------------------------------------
static void handle_connection(SOCKET client_sock) {
    auto& g = *g_ptr;

    // Determine original destination from NAT table using client's ephemeral port
    sockaddr_in peer{};
    int peer_len = sizeof(peer);
    if (getpeername(client_sock, (sockaddr*)&peer, &peer_len) != 0) {
        closesocket(client_sock);
        return;
    }

    uint16_t client_port = ntohs(peer.sin_port);
    uint32_t orig_ip;
    uint16_t orig_port;

    if (!g.nat.get(client_port, orig_ip, orig_port)) {
        fprintf(stderr, "[-] No NAT entry for port %u\n", client_port);
        closesocket(client_sock);
        return;
    }

    // Connect through SOCKS5 to original destination
    SOCKET proxy_sock = socks5_connect(orig_ip, orig_port);
    if (proxy_sock == INVALID_SOCKET) {
        closesocket(client_sock);
        return;
    }

    // Bidirectional relay
    data_relay(client_sock, proxy_sock);
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------
void relay_start(GlobalState& g) {
    OutputDebugStringA("[ProcessProxy]   relay_start: enter\n");
    g_ptr = &g;

    listen_sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (listen_sock == INVALID_SOCKET) {
        OutputDebugStringA("[ProcessProxy]   [!] relay socket create failed\n");
        return;
    }
    OutputDebugStringA("[ProcessProxy]   relay_start: socket created\n");

    int reuse = 1;
    setsockopt(listen_sock, SOL_SOCKET, SO_REUSEADDR, (char*)&reuse, sizeof(reuse));

    sockaddr_in addr{};
    addr.sin_family      = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_ANY);  // Must be 0.0.0.0 — WinDivert
                                                // swaps IPs so packets arrive at
                                                // the machine's real LAN IP, not 127.0.0.1
    addr.sin_port        = htons(g.relay_port);

    if (bind(listen_sock, (sockaddr*)&addr, sizeof(addr)) != 0) {
        fprintf(stderr, "[!] Failed to bind relay port %u (error %d)\n",
            g.relay_port, WSAGetLastError());
        closesocket(listen_sock);
        listen_sock = INVALID_SOCKET;
        return;
    }

    if (listen(listen_sock, SOMAXCONN) != 0) {
        fprintf(stderr, "[!] listen() failed\n");
        closesocket(listen_sock);
        listen_sock = INVALID_SOCKET;
        return;
    }

    printf("[*] Relay server listening on 0.0.0.0:%u\n", g.relay_port);

    while (g.running.load()) {
        // Use select with timeout so we can check g.running
        fd_set fds;
        FD_ZERO(&fds);
        FD_SET(listen_sock, &fds);

        timeval tv{};
        tv.tv_sec = 1;

        int n = select(0, &fds, nullptr, nullptr, &tv);
        if (n <= 0) continue;

        SOCKET client = accept(listen_sock, nullptr, nullptr);
        if (client == INVALID_SOCKET) continue;

        // Handle each connection in its own thread
        std::thread(handle_connection, client).detach();
    }
}

void relay_stop() {
    if (listen_sock != INVALID_SOCKET) {
        closesocket(listen_sock);
        listen_sock = INVALID_SOCKET;
    }
}
