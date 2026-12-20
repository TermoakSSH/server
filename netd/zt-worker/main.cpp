// termoak-zt-worker: isolated per-network ZeroTier child process spawned by
// termoak-netd. Because libzt runs a single ZeroTier node per OS process,
// spawning one worker per network guarantees strict per-user/per-network
// isolation (separate identity, lwIP stack, routes and memory space).
//
// Protocol on --socket (Unix stream socket, 0600, one JSON line in/out):
//   {"op":"status"}
//   {"op":"dial","host":"10.147.20.5","port":22,"timeout_ms":20000}
//     -> {"ok":true}\n followed by raw bidirectional TCP stream
//   {"op":"stop"}
//     -> {"ok":true}\n and orderly shutdown

#include <ZeroTierSockets.h>

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>
#ifdef __linux__
#include <sys/prctl.h>
#endif

#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <mutex>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#ifndef TERMOAK_ZT_WORKER_VERSION
#define TERMOAK_ZT_WORKER_VERSION "dev"
#endif

namespace {

std::atomic<bool> g_stopping{false};
std::atomic<bool> g_node_up{false};
std::atomic<bool> g_node_online{false};
std::atomic<bool> g_joined{false};
std::atomic<bool> g_fatal{false};
std::atomic<int> g_event_net_status{-1};
std::atomic<uint64_t> g_node_id{0};
std::atomic<uint64_t> g_rx_bytes{0};
std::atomic<uint64_t> g_tx_bytes{0};

std::mutex g_err_mu;
std::string g_last_error;

uint64_t g_nwid = 0;
std::string g_socket_path;

void set_error(const std::string& msg) {
    std::lock_guard<std::mutex> lk(g_err_mu);
    g_last_error = msg;
}

std::string get_error() {
    std::lock_guard<std::mutex> lk(g_err_mu);
    return g_last_error;
}

void on_signal(int) {
    g_stopping.store(true);
}

void on_zt_event(void* raw) {
    auto* msg = static_cast<zts_event_msg_t*>(raw);
    if (!msg) return;
    switch (msg->event_code) {
        case ZTS_EVENT_NODE_UP:
            g_node_up.store(true);
            if (msg->node && msg->node->node_id != 0) {
                g_node_id.store(msg->node->node_id);
            }
            break;
        case ZTS_EVENT_NODE_ONLINE:
            g_node_online.store(true);
            if (msg->node && msg->node->node_id != 0) {
                g_node_id.store(msg->node->node_id);
            }
            break;
        case ZTS_EVENT_NODE_OFFLINE:
            g_node_online.store(false);
            break;
        case ZTS_EVENT_NODE_FATAL_ERROR:
            g_fatal.store(true);
            set_error("ZeroTier node encountered a fatal error");
            break;
        case ZTS_EVENT_NETWORK_OK:
            g_event_net_status.store(ZTS_NETWORK_STATUS_OK);
            break;
        case ZTS_EVENT_NETWORK_ACCESS_DENIED:
            g_event_net_status.store(ZTS_NETWORK_STATUS_ACCESS_DENIED);
            break;
        case ZTS_EVENT_NETWORK_NOT_FOUND:
            g_event_net_status.store(ZTS_NETWORK_STATUS_NOT_FOUND);
            break;
        case ZTS_EVENT_NETWORK_CLIENT_TOO_OLD:
            g_event_net_status.store(ZTS_NETWORK_STATUS_CLIENT_TOO_OLD);
            break;
        case ZTS_EVENT_NETWORK_REQ_CONFIG:
            g_event_net_status.store(ZTS_NETWORK_STATUS_REQUESTING_CONFIGURATION);
            break;
        default:
            break;
    }
}

// --- Minimal JSON helpers (requests come from Go's encoding/json) ------------

std::string json_escape(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 2);
    out.push_back('"');
    for (unsigned char c : s) {
        switch (c) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", c);
                    out += buf;
                } else {
                    out.push_back(static_cast<char>(c));
                }
        }
    }
    out.push_back('"');
    return out;
}

bool json_get_string(const std::string& json, const std::string& key, std::string& out) {
    std::string needle = "\"" + key + "\"";
    size_t pos = json.find(needle);
    if (pos == std::string::npos) return false;
    pos = json.find(':', pos + needle.size());
    if (pos == std::string::npos) return false;
    pos++;
    while (pos < json.size() && (json[pos] == ' ' || json[pos] == '\t')) pos++;
    if (pos >= json.size() || json[pos] != '"') return false;
    pos++;
    std::string val;
    while (pos < json.size() && json[pos] != '"') {
        if (json[pos] == '\\' && pos + 1 < json.size()) {
            pos++;
            switch (json[pos]) {
                case '"':  val.push_back('"'); break;
                case '\\': val.push_back('\\'); break;
                case '/':  val.push_back('/'); break;
                case 'n':  val.push_back('\n'); break;
                case 'r':  val.push_back('\r'); break;
                case 't':  val.push_back('\t'); break;
                default:   val.push_back(json[pos]); break;
            }
        } else {
            val.push_back(json[pos]);
        }
        pos++;
    }
    if (pos >= json.size() || json[pos] != '"') return false;
    out = val;
    return true;
}

bool json_get_int64(const std::string& json, const std::string& key, int64_t& out) {
    std::string needle = "\"" + key + "\"";
    size_t pos = json.find(needle);
    if (pos == std::string::npos) return false;
    pos = json.find(':', pos + needle.size());
    if (pos == std::string::npos) return false;
    pos++;
    while (pos < json.size() && (json[pos] == ' ' || json[pos] == '\t')) pos++;
    if (pos >= json.size()) return false;
    char* end = nullptr;
    long long v = std::strtoll(json.c_str() + pos, &end, 10);
    if (end == json.c_str() + pos) return false;
    out = static_cast<int64_t>(v);
    return true;
}

// --- Socket I/O helpers ------------------------------------------------------

bool write_all_unix(int fd, const char* data, size_t len) {
    size_t off = 0;
    while (off < len) {
        ssize_t n = ::send(fd, data + off, len - off, MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (n == 0) return false;
        off += static_cast<size_t>(n);
    }
    return true;
}

bool write_line(int fd, const std::string& line) {
    std::string s = line;
    if (s.empty() || s.back() != '\n') s.push_back('\n');
    return write_all_unix(fd, s.data(), s.size());
}

bool read_line(int fd, std::string& out, int timeout_ms) {
    out.clear();
    constexpr size_t kMaxLine = 65536;
    char ch = 0;
    while (out.size() < kMaxLine) {
        struct pollfd pfd{};
        pfd.fd = fd;
        pfd.events = POLLIN;
        int pr = ::poll(&pfd, 1, timeout_ms);
        if (pr < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (pr == 0) return false;
        ssize_t n = ::recv(fd, &ch, 1, 0);
        if (n <= 0) {
            if (n < 0 && errno == EINTR) continue;
            return !out.empty();
        }
        if (ch == '\n') return true;
        if (ch != '\r') out.push_back(ch);
    }
    return false;
}

const char* net_status_str(int st) {
    switch (st) {
        case ZTS_NETWORK_STATUS_REQUESTING_CONFIGURATION: return "REQUESTING_CONFIGURATION";
        case ZTS_NETWORK_STATUS_OK:                       return "OK";
        case ZTS_NETWORK_STATUS_ACCESS_DENIED:            return "ACCESS_DENIED";
        case ZTS_NETWORK_STATUS_NOT_FOUND:                return "NOT_FOUND";
        case ZTS_NETWORK_STATUS_PORT_ERROR:               return "PORT_ERROR";
        case ZTS_NETWORK_STATUS_CLIENT_TOO_OLD:           return "CLIENT_TOO_OLD";
        default:                                          return "STARTING";
    }
}

std::string zts_errno_str(int err) {
    switch (err) {
        case ZTS_ECONNREFUSED: return "connection refused";
        case ZTS_ETIMEDOUT:    return "connection timed out";
        case ZTS_EHOSTUNREACH: return "no route to host";
        case ZTS_ENETUNREACH:  return "network unreachable";
        case ZTS_ENETDOWN:     return "network is down";
        case ZTS_ECONNRESET:   return "connection reset by peer";
        case ZTS_ECONNABORTED: return "connection aborted";
        case ZTS_EINVAL:       return "invalid address or port";
        case ZTS_ENOMEM:
        case ZTS_ENOBUFS:      return "out of socket buffers";
        default:               return "socket error (" + std::to_string(err) + ")";
    }
}

std::string build_status_json() {
    uint64_t nid = g_node_id.load();
    if (nid == 0) {
        nid = zts_node_get_id();
        if (nid != 0) g_node_id.store(nid);
    }
    char nid_buf[32] = {0};
    if (nid != 0) {
        std::snprintf(nid_buf, sizeof(nid_buf), "%010llx", static_cast<unsigned long long>(nid));
    }

    bool online = (zts_node_is_online() == 1) || g_node_online.load();
    bool joined = g_joined.load();
    bool ready = joined && (zts_net_transport_is_ready(g_nwid) == 1);

    int st = -1;
    if (joined) {
        st = zts_net_get_status(g_nwid);
        if (st < 0) st = g_event_net_status.load();
    }

    std::string net_name;
    if (joined) {
        char nbuf[ZTS_MAX_NETWORK_SHORT_NAME_LENGTH + 1] = {0};
        if (zts_net_get_name(g_nwid, nbuf, sizeof(nbuf)) == ZTS_ERR_OK) {
            net_name = nbuf;
        }
    }

    std::vector<std::string> addrs;
    std::vector<std::string> routes;
    if (joined) {
        if (zts_core_lock_obtain() == ZTS_ERR_OK) {
            int acount = zts_core_query_addr_count(g_nwid);
            for (int i = 0; i < acount && i < ZTS_MAX_ASSIGNED_ADDRESSES; i++) {
                char abuf[ZTS_IP_MAX_STR_LEN + 8] = {0};
                if (zts_core_query_addr(g_nwid, static_cast<unsigned int>(i), abuf, sizeof(abuf)) == ZTS_ERR_OK && abuf[0] != '\0') {
                    addrs.emplace_back(abuf);
                }
            }
            int rcount = zts_core_query_route_count(g_nwid);
            for (int i = 0; i < rcount && i < ZTS_MAX_NETWORK_ROUTES; i++) {
                char target[ZTS_IP_MAX_STR_LEN + 8] = {0};
                char via[ZTS_IP_MAX_STR_LEN + 8] = {0};
                uint16_t flags = 0;
                uint16_t metric = 0;
                if (zts_core_query_route(g_nwid, static_cast<unsigned int>(i), target, via, sizeof(target), &flags, &metric) == ZTS_ERR_OK && target[0] != '\0') {
                    routes.emplace_back(target);
                }
            }
            zts_core_lock_release();
        }
        if (addrs.empty()) {
            char abuf[ZTS_IP_MAX_STR_LEN] = {0};
            if (zts_addr_get_str(g_nwid, ZTS_AF_INET, abuf, sizeof(abuf)) == ZTS_ERR_OK && abuf[0] != '\0') {
                addrs.emplace_back(abuf);
            }
            std::memset(abuf, 0, sizeof(abuf));
            if (zts_addr_get_str(g_nwid, ZTS_AF_INET6, abuf, sizeof(abuf)) == ZTS_ERR_OK && abuf[0] != '\0') {
                addrs.emplace_back(abuf);
            }
        }
    }

    std::ostringstream os;
    os << "{\"ok\":true"
       << ",\"node_online\":" << (online ? "true" : "false")
       << ",\"node_id\":" << json_escape(nid_buf)
       << ",\"net_status\":" << json_escape(net_status_str(st))
       << ",\"transport_ready\":" << (ready ? "true" : "false")
       << ",\"net_name\":" << json_escape(net_name)
       << ",\"addresses\":[";
    for (size_t i = 0; i < addrs.size(); i++) {
        if (i) os << ',';
        os << json_escape(addrs[i]);
    }
    os << "],\"routes\":[";
    for (size_t i = 0; i < routes.size(); i++) {
        if (i) os << ',';
        os << json_escape(routes[i]);
    }
    os << "],\"rx_bytes\":" << g_rx_bytes.load()
       << ",\"tx_bytes\":" << g_tx_bytes.load()
       << ",\"fatal\":" << (g_fatal.load() ? "true" : "false")
       << ",\"error\":" << json_escape(get_error())
       << "}";
    return os.str();
}

void handle_dial(int ufd, const std::string& host, int port, int64_t timeout_ms) {
    if (host.empty() || port < 1 || port > 65535) {
        write_line(ufd, "{\"ok\":false,\"code\":\"invalid\",\"message\":\"invalid host or port\"}");
        return;
    }
    if (timeout_ms <= 0) timeout_ms = 20000;
    if (timeout_ms > 120000) timeout_ms = 120000;

    if (!g_joined.load() || zts_net_transport_is_ready(g_nwid) != 1) {
        int st = g_joined.load() ? zts_net_get_status(g_nwid) : -1;
        if (st == ZTS_NETWORK_STATUS_ACCESS_DENIED) {
            write_line(ufd, "{\"ok\":false,\"code\":\"needs_auth\",\"auth\":\"approval\",\"message\":\"the ZeroTier node is not authorized on this network\"}");
        } else {
            write_line(ufd, "{\"ok\":false,\"code\":\"dial_failed\",\"message\":\"the ZeroTier network transport is not ready yet\"}");
        }
        return;
    }

    int family = zts_util_get_ip_family(host.c_str());
    if (family != ZTS_AF_INET && family != ZTS_AF_INET6) {
        write_line(ufd, "{\"ok\":false,\"code\":\"dial_failed\",\"message\":" +
                   json_escape("ZeroTier requires an IP address (got \"" + host + "\")") + "}");
        return;
    }

    struct zts_sockaddr_storage ss{};
    zts_socklen_t addrlen = sizeof(ss);
    if (zts_util_ipstr_to_saddr(host.c_str(), static_cast<unsigned short>(port),
                                reinterpret_cast<struct zts_sockaddr*>(&ss), &addrlen) != ZTS_ERR_OK) {
        write_line(ufd, "{\"ok\":false,\"code\":\"dial_failed\",\"message\":\"could not parse target IP address\"}");
        return;
    }

    int zfd = zts_bsd_socket(family, ZTS_SOCK_STREAM, 0);
    if (zfd < 0) {
        write_line(ufd, "{\"ok\":false,\"code\":\"dial_failed\",\"message\":" +
                   json_escape("could not create ZeroTier socket: " + zts_errno_str(zts_errno)) + "}");
        return;
    }

    zts_set_blocking(zfd, 0);
    int rc = zts_bsd_connect(zfd, reinterpret_cast<const struct zts_sockaddr*>(&ss), addrlen);
    if (rc < 0) {
        int err = zts_errno;
        if (err == ZTS_EINPROGRESS || err == ZTS_EAGAIN) {
            auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
            bool connected = false;
            while (!g_stopping.load()) {
                auto now = std::chrono::steady_clock::now();
                if (now >= deadline) {
                    zts_close(zfd);
                    write_line(ufd, "{\"ok\":false,\"code\":\"timeout\",\"message\":\"connection timed out inside ZeroTier network\"}");
                    return;
                }
                int wait_ms = static_cast<int>(
                    std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count());
                if (wait_ms > 250) wait_ms = 250;
                struct zts_pollfd pfd{};
                pfd.fd = zfd;
                pfd.events = ZTS_POLLOUT | ZTS_POLLERR | ZTS_POLLHUP;
                int pr = zts_bsd_poll(&pfd, 1, wait_ms);
                if (pr > 0) {
                    int so_err = zts_get_last_socket_error(zfd);
                    if (so_err != 0) {
                        zts_close(zfd);
                        std::string code = (so_err == ZTS_ETIMEDOUT) ? "timeout" : "dial_failed";
                        write_line(ufd, "{\"ok\":false,\"code\":" + json_escape(code) +
                                   ",\"message\":" + json_escape(zts_errno_str(so_err)) + "}");
                        return;
                    }
                    connected = true;
                    break;
                }
                if (pr < 0) {
                    int pe = zts_errno;
                    zts_close(zfd);
                    write_line(ufd, "{\"ok\":false,\"code\":\"dial_failed\",\"message\":" +
                               json_escape(zts_errno_str(pe)) + "}");
                    return;
                }
            }
            if (!connected) {
                zts_close(zfd);
                write_line(ufd, "{\"ok\":false,\"code\":\"dial_failed\",\"message\":\"worker is stopping\"}");
                return;
            }
        } else {
            zts_close(zfd);
            std::string code = (err == ZTS_ETIMEDOUT) ? "timeout" : "dial_failed";
            write_line(ufd, "{\"ok\":false,\"code\":" + json_escape(code) +
                       ",\"message\":" + json_escape(zts_errno_str(err)) + "}");
            return;
        }
    }

    zts_set_blocking(zfd, 1);
    zts_set_no_delay(zfd, 1);
    zts_set_keepalive(zfd, 1);

    if (!write_line(ufd, "{\"ok\":true}")) {
        zts_close(zfd);
        return;
    }

    // Bidirectional bridge with half-close support. Both threads stop cleanly
    // before zts_close(zfd) runs so lwIP never sees concurrent close+read.
    std::atomic<bool> abort_bridge{false};

    std::thread u2z([&]() {
        std::vector<char> buf(32768);
        while (!g_stopping.load() && !abort_bridge.load()) {
            struct pollfd pfd{};
            pfd.fd = ufd;
            pfd.events = POLLIN;
            int pr = ::poll(&pfd, 1, 200);
            if (pr < 0) {
                if (errno == EINTR) continue;
                abort_bridge.store(true);
                break;
            }
            if (pr == 0) continue;
            ssize_t n = ::recv(ufd, buf.data(), buf.size(), 0);
            if (n < 0) {
                if (errno == EINTR) continue;
                abort_bridge.store(true);
                break;
            }
            if (n == 0) {
                zts_shutdown_wr(zfd);
                break;
            }
            size_t off = 0;
            while (off < static_cast<size_t>(n)) {
                ssize_t w = zts_write(zfd, buf.data() + off, static_cast<size_t>(n) - off);
                if (w <= 0) {
                    abort_bridge.store(true);
                    break;
                }
                off += static_cast<size_t>(w);
                g_tx_bytes.fetch_add(static_cast<uint64_t>(w), std::memory_order_relaxed);
            }
            if (abort_bridge.load()) break;
        }
    });

    {
        std::vector<char> buf(32768);
        while (!g_stopping.load() && !abort_bridge.load()) {
            struct zts_pollfd pfd{};
            pfd.fd = zfd;
            pfd.events = ZTS_POLLIN | ZTS_POLLERR | ZTS_POLLHUP;
            int pr = zts_bsd_poll(&pfd, 1, 200);
            if (pr < 0) {
                abort_bridge.store(true);
                break;
            }
            if (pr == 0) continue;
            ssize_t n = zts_read(zfd, buf.data(), buf.size());
            if (n < 0) {
                if (zts_errno == ZTS_EAGAIN) continue;
                abort_bridge.store(true);
                break;
            }
            if (n == 0) {
                ::shutdown(ufd, SHUT_WR);
                break;
            }
            if (!write_all_unix(ufd, buf.data(), static_cast<size_t>(n))) {
                abort_bridge.store(true);
                break;
            }
            g_rx_bytes.fetch_add(static_cast<uint64_t>(n), std::memory_order_relaxed);
        }
    }

    u2z.join();
    zts_close(zfd);
}

void handle_conn(int ufd) {
    std::string line;
    if (!read_line(ufd, line, 10000)) {
        ::close(ufd);
        return;
    }
    std::string op;
    if (!json_get_string(line, "op", op)) {
        write_line(ufd, "{\"ok\":false,\"code\":\"invalid\",\"message\":\"missing op\"}");
        ::close(ufd);
        return;
    }
    if (op == "status") {
        write_line(ufd, build_status_json());
    } else if (op == "stop") {
        write_line(ufd, "{\"ok\":true}");
        g_stopping.store(true);
    } else if (op == "dial") {
        std::string host;
        int64_t port = 0;
        int64_t timeout_ms = 20000;
        json_get_string(line, "host", host);
        json_get_int64(line, "port", port);
        json_get_int64(line, "timeout_ms", timeout_ms);
        handle_dial(ufd, host, static_cast<int>(port), timeout_ms);
    } else {
        write_line(ufd, "{\"ok\":false,\"code\":\"invalid\",\"message\":\"unknown op\"}");
    }
    ::close(ufd);
}

bool parse_nwid(const std::string& hex, uint64_t& out) {
    if (hex.size() != 16) return false;
    uint64_t v = 0;
    for (char c : hex) {
        v <<= 4;
        if (c >= '0' && c <= '9') v |= static_cast<uint64_t>(c - '0');
        else if (c >= 'a' && c <= 'f') v |= static_cast<uint64_t>(c - 'a' + 10);
        else if (c >= 'A' && c <= 'F') v |= static_cast<uint64_t>(c - 'A' + 10);
        else return false;
    }
    out = v;
    return true;
}

}  // namespace

int main(int argc, char** argv) {
    std::string state_dir;
    std::string nwid_hex;
    std::string roots_path;

    for (int i = 1; i < argc; i++) {
        std::string a = argv[i];
        if (a == "--version" || a == "-V" || a == "version") {
            std::printf("termoak-zt-worker %s (libzt 1.8.10)\n", TERMOAK_ZT_WORKER_VERSION);
            return 0;
        } else if (a == "--socket" && i + 1 < argc) {
            g_socket_path = argv[++i];
        } else if (a == "--state" && i + 1 < argc) {
            state_dir = argv[++i];
        } else if (a == "--network" && i + 1 < argc) {
            nwid_hex = argv[++i];
        } else if (a == "--roots" && i + 1 < argc) {
            roots_path = argv[++i];
        } else {
            std::fprintf(stderr, "termoak-zt-worker: unknown or incomplete flag %s\n", a.c_str());
            return 2;
        }
    }

    if (g_socket_path.empty() || state_dir.empty() || !parse_nwid(nwid_hex, g_nwid)) {
        std::fprintf(stderr, "usage: termoak-zt-worker --socket PATH --state DIR --network 16HEX [--roots FILE]\n");
        return 2;
    }

    ::signal(SIGPIPE, SIG_IGN);
    ::signal(SIGTERM, on_signal);
    ::signal(SIGINT, on_signal);
#ifdef __linux__
    pid_t orig_ppid = ::getppid();
    ::prctl(PR_SET_PDEATHSIG, SIGTERM);
    if (::getppid() != orig_ppid) {
        return 0;
    }
#endif

    // Bind Unix socket early so termoak-netd can query status while ZeroTier comes online.
    ::unlink(g_socket_path.c_str());
    int lfd = ::socket(AF_UNIX, SOCK_STREAM, 0);
    if (lfd < 0) {
        std::fprintf(stderr, "termoak-zt-worker: socket: %s\n", std::strerror(errno));
        return 1;
    }
    struct sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    if (g_socket_path.size() >= sizeof(addr.sun_path)) {
        std::fprintf(stderr, "termoak-zt-worker: socket path too long\n");
        ::close(lfd);
        return 1;
    }
    std::strncpy(addr.sun_path, g_socket_path.c_str(), sizeof(addr.sun_path) - 1);
    mode_t prev_umask = ::umask(0077);
    if (::bind(lfd, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)) < 0) {
        ::umask(prev_umask);
        std::fprintf(stderr, "termoak-zt-worker: bind %s: %s\n", g_socket_path.c_str(), std::strerror(errno));
        ::close(lfd);
        return 1;
    }
    ::umask(prev_umask);
    ::chmod(g_socket_path.c_str(), 0600);
    if (::listen(lfd, 128) < 0) {
        std::fprintf(stderr, "termoak-zt-worker: listen: %s\n", std::strerror(errno));
        ::close(lfd);
        ::unlink(g_socket_path.c_str());
        return 1;
    }

    if (zts_init_from_storage(state_dir.c_str()) != ZTS_ERR_OK) {
        set_error("zts_init_from_storage failed");
        std::fprintf(stderr, "termoak-zt-worker: zts_init_from_storage failed\n");
        ::close(lfd);
        ::unlink(g_socket_path.c_str());
        return 1;
    }
    zts_init_allow_port_mapping(0);
    zts_init_set_event_handler(&on_zt_event);

    std::vector<char> roots_buf;
    if (!roots_path.empty()) {
        std::ifstream rf(roots_path, std::ios::binary);
        if (!rf) {
            std::fprintf(stderr, "termoak-zt-worker: could not read roots file %s\n", roots_path.c_str());
            ::close(lfd);
            ::unlink(g_socket_path.c_str());
            return 1;
        }
        roots_buf.assign(std::istreambuf_iterator<char>(rf), std::istreambuf_iterator<char>());
        if (roots_buf.empty() ||
            zts_init_set_roots(roots_buf.data(), static_cast<unsigned int>(roots_buf.size())) != ZTS_ERR_OK) {
            std::fprintf(stderr, "termoak-zt-worker: zts_init_set_roots failed\n");
            ::close(lfd);
            ::unlink(g_socket_path.c_str());
            return 1;
        }
    }

    if (zts_node_start() != ZTS_ERR_OK) {
        set_error("zts_node_start failed");
        std::fprintf(stderr, "termoak-zt-worker: zts_node_start failed\n");
        ::close(lfd);
        ::unlink(g_socket_path.c_str());
        return 1;
    }

    // Wait for node online and join the target network in the background.
    std::thread joiner([&]() {
        while (!g_stopping.load()) {
            uint64_t nid = zts_node_get_id();
            if (nid != 0) g_node_id.store(nid);
            if (zts_node_is_online() == 1 || g_node_online.load()) {
                if (zts_net_join(g_nwid) == ZTS_ERR_OK) {
                    g_joined.store(true);
                    return;
                }
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
        }
    });

    while (!g_stopping.load()) {
        struct pollfd pfd{};
        pfd.fd = lfd;
        pfd.events = POLLIN;
        int pr = ::poll(&pfd, 1, 200);
        if (pr < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (pr == 0) continue;
        int cfd = ::accept(lfd, nullptr, nullptr);
        if (cfd < 0) {
            if (errno == EINTR) continue;
            break;
        }
        std::thread(handle_conn, cfd).detach();
    }

    ::close(lfd);
    ::unlink(g_socket_path.c_str());
    if (joiner.joinable()) joiner.join();
    if (g_joined.load()) {
        zts_net_leave(g_nwid);
    }
    zts_node_stop();
    // Brief grace so active dial threads finish their 200ms poll cycle.
    std::this_thread::sleep_for(std::chrono::milliseconds(300));
    zts_node_free();
    return 0;
}
