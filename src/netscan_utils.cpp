#include "netscan_utils.hpp"

#include <arpa/inet.h>
#include <ifaddrs.h>
#include <net/if.h>  // IWYU pragma: keep
#include <netdb.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <string>

namespace netscan {

bool find_egress_ip(uint32_t target_base_ip, uint32_t& out_egress_ip) {
    // Query kernel route to target_base_ip via unconnected UDP socket (no packets sent).
    // Port 53 is an arbitrary non-zero destination port used only to satisfy sockaddr_in;
    // Linux IPv4 routing selects the source interface/IP by destination address, not port,
    // so the returned interface still applies to later scans on any TCP/UDP port.
    sockaddr_in probe{};
    probe.sin_family = AF_INET;
    uint16_t const default_dns_port = 53;
    probe.sin_port = htons(default_dns_port);
    probe.sin_addr.s_addr = htonl(target_base_ip);

    int const sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (sock < 0) {
        return false;
    }

    sockaddr_in egress_addr{};
    socklen_t egress_addr_len = sizeof(egress_addr);

    // Let the kernel select the source address for the route, then retrieve it
    // NOLINTBEGIN(cppcoreguidelines-pro-type-reinterpret-cast)
    bool const routed = connect(sock, reinterpret_cast<sockaddr*>(&probe), sizeof(probe)) == 0 &&
                        getsockname(sock, reinterpret_cast<sockaddr*>(&egress_addr), &egress_addr_len) == 0;
    // NOLINTEND(cppcoreguidelines-pro-type-reinterpret-cast)

    close(sock);

    if (!routed) {
        return false;
    }

    out_egress_ip = ntohl(egress_addr.sin_addr.s_addr);
    return true;
}

namespace {
bool populate_egress_interface(ifaddrs const* ifa, uint32_t egress_ip, uint32_t target_base_ip, uint32_t target_end_ip,
                               NetworkInterface& interface) {
    if (ifa->ifa_addr == nullptr || ifa->ifa_netmask == nullptr) {
        return false;
    }

    if (ifa->ifa_addr->sa_family != AF_INET) {
        return false;
    }

    if (((ifa->ifa_flags & IFF_UP) == 0U) || ((ifa->ifa_flags & IFF_LOOPBACK) != 0U)) {
        return false;
    }

    // NOLINTBEGIN(cppcoreguidelines-pro-type-reinterpret-cast)
    auto const* addr_in = reinterpret_cast<sockaddr_in const*>(ifa->ifa_addr);
    auto const* mask_in = reinterpret_cast<sockaddr_in const*>(ifa->ifa_netmask);
    // NOLINTEND(cppcoreguidelines-pro-type-reinterpret-cast)

    uint32_t const current_ip = ntohl(addr_in->sin_addr.s_addr);
    if (current_ip != egress_ip) {
        return false;
    }

    bool const has_broadcast = (ifa->ifa_flags & IFF_BROADCAST) != 0U;
    uint32_t const mask = ntohl(mask_in->sin_addr.s_addr);
    uint32_t const network_ip = current_ip & mask;
    uint32_t const broadcast_ip = has_broadcast ? (current_ip | ~mask) : 0U;

    interface.name = ifa->ifa_name;
    interface.ip_address = current_ip;
    interface.network_ip = network_ip;
    interface.broadcast_ip = broadcast_ip;

    uint32_t const subnet_upper = has_broadcast ? broadcast_ip : UINT32_MAX;
    interface.target_overlaps_subnet = target_base_ip <= subnet_upper && target_end_ip >= network_ip;

    std::array<char, INET_ADDRSTRLEN> host{};

    if (inet_ntop(AF_INET, &addr_in->sin_addr, host.data(), host.size()) != nullptr) {
        interface.ip = host.data();
    }

    in_addr network_addr{};
    network_addr.s_addr = htonl(network_ip);
    if (inet_ntop(AF_INET, &network_addr, host.data(), host.size()) != nullptr) {
        interface.network = host.data();
    }

    if (has_broadcast) {
        in_addr broadcast_addr{};
        broadcast_addr.s_addr = htonl(broadcast_ip);
        if (inet_ntop(AF_INET, &broadcast_addr, host.data(), host.size()) != nullptr) {
            interface.broadcast = host.data();
        }
    }

    return true;
}
}  // namespace

NetworkInterface NetworkInterface::resolve_egress_interface(uint32_t target_base_ip, uint32_t total_hosts) {
    NetworkInterface interface{};

    uint32_t egress_ip = 0;
    if (!find_egress_ip(target_base_ip, egress_ip)) {
        return interface;
    }

    struct ifaddrs* ifaddr = nullptr;
    if (getifaddrs(&ifaddr) == -1) {
        return interface;
    }

    uint32_t target_end_ip = target_base_ip;
    if (total_hosts > 1ULL) {
        uint64_t const span = total_hosts - 1ULL;
        uint64_t const max_span = static_cast<uint64_t>(UINT32_MAX - target_base_ip);
        target_end_ip = target_base_ip + static_cast<uint32_t>(std::min(span, max_span));
    }

    for (struct ifaddrs const* ifa = ifaddr; ifa != nullptr; ifa = ifa->ifa_next) {
        if (populate_egress_interface(ifa, egress_ip, target_base_ip, target_end_ip, interface)) {
            break;
        }
    }

    freeifaddrs(ifaddr);
    return interface;
}

void format_ip(uint32_t ip_address, char* buf, size_t len) {
    if (buf == nullptr || len == 0) {
        return;
    }
    in_addr addr{};
    addr.s_addr = htonl(ip_address);
    inet_ntop(AF_INET, &addr, buf, static_cast<socklen_t>(len));
}

bool parse_cidr(char const* input, uint32_t& out_base_ip, uint32_t& out_count) {
    if (input == nullptr) {
        return false;
    }

    std::string const input_str(input);
    auto const slash_pos = input_str.find('/');

    if (slash_pos == std::string::npos) {
        in_addr addr{};
        if (inet_pton(AF_INET, input_str.c_str(), &addr) != 1) {
            return false;
        }

        out_base_ip = ntohl(addr.s_addr);
        out_count = 1;
        return true;
    }

    std::string const ip_str = input_str.substr(0, slash_pos);
    in_addr addr{};
    if (inet_pton(AF_INET, ip_str.c_str(), &addr) != 1) {
        return false;
    }

    std::string const prefix_str = input_str.substr(slash_pos + 1);
    if (prefix_str.empty()) {
        return false;
    }

    char* mutable_end_ptr = nullptr;  // NOLINT(misc-const-correctness)
    int64_t const prefix_long = static_cast<int64_t>(std::strtol(prefix_str.c_str(), &mutable_end_ptr, 10));
    char const* const end_ptr = mutable_end_ptr;

    // Ensure parsing happened and the entire string was consumed (end_ptr hits the null-terminator)
    if (end_ptr == prefix_str.c_str() || *end_ptr != '\0') {
        return false;
    }

    if (prefix_long < 0 || prefix_long > BITS_IN_IPV4) {
        return false;
    }

    auto const prefix = static_cast<int>(prefix_long);
    uint32_t const base = ntohl(addr.s_addr);

    if (prefix == 0) {
        // Keep uint32_t signature and saturate to UINT32_MAX (2^32 - 1) instead of wrapping ~0U + 1U to 0
        // or widening out_count to uint64_t; leaves 255.255.255.255 excluded by a 0..out_count-1 scan.
        out_base_ip = 0U;
        out_count = UINT32_MAX;
        return true;
    }
    uint32_t const mask = ~0U << static_cast<uint32_t>(BITS_IN_IPV4 - prefix);

    out_base_ip = base & mask;
    out_count = (prefix == BITS_IN_IPV4) ? 1U : (~mask + 1U);

    return true;
}

std::string resolve_hostname(uint32_t ip_address) {
    sockaddr_in sock_addr{};
    sock_addr.sin_family = AF_INET;
    sock_addr.sin_addr.s_addr = htonl(ip_address);

    std::array<char, NI_MAXHOST> host{};
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
    int const res = getnameinfo(reinterpret_cast<struct sockaddr*>(&sock_addr), sizeof(sock_addr), host.data(),
                                static_cast<socklen_t>(host.size()), nullptr, 0, 0);

    if (res == 0) {
        return {host.data()};
    }

    return "N/A";
}

}  // namespace netscan
