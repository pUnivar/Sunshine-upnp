/**
 * @file src/upnp.cpp
 * @brief Definitions for UPnP port mapping.
 */
// standard includes
#include <algorithm>
#include <array>
#include <charconv>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <map>
#include <optional>
#include <ranges>
#include <regex>
#include <stddef.h>  // workaround for type_t error in miniupnpc 2.3.3, see https://github.com/miniupnp/miniupnp/commit/e263ab6f56c382e10fed31347ec68095d691a0e8
#include <string>
#include <string_view>
#include <unordered_set>
#include <utility>
#include <vector>

// lib includes
#include <miniupnpc/miniupnpc.h>
#include <miniupnpc/upnpcommands.h>
#include <nlohmann/json.hpp>

#ifdef _WIN32
  // platform includes
  #include <winsock2.h>
  #include <ws2tcpip.h>
#endif

// local includes
#include "config.h"
#include "confighttp.h"
#include "crypto.h"
#include "globals.h"
#include "httpcommon.h"
#include "logging.h"
#include "network.h"
#include "nvhttp.h"
#include "rtsp.h"
#include "stream.h"
#include "upnp.h"
#include "upnp_leases.h"
#include "utility.h"

using namespace std::literals;

namespace upnp {

  /**
   * @brief UPnP port mapping description and lease state.
   */
  struct mapping_t {
    struct {
      std::string wan;  ///< External gateway port exposed by the mapping.
      std::string lan;  ///< Internal Sunshine port targeted by the mapping.
      std::string proto;  ///< Transport protocol used by the mapping.
    } port;  ///< WAN/LAN/protocol tuple for the mapped port.

    std::string description;  ///< Human-readable UPnP lease description advertised to the gateway.
  };

  /**
   * @brief Adapter and IPv4 address pair used for one MiniUPnPc discovery attempt.
   */
  struct discovery_target_t {
    std::string adapter_name;  ///< Human-readable adapter name used in diagnostics.
    std::string adapter_id;  ///< Native adapter identifier used in diagnostics.
    std::string address;  ///< IPv4 address passed to MiniUPnPc as the multicast interface.
  };

  /**
   * @brief Format an adapter's IPv4 addresses for diagnostic logging.
   *
   * @param addresses IPv4 addresses assigned to the adapter.
   * @return Comma-separated IPv4 addresses, or `<none>` when no address is assigned.
   */
  static std::string format_ipv4_addresses(const std::vector<std::string> &addresses) {
    if (addresses.empty()) {
      return "<none>";
    }

    std::string result;
    for (const auto &address : addresses) {
      if (!result.empty()) {
        result += ", ";
      }
      result += address;
    }
    return result;
  }

  /**
   * @brief Return the best display label for an enumerated adapter.
   *
   * @param adapter Adapter to label.
   * @return Friendly adapter name, native ID, or `<unnamed>` when neither is available.
   */
  static std::string adapter_display_name(const net::network_adapter_t &adapter) {
    if (!adapter.name.empty()) {
      return adapter.name;
    }
    if (!adapter.id.empty()) {
      return adapter.id;
    }
    return "<unnamed>";
  }

  /**
   * @brief Check whether a configured selector identifies an adapter.
   *
   * @param adapter Enumerated adapter to inspect.
   * @param selector Configured friendly name, native ID, or IPv4 address.
   * @return `true` when the selector exactly identifies the adapter.
   */
  static bool adapter_matches_selector(const net::network_adapter_t &adapter, const std::string_view selector) {
    if (adapter.name == selector || adapter.id == selector) {
      return true;
    }

    return std::ranges::any_of(adapter.ipv4_addresses, [selector](const std::string &address) {
      return address == selector;
    });
  }

  /**
   * @brief Build the ordered IPv4 discovery candidates selected by configuration.
   *
   * @details An explicit allow-list is strict: only adapters matching one of its
   * selectors are considered. An empty allow-list with a non-empty blacklist uses
   * every eligible adapter after blacklist filtering.
   *
   * @return Ordered adapter/address pairs for MiniUPnPc discovery.
   */
  static std::vector<discovery_target_t> get_ipv4_discovery_targets() {
    const auto adapters = net::get_network_adapters();
    std::vector<discovery_target_t> targets;
    std::unordered_set<std::string> seen_targets;

    std::optional<std::regex> blacklist;
    if (!config::sunshine.upnp_adapter_blacklist.empty()) {
      try {
        blacklist.emplace(config::sunshine.upnp_adapter_blacklist, std::regex_constants::ECMAScript | std::regex_constants::icase);
      } catch (const std::regex_error &err) {
        BOOST_LOG(error) << "Invalid UPnP adapter blacklist regex: "sv << err.what();
        return {};
      }
    }

    auto add_adapter = [&](const net::network_adapter_t &adapter) {
      const auto name = adapter_display_name(adapter);
      const auto addresses = format_ipv4_addresses(adapter.ipv4_addresses);

      if (blacklist && (std::regex_search(adapter.name, *blacklist) || std::regex_search(adapter.id, *blacklist) || std::regex_search(adapter.description, *blacklist))) {
        BOOST_LOG(debug) << "UPnP adapter blacklist skip: name ["sv << name
                         << "], IPv4 ["sv << addresses
                         << "], native ID ["sv << adapter.id
                         << "], description ["sv << adapter.description << ']';
        return;
      }

      if (!net::is_network_adapter_eligible(adapter)) {
        BOOST_LOG(debug) << "Skipping ineligible UPnP adapter: name ["sv << name
                         << "], IPv4 ["sv << addresses
                         << "], up ["sv << adapter.is_up
                         << "], loopback ["sv << adapter.is_loopback
                         << "], multicast ["sv << adapter.supports_multicast << ']';
        return;
      }

      for (const auto &address : adapter.ipv4_addresses) {
        std::string key = adapter.id.empty() ? adapter.name : adapter.id;
        key += '\n';
        key += address;
        if (!seen_targets.insert(key).second) {
          continue;
        }

        targets.emplace_back(discovery_target_t {name, adapter.id, address});
      }
    };

    if (!config::sunshine.upnp_adapters.empty()) {
      for (const auto &selector : config::sunshine.upnp_adapters) {
        bool matched = false;
        for (const auto &adapter : adapters) {
          if (!adapter_matches_selector(adapter, selector)) {
            continue;
          }

          matched = true;
          add_adapter(adapter);
        }

        if (!matched) {
          BOOST_LOG(warning) << "Configured UPnP adapter selector was not found: ["sv << selector << ']';
        }
      }
    } else {
      for (const auto &adapter : adapters) {
        add_adapter(adapter);
      }
    }

    return targets;
  }

  static std::string_view status_string(igd_status_e status) {
    using enum igd_status_e;

    switch (status) {
      case none:
        return "No IGD device found"sv;
      case connected:
        return "Valid IGD device found"sv;
#if (MINIUPNPC_API_VERSION >= 18)
      case private_ip:
        return "Valid IGD device found, but it has a private IP address"sv;
#endif
      case disconnected:
        return "Valid IGD device found, but it isn't connected"sv;
      case unknown_device:
        return "A UPnP device has been found, but it wasn't recognized as an IGD"sv;
    }

    return "Unknown status"sv;
  }

  /**
   * @brief Return the key shared by the on-disk ledger and the active registration set.
   * @param mapping Requested port tuple.
   * @return Protocol and external port.
   */
  static std::string lease_key(const mapping_t &mapping) {
    return mapping.port.proto + "/" + mapping.port.wan;
  }

  using leases_t = std::map<std::string, lease_t>;  ///< At most one historical record per configured tuple.

  /**
   * @brief Read only well-formed, tagged registrations for the current port set.
   * @param path Sidecar next to the Sunshine state file.
   * @param mappings Configured ports.
   * @return Previous records, empty on a missing or unreadable sidecar.
   */
  static leases_t read_leases(const std::filesystem::path &path, const std::vector<mapping_t> &mappings) {
    leases_t leases;
    std::ifstream input(path);
    if (!input) {
      return leases;
    }
    const auto records = nlohmann::json::parse(input, nullptr, false);
    if (!records.is_object()) {
      BOOST_LOG(warning) << "Ignoring malformed UPnP lease history"sv;
      return leases;
    }

    for (const auto &mapping : mappings) {
      const auto key = lease_key(mapping);
      const auto it = records.find(key);
      if (it == records.end() || !it->is_array() || it->size() != 3 || !std::ranges::all_of(*it, [](const auto &field) {
            return field.is_string();
          })) {
        continue;
      }
      const auto &row = *it;
      const auto tag = row.at(2).get<std::string>();
      if (tag.size() != 12 || tag.find_first_not_of("0123456789abcdef") != std::string::npos) {
        continue;
      }
      leases.emplace(key, lease_t {row.at(0).get<std::string>(), row.at(1).get<std::string>(), mapping.description + " #" + tag});
    }
    return leases;
  }

  /**
   * @brief Atomically replace the small UPnP sidecar without touching credentials or pairing state.
   * @param path Sidecar path.
   * @param leases Last known registrations.
   * @return Whether the replace succeeded.
   */
  static bool save_leases(const std::filesystem::path &path, const leases_t &leases) {
    auto records = nlohmann::json::object();
    for (const auto &[key, lease] : leases) {
      records[key] = {lease.gateway, lease.client, lease.description.substr(lease.description.size() - 12)};
    }
    auto temp = path;
    temp += ".tmp";
    std::ofstream output(temp, std::ios::trunc);
    if (!output) {
      return false;
    }
    output << records.dump(-1, ' ', false, nlohmann::json::error_handler_t::replace);
    output.close();
    if (!output) {
      return false;
    }
    std::error_code ec;
    std::filesystem::rename(temp, path, ec);
    return !ec;
  }

  /**
   * @brief Resolve the local route to the SOAP endpoint without sending a packet.
   * @param url IGD control URL.
   * @return Selected local IPv4, or empty if the route could not be confirmed.
   */
  static std::string control_source(const char *url) {
    using boost::asio::ip::udp;
    const auto host = http::url_get_host(url);
    if (host.empty()) {
      return {};
    }
    boost::asio::io_context io;
    boost::system::error_code ec;
    udp::resolver resolver(io);
    const auto endpoints = resolver.resolve(udp::v4(), host, "80", ec);
    if (ec || endpoints.empty()) {
      return {};
    }
    udp::socket socket(io);
    socket.connect(endpoints.begin()->endpoint(), ec);
    if (ec) {
      return {};
    }
    const auto endpoint = socket.local_endpoint(ec);
    return ec ? std::string {} : endpoint.address().to_string();
  }

#ifdef _WIN32
  /**
   * @brief Send a DeletePortMapping request from a specific local IPv4 address.
   *
   * @details A few Windows residential gateways authorize a port-mapping
   * deletion by the source address of the control point. MiniUPnPc does not
   * expose a source-address binding for SOAP requests, so retry the deletion
   * with a small Windows socket client when the old internal client is still
   * assigned to this host.
   *
   * @param urls urls_t from UPNP_GetValidIGD().
   * @param data IGDdatas from UPNP_GetValidIGD().
   * @param mapping Mapping to delete.
   * @param source_address Local IPv4 address used as the SOAP source.
   * @return UPnP error code or MiniUPnPc command error.
   */
  static int delete_port_mapping_from_address(const urls_t &urls, const IGDdatas &data, const mapping_t &mapping, const std::string_view source_address) {
    if (urls->controlURL == nullptr || source_address.empty()) {
      return UPNPCOMMAND_INVALID_ARGS;
    }

    constexpr std::string_view HTTP_PREFIX = "http://";
    const std::string_view control_url {urls->controlURL};
    if (!control_url.starts_with(HTTP_PREFIX)) {
      return UPNPCOMMAND_HTTP_ERROR;
    }

    const auto authority_start = HTTP_PREFIX.size();
    const auto path_start = control_url.find('/', authority_start);
    if (path_start == std::string_view::npos) {
      return UPNPCOMMAND_HTTP_ERROR;
    }

    const auto authority = control_url.substr(authority_start, path_start - authority_start);
    if (authority.empty() || authority.front() == '[') {
      // This fallback intentionally handles IPv4 control URLs only.
      return UPNPCOMMAND_HTTP_ERROR;
    }

    const auto port_separator = authority.rfind(':');
    const auto host = authority.substr(0, port_separator == std::string_view::npos ? authority.size() : port_separator);
    if (host.empty()) {
      return UPNPCOMMAND_HTTP_ERROR;
    }

    std::uint16_t port = 80;
    if (port_separator != std::string_view::npos) {
      const auto port_text = authority.substr(port_separator + 1);
      unsigned int parsed_port = 0;
      const auto [end, error] = std::from_chars(port_text.data(), port_text.data() + port_text.size(), parsed_port);
      if (error != std::errc {} || end != port_text.data() + port_text.size() || parsed_port > UINT16_MAX) {
        return UPNPCOMMAND_HTTP_ERROR;
      }
      port = static_cast<std::uint16_t>(parsed_port);
    }

    std::string host_string {host};
    std::string port_string {std::to_string(port)};
    addrinfo hints {};
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;
    addrinfo *resolved = nullptr;
    if (getaddrinfo(host_string.c_str(), port_string.c_str(), &hints, &resolved) != 0 || resolved == nullptr) {
      return UPNPCOMMAND_HTTP_ERROR;
    }

    sockaddr_in destination = *reinterpret_cast<const sockaddr_in *>(resolved->ai_addr);
    freeaddrinfo(resolved);

    sockaddr_in local {};
    local.sin_family = AF_INET;
    if (InetPtonA(AF_INET, std::string {source_address}.c_str(), &local.sin_addr) != 1) {
      return UPNPCOMMAND_INVALID_ARGS;
    }

    const auto socket_handle = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (socket_handle == INVALID_SOCKET) {
      return UPNPCOMMAND_HTTP_ERROR;
    }

    struct socket_guard_t {
      SOCKET handle;

      ~socket_guard_t() {
        closesocket(handle);
      }
    } socket_guard {socket_handle};

    if (bind(socket_handle, reinterpret_cast<const sockaddr *>(&local), sizeof(local)) == SOCKET_ERROR || connect(socket_handle, reinterpret_cast<const sockaddr *>(&destination), sizeof(destination)) == SOCKET_ERROR) {
      return UPNPCOMMAND_HTTP_ERROR;
    }

    constexpr DWORD SOCKET_TIMEOUT_MS = 5000;
    (void) setsockopt(socket_handle, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char *>(&SOCKET_TIMEOUT_MS), sizeof(SOCKET_TIMEOUT_MS));
    (void) setsockopt(socket_handle, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char *>(&SOCKET_TIMEOUT_MS), sizeof(SOCKET_TIMEOUT_MS));

    const std::string service_type {data.first.servicetype};
    const std::string soap_body =
      "<?xml version=\"1.0\"?>\r\n"
      "<s:Envelope s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\" "
      "xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\"><s:Body>"
      "<u:DeletePortMapping xmlns:u=\"" +
      service_type +
      "\">"
      "<NewRemoteHost></NewRemoteHost>"
      "<NewExternalPort>" +
      mapping.port.wan +
      "</NewExternalPort>"
      "<NewProtocol>" +
      mapping.port.proto +
      "</NewProtocol>"
      "</u:DeletePortMapping></s:Body></s:Envelope>\r\n";
    const std::string request =
      "POST " + std::string {control_url.substr(path_start)} +
      " HTTP/1.1\r\n"
      "Host: " +
      host_string + ":" + port_string +
      "\r\n"
      "SOAPACTION: \"" +
      service_type +
      "#DeletePortMapping\"\r\n"
      "Content-Type: text/xml; charset=\"utf-8\"\r\n"
      "Content-Length: " +
      std::to_string(soap_body.size()) +
      "\r\n"
      "Connection: close\r\n\r\n" +
      soap_body;

    std::size_t sent = 0;
    while (sent < request.size()) {
      const auto count = send(socket_handle, request.data() + sent, static_cast<int>(request.size() - sent), 0);
      if (count == SOCKET_ERROR || count == 0) {
        return UPNPCOMMAND_HTTP_ERROR;
      }
      sent += static_cast<std::size_t>(count);
    }

    std::string response;
    std::array<char, 4096> buffer {};
    while (true) {
      const auto count = recv(socket_handle, buffer.data(), static_cast<int>(buffer.size()), 0);
      if (count == 0) {
        break;
      }
      if (count == SOCKET_ERROR) {
        return UPNPCOMMAND_HTTP_ERROR;
      }
      response.append(buffer.data(), static_cast<std::size_t>(count));
      if (response.size() > 65536) {
        return UPNPCOMMAND_HTTP_ERROR;
      }
    }

    if (response.empty()) {
      return UPNPCOMMAND_HTTP_ERROR;
    }

    const auto error_begin = response.find("<errorCode>");
    if (error_begin != std::string::npos) {
      const auto code_begin = error_begin + std::string_view {"<errorCode>"}.size();
      const auto code_end = response.find("</errorCode>", code_begin);
      if (code_end != std::string::npos) {
        int error_code = UPNPCOMMAND_UNKNOWN_ERROR;
        const auto [end, error] = std::from_chars(response.data() + code_begin, response.data() + code_end, error_code);
        if (error == std::errc {} && end == response.data() + code_end) {
          return error_code;
        }
      }
      return UPNPCOMMAND_UNKNOWN_ERROR;
    }

    const auto status_begin = response.find(' ');
    if (status_begin == std::string::npos) {
      return UPNPCOMMAND_HTTP_ERROR;
    }
    const auto status_line_end = response.find('\r', status_begin);
    if (status_line_end == std::string::npos) {
      return UPNPCOMMAND_HTTP_ERROR;
    }
    int status = 0;
    const auto [status_end, error] = std::from_chars(response.data() + status_begin + 1, response.data() + status_line_end, status);
    if (error != std::errc {} || status_end == response.data() + status_line_end || status < 200 || status >= 300) {
      return UPNPCOMMAND_HTTP_ERROR;
    }
    return UPNPCOMMAND_SUCCESS;
  }

#endif

  /**
   * @brief Check whether an IPv4 address is currently assigned to this host.
   *
   * @param address IPv4 address to find.
   * @return `true` when the address belongs to one of this host's adapters.
   */
  static bool is_local_ipv4_address(const std::string_view address) {
    return std::ranges::any_of(net::get_network_adapters(), [address](const net::network_adapter_t &adapter) {
      return std::ranges::any_of(adapter.ipv4_addresses, [address](const std::string &ipv4) {
        return ipv4 == address;
      });
    });
  }

  /**
   * @brief Delete a mapping, retrying from its old local client when required.
   *
   * @param data IGDdatas from UPNP_GetValidIGD().
   * @param urls urls_t from UPNP_GetValidIGD().
   * @param mapping Mapping to delete.
   * @param internal_client Internal client reported by the IGD, if available.
   * @return UPnP error code or MiniUPnPc command error.
   */
  static int delete_upnp_mapping(const IGDdatas &data, const urls_t &urls, const mapping_t &mapping, [[maybe_unused]] const std::string_view internal_client) {
    auto err = UPNP_DeletePortMapping(
      urls->controlURL,
      data.first.servicetype,
      mapping.port.wan.c_str(),
      mapping.port.proto.c_str(),
      nullptr
    );

#ifdef _WIN32
    if (err == 714 && is_local_ipv4_address(internal_client)) {  // NoSuchEntryInArray
      BOOST_LOG(debug) << "Retrying UPnP mapping deletion from old local client IPv4 ["sv << internal_client << ']';
      err = delete_port_mapping_from_address(urls, data, mapping, internal_client);
    }
#endif

    return err;
  }

  /**
   * @brief MiniUPnPc operations scoped to one IGD and one port tuple.
   */
  struct gateway_t {
    const IGDdatas &data;  ///< Valid for one discovery cycle.
    const urls_t &urls;  ///< Owned by the discovery worker.
    const mapping_t &mapping;  ///< Port tuple to access.

    /**
     * @brief Check whether a legacy target still belongs to this host.
     * @param client Internal address reported by the IGD.
     * @return Whether the OS still assigns this address.
     */
    bool local(std::string_view client) const {
      return is_local_ipv4_address(client);
    }

    /**
     * @brief Query the wildcard rule for this protocol and external port.
     * @param entry Destination for a successful lookup.
     * @return MiniUPnPc result code.
     */
    int specific(entry_t &entry) const {
      std::array<char, 16> client {};
      std::array<char, 6> port {};
      std::array<char, 80> description {};
      std::array<char, 4> enabled {};
      std::array<char, 16> duration {};
      const auto result = UPNP_GetSpecificPortMappingEntry(
        urls->controlURL,
        data.first.servicetype,
        mapping.port.wan.c_str(),
        mapping.port.proto.c_str(),
        nullptr,
        client.data(),
        port.data(),
        description.data(),
        enabled.data(),
        duration.data()
      );
      if (result == UPNPCOMMAND_SUCCESS) {
        entry = {client.data(), port.data(), description.data(), enabled[0] == '1', std::string_view {duration.data()} == "0"sv};
      }
      return result;
    }

    /**
     * @brief Search the generic table for the exact wildcard external port and protocol.
     * @return Matching entry, or no result if absent or enumeration failed.
     */
    std::optional<entry_t> generic() const {
      constexpr unsigned int MAX_MAPPING_ENTRIES = 1024;
      for (unsigned int index = 0; index < MAX_MAPPING_ENTRIES; ++index) {
        std::array<char, 6> external_port {};
        std::array<char, 16> client {};
        std::array<char, 6> port {};
        std::array<char, 4> protocol {};
        std::array<char, 80> description {};
        std::array<char, 4> enabled {};
        std::array<char, 64> remote_host {};
        std::array<char, 16> duration {};
        const auto err = UPNP_GetGenericPortMappingEntry(
          urls->controlURL,
          data.first.servicetype,
          std::to_string(index).c_str(),
          external_port.data(),
          client.data(),
          port.data(),
          protocol.data(),
          description.data(),
          enabled.data(),
          remote_host.data(),
          duration.data()
        );
        if (err) {
          return std::nullopt;
        }
        if (external_port.data() == mapping.port.wan && protocol.data() == mapping.port.proto && !remote_host[0]) {
          return entry_t {client.data(), port.data(), description.data(), enabled[0] == '1', std::string_view {duration.data()} == "0"sv};
        }
      }
      return std::nullopt;
    }

    /**
     * @brief Delete a verified entry, retrying from an old local IPv4 if needed.
     * @param client Address from the verified entry.
     * @return True on successful deletion.
     */
    bool remove(std::string_view client) const {
      return delete_upnp_mapping(data, urls, mapping, client) == UPNPCOMMAND_SUCCESS;
    }

    /**
     * @brief Request a tagged lease.
     * @param lease Registration to send.
     * @param permanent Whether the IGD required a zero lifetime.
     * @return MiniUPnPc result code.
     */
    int add(const lease_t &lease, bool permanent) const {
      const auto period = std::to_string(permanent ? 0 : PORT_MAPPING_LIFETIME.count());
      return UPNP_AddPortMapping(
        urls->controlURL,
        data.first.servicetype,
        mapping.port.wan.c_str(),
        mapping.port.lan.c_str(),
        lease.client.c_str(),
        lease.description.c_str(),
        mapping.port.proto.c_str(),
        nullptr,
        period.c_str()
      );
    }
  };

  /**
   * This function is a wrapper around UPNP_GetValidIGD() that returns the status code. There is a pre-processor
   * check to determine which version of the function to call based on the version of the MiniUPnPc library.
   */
  igd_status_e UPNP_GetValidIGDStatus(device_t &device, urls_t *urls, IGDdatas *data, std::array<char, INET6_ADDRESS_STRLEN> &lan_addr) {
#if (MINIUPNPC_API_VERSION >= 18)
    auto status = UPNP_GetValidIGD(device.get(), &urls->el, data, lan_addr.data(), (int) lan_addr.size(), nullptr, 0);
#else
    auto status = UPNP_GetValidIGD(device.get(), &urls->el, data, lan_addr.data(), (int) lan_addr.size());
#endif
    return static_cast<igd_status_e>(status);
  }

  bool is_valid_igd(igd_status_e status) {
    using enum igd_status_e;

    switch (status) {
      case connected:
#if (MINIUPNPC_API_VERSION >= 18)
      case private_ip:
#endif
      case disconnected:
        return true;
      default:
        return false;
    }
  }

  /**
   * @brief Discover a valid IPv4 IGD through one multicast interface.
   *
   * @param multicast_interface IPv4 address passed to MiniUPnPc, or `nullptr` for its legacy automatic selection.
   * @param adapter_name Adapter label used in diagnostic messages.
   * @param adapter_address Current adapter IPv4 address, when one was selected.
   * @param urls Destination UPnP URLs populated on success.
   * @param data Destination IGD data populated on success.
   * @param lan_addr Destination local address populated on success.
   * @return `true` when a connected or recognized valid IGD was found.
   */
  static bool discover_ipv4_igd(const char *multicast_interface, const std::string_view adapter_name, const std::string_view adapter_address, urls_t &urls, IGDdatas &data, std::array<char, INET6_ADDRESS_STRLEN> &lan_addr) {
    const auto address = adapter_address.empty() ? "automatic"sv : adapter_address;
    int err = 0;
    device_t device {upnpDiscover(2000, multicast_interface, nullptr, 0, IPv4, 2, &err)};
    if (!device || err) {
      BOOST_LOG(debug) << "No IPv4 UPnP device discovered via adapter name ["sv << adapter_name
                       << "], IPv4 ["sv << address << "], error ["sv << err << ']';
      return false;
    }

    for (auto dev = device.get(); dev != nullptr; dev = dev->pNext) {
      BOOST_LOG(debug) << "Found UPnP device via adapter name ["sv << adapter_name
                       << "], IPv4 ["sv << address << "], rootDesc ["sv << dev->descURL << ']';
    }

    urls_t candidate_urls;
    IGDdatas candidate_data {};
    std::array<char, INET6_ADDRESS_STRLEN> candidate_lan_addr {};
    const auto status = upnp::UPNP_GetValidIGDStatus(device, &candidate_urls, &candidate_data, candidate_lan_addr);
    if (!is_valid_igd(status)) {
      BOOST_LOG(debug) << "No valid IPv4 IGD via adapter name ["sv << adapter_name
                       << "], IPv4 ["sv << address << "]: "sv << status_string(status);
      return false;
    }

    if (!candidate_urls->controlURL || !candidate_urls->rootdescURL || !candidate_data.first.servicetype[0]) {
      return false;
    }
    const auto source = adapter_address.empty() ? std::string {} : control_source(candidate_urls->controlURL);
    if (!route_matches(adapter_address, candidate_lan_addr.data(), source)) {
      BOOST_LOG(debug) << "Skipping IGD with different discovery, LAN or control route"sv;
      return false;
    }

    BOOST_LOG(debug) << "Valid IPv4 IGD via adapter name ["sv << adapter_name
                     << "], IPv4 ["sv << address
                     << "], rootDesc ["sv << candidate_urls->rootdescURL
                     << "], controlURL ["sv << candidate_urls->controlURL << ']';

    urls = std::move(candidate_urls);
    data = candidate_data;
    lan_addr = candidate_lan_addr;
    return true;
  }

  /**
   * @brief RAII helper that runs shutdown cleanup when destroyed.
   */
  class deinit_t: public platf::deinit_t {
  public:
    deinit_t() {
      auto rtsp = std::to_string(net::map_port(rtsp_stream::RTSP_SETUP_PORT));
      auto video = std::to_string(net::map_port(stream::VIDEO_STREAM_PORT));
      auto audio = std::to_string(net::map_port(stream::AUDIO_STREAM_PORT));
      auto control = std::to_string(net::map_port(stream::CONTROL_PORT));
      auto gs_http = std::to_string(net::map_port(nvhttp::PORT_HTTP));
      auto gs_https = std::to_string(net::map_port(nvhttp::PORT_HTTPS));
      auto wm_http = std::to_string(net::map_port(confighttp::PORT_HTTPS));

      mappings.assign({
        {{rtsp, rtsp, "TCP"s}, "Sunshine - RTSP"s},
        {{video, video, "UDP"s}, "Sunshine - Video"s},
        {{audio, audio, "UDP"s}, "Sunshine - Audio"s},
        {{control, control, "UDP"s}, "Sunshine - Control"s},
        {{gs_http, gs_http, "TCP"s}, "Sunshine - Client HTTP"s},
        {{gs_https, gs_https, "TCP"s}, "Sunshine - Client HTTPS"s},
      });

      // Only map port for the Web Manager if it is configured to accept connection from WAN
      if (net::from_enum_string(config::nvhttp.origin_web_ui_allowed) > net::LAN) {
        mappings.emplace_back(mapping_t {{wm_http, wm_http, "TCP"s}, "Sunshine - Web UI"s});
      }

      // Start the mapping thread
      upnp_thread = std::jthread {&deinit_t::upnp_thread_proc, this};
    }

    /**
     * @brief Destroy the UPnP deinitializer.
     */
    ~deinit_t() {
      upnp_thread.join();
    }

    /**
     * @brief Opens pinholes for IPv6 traffic if the IGD is capable.
     * @details Not many IGDs support this feature, so we perform error logging with debug level.
     * @return `true` if the pinholes were opened successfully.
     */
    bool create_ipv6_pinholes() {
      int err;
      device_t device {upnpDiscover(2000, nullptr, nullptr, 0, IPv6, 2, &err)};
      if (!device || err) {
        BOOST_LOG(debug) << "Couldn't discover any IPv6 UPNP devices"sv;
        return false;
      }

      IGDdatas data;
      urls_t urls;
      std::array<char, INET6_ADDRESS_STRLEN> lan_addr;
      auto status = upnp::UPNP_GetValidIGDStatus(device, &urls, &data, lan_addr);
      if (!is_valid_igd(status)) {
        BOOST_LOG(debug) << "No valid IPv6 IGD: "sv << status_string(status);
        return false;
      }

      if (data.IPv6FC.controlurl[0] != 0) {
        int firewallEnabled;
        int pinholeAllowed;

        // Check if this firewall supports IPv6 pinholes
        err = UPNP_GetFirewallStatus(urls->controlURL_6FC, data.IPv6FC.servicetype, &firewallEnabled, &pinholeAllowed);
        if (err == UPNPCOMMAND_SUCCESS) {
          BOOST_LOG(debug) << "UPnP IPv6 firewall control available. Firewall is "sv
                           << (firewallEnabled ? "enabled"sv : "disabled"sv)
                           << ", pinhole is "sv
                           << (pinholeAllowed ? "allowed"sv : "disallowed"sv);

          if (pinholeAllowed) {
            // Create pinholes for each port
            auto mapping_period = std::to_string(PORT_MAPPING_LIFETIME.count());
            auto shutdown_event = mail::man->event<bool>(mail::shutdown);

            for (auto it = std::begin(mappings); it != std::end(mappings) && !shutdown_event->peek(); ++it) {
              auto mapping = *it;
              std::array<char, 8> uniqueId;

              // Open a pinhole for the LAN port, since there will be no WAN->LAN port mapping on IPv6
              err = UPNP_AddPinhole(urls->controlURL_6FC, data.IPv6FC.servicetype, "", "0", lan_addr.data(), mapping.port.lan.c_str(), mapping.port.proto.c_str(), mapping_period.c_str(), uniqueId.data());
              if (err == UPNPCOMMAND_SUCCESS) {
                BOOST_LOG(debug) << "Successfully created pinhole for "sv << mapping.port.proto << ' ' << mapping.port.lan;
              } else {
                BOOST_LOG(debug) << "Failed to create pinhole for "sv << mapping.port.proto << ' ' << mapping.port.lan << ": "sv << err;
              }
            }

            return err == 0;
          } else {
            BOOST_LOG(debug) << "IPv6 pinholes are not allowed by the IGD"sv;
            return false;
          }
        } else {
          BOOST_LOG(debug) << "Failed to get IPv6 firewall status: "sv << err;
          return false;
        }
      } else {
        BOOST_LOG(debug) << "IPv6 Firewall Control is not supported by the IGD"sv;
        return false;
      }
    }

    /**
     * @brief Maintain per-port ownership through partial failures and route changes.
     */
    void upnp_thread_proc() {
      platf::set_thread_name("upnp");
      auto shutdown_event = mail::man->event<bool>(mail::shutdown);
      const auto path = std::filesystem::path {config::nvhttp.file_state + ".upnp.json"};
      auto history = read_leases(path, mappings);
      const lease_t missing {};
      leases_t active;
      urls_t active_urls;
      IGDdatas active_data {};
      std::string gateway;
      bool complete = false;
      bool dirty = false;
      auto persist = [&]() {
        if (dirty) {
          dirty = !save_leases(path, history);
          if (dirty) {
            BOOST_LOG(warning) << "Could not persist UPnP registration history"sv;
          }
        }
      };
      auto cleanup = [&]() {
        for (const auto &mapping : mappings) {
          const auto key = lease_key(mapping);
          const auto it = active.find(key);
          if (it == active.end()) {
            continue;
          }
          gateway_t igd {active_data, active_urls, mapping};
          if (release(igd, it->second, gateway, mapping.port.lan)) {
            history.erase(key);
            dirty = true;
          } else {
            BOOST_LOG(debug) << "UPnP entry absent, changed or not removable: "sv << key;
          }
        }
        active.clear();
        persist();
      };

      const auto address_family = net::get_effective_address_family(net::af_from_enum_string(config::sunshine.address_family));
      const bool filtered = !config::sunshine.upnp_adapters.empty() || !config::sunshine.upnp_adapter_blacklist.empty();
      do {
        urls_t urls;
        IGDdatas data {};
        std::array<char, INET6_ADDRESS_STRLEN> lan_addr {};
        bool discovered = false;
        if (!filtered) {
          discovered = discover_ipv4_igd(nullptr, "automatic"sv, {}, urls, data, lan_addr);
        } else {
          for (const auto &target : get_ipv4_discovery_targets()) {
            if (discover_ipv4_igd(target.address.c_str(), target.adapter_name, target.address, urls, data, lan_addr)) {
              BOOST_LOG(debug) << "Selected UPnP adapter: "sv << target.adapter_name << " ["sv << target.address << ']';
              discovered = true;
              break;
            }
          }
        }
        if (!discovered) {
          complete = false;
          BOOST_LOG(warning) << "Couldn't discover a usable IPv4 UPnP gateway"sv;
          continue;
        }

        const std::string client {lan_addr.data()};
        const auto id = std::string {urls->rootdescURL} + "\n" + urls->controlURL + "\n" + data.first.servicetype;
        if (id != gateway) {
          cleanup();
          gateway = id;
          complete = false;
        }
        active_urls = std::move(urls);
        active_data = data;

        std::size_t successes = 0;
        for (const auto &mapping : mappings) {
          if (shutdown_event->peek()) {
            break;
          }
          const auto key = lease_key(mapping);
          const auto it = history.find(key);
          const auto &previous = it == history.end() ? missing : it->second;
          const bool unchanged = previous.gateway == gateway && previous.client == client;
          const auto description = unchanged ? previous.description :
                                               mapping.description + " #" + crypto::rand_alphabet(12, "0123456789abcdef"sv);
          const lease_t target {gateway, client, description};
          gateway_t igd {active_data, active_urls, mapping};
          auto registered = [&]() {
            active[key] = target;
            if (!unchanged) {
              history[key] = target;
              dirty = true;
              persist();
            }
          };
          if (!reconcile(igd, previous, target, mapping.port.lan, mapping.description, registered)) {
            BOOST_LOG(debug) << "UPnP mapping unavailable or ownership unconfirmed: "sv << key;
            continue;
          }
          ++successes;
        }
        persist();
        if (successes != mappings.size()) {
          complete = false;
          BOOST_LOG(warning) << "UPnP mapped "sv << successes << '/' << mappings.size() << " ports"sv;
          continue;
        }
        if (!complete) {
          BOOST_LOG(info) << "Completed UPnP port mappings to "sv << client;
        }
        if (address_family == net::af_e::BOTH && create_ipv6_pinholes() && !complete) {
          BOOST_LOG(info) << "Successfully opened IPv6 pinholes on the IGD"sv;
        }
        complete = true;
      } while (!shutdown_event->view(REFRESH_INTERVAL));

      cleanup();
    }

    std::vector<mapping_t> mappings;  ///< Port mappings Sunshine should keep registered with the gateway.
    std::jthread upnp_thread;  ///< Worker thread that refreshes mappings until shutdown.
  };

  /**
   * @brief Start UPnP port mapping and return its shutdown guard.
   */
  std::unique_ptr<platf::deinit_t> start() {
    if (!config::sunshine.flags[config::flag::UPNP]) {
      return nullptr;
    }

    return std::make_unique<deinit_t>();
  }
}  // namespace upnp
