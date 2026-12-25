/**
 * @file src/upnp_leases.h
 * @brief IPv4 lease reconciliation shared by the IGD worker and simulated gateways.
 */
#pragma once

// standard includes
#include <optional>
#include <string>
#include <string_view>

namespace upnp {
  /**
   * @brief A wildcard-remote-host entry returned for one external port and protocol.
   */
  struct entry_t {
    std::string client;  ///< Internal client IPv4.
    std::string port;  ///< Internal port.
    std::string description;  ///< Description returned by the gateway.
    bool enabled;  ///< Whether traffic is forwarded.
    bool permanent;  ///< A zero-duration lease.
  };

  /**
   * @brief Last successful registration of an external port and protocol.
   */
  struct lease_t {
    std::string gateway;  ///< Root description, control URL and service type.
    std::string client;  ///< Last registered IPv4 address.
    std::string description;  ///< Instance-specific description sent to the IGD.

    /**
     * @brief Match a registration against the gateway's current entry.
     * @param id Current gateway identity.
     * @param entry Observed forwarding entry.
     * @param port Expected internal port.
     * @return True for a matching registration, including a previous DHCP address.
     */
    bool matches(std::string_view id, const entry_t &entry, std::string_view port) const {
      return !description.empty() && gateway == id && client == entry.client &&
             entry.port == port && description == entry.description;
    }
  };

  /**
   * @brief Reject filtered discovery if either IGD connection used another local address.
   * @param selected IPv4 selector or empty for automatic selection.
   * @param lan Local address reported by MiniUPnPc.
   * @param control Local source selected for the control URL.
   * @return Whether the mapping target agrees with the selected route.
   */
  inline bool route_matches(std::string_view selected, std::string_view lan, std::string_view control) {
    return !lan.empty() && (selected.empty() || (selected == lan && selected == control));
  }

  /**
   * @brief Reconcile one external port without inferring ownership from its description alone.
   * @param igd Gateway operations bound to this external port, protocol and wildcard remote host.
   * @param previous Last successful registration for this port and protocol, if any.
   * @param target Registration to request for the current address.
   * @param port Expected internal port.
   * @param legacy Original untagged Sunshine description.
   * @param registered Save a successful add before readback, which may fail or be delayed.
   * @return True when a matching static rule was reused or registration succeeded.
   */
  template<class Gateway, class Registered>
  bool reconcile(Gateway &igd, const lease_t &previous, const lease_t &target, std::string_view port, std::string_view legacy, Registered registered) {
    auto replaceable = [&](const entry_t &entry) {
      // Old releases had no instance tag. Never use historical IP alone to claim an untagged rule.
      return previous.matches(target.gateway, entry, port) ||
             (entry.port == port && entry.description == legacy && igd.local(entry.client));
    };

    entry_t entry {};
    const auto result = igd.specific(entry);
    if (result == 0) {
      if (!replaceable(entry)) {
        return false;
      }
      if (entry.client != target.client || entry.description == legacy) {
        if (!igd.remove(entry.client)) {
          return false;
        }
      } else if (entry.permanent && entry.enabled && target.matches(target.gateway, entry, port)) {
        registered();
        return true;
      }
    } else if (result != 714) {
      // A failed lookup does not establish that the slot is free.
      return false;
    }

    auto add = [&]() {
      const int status = igd.add(target, false);
      return status == 725 ? igd.add(target, true) : status;
    };
    auto status = add();
    if (status == 718) {
      // Some IGDs hide the old client's entry from the specific lookup.
      const auto conflict = igd.generic();
      if (!conflict || !replaceable(*conflict) || !igd.remove(conflict->client)) {
        return false;
      }
      status = add();
    }
    if (status != 0) {
      return false;
    }
    registered();
    // A successful SOAP reply alone cannot prove that the IGD stored our target or tag.
    const auto check = igd.specific(entry);
    if (check == 714) {
      const auto hidden = igd.generic();
      return hidden && hidden->enabled && target.matches(target.gateway, *hidden, port);
    }
    return check == 0 && entry.enabled && target.matches(target.gateway, entry, port);
  }

  /**
   * @brief Re-read before deleting, including when another client took over a port.
   * @param igd Bound gateway operations.
   * @param lease Registration from this worker.
   * @param gateway Identity of the gateway being queried.
   * @param port Required internal port.
   * @return True only when the matching rule was removed.
   */
  template<class Gateway>
  bool release(Gateway &igd, const lease_t &lease, std::string_view gateway, std::string_view port) {
    if (lease.gateway != gateway || lease.description.empty()) {
      return false;
    }
    entry_t entry {};
    const auto status = igd.specific(entry);
    if (status == 714) {
      const auto hidden = igd.generic();
      if (!hidden) {
        return false;
      }
      entry = *hidden;
    } else if (status != 0) {
      return false;
    }
    return lease.matches(gateway, entry, port) && igd.remove(entry.client);
  }
}  // namespace upnp
