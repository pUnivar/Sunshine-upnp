/**
 * @file tests/unit/test_upnp.cpp
 * @brief Test src/upnp.*
 */

// test includes
#include "../tests_common.h"

// standard includes
#include <array>
#include <optional>
#include <string_view>

// local includes
#include <src/upnp.h>
#include <src/upnp_leases.h>

TEST(UpnpIsValidIgdTest, RejectsNoIgd) {
  ASSERT_FALSE(upnp::is_valid_igd(upnp::igd_status_e::none));
}

TEST(UpnpIsValidIgdTest, AcceptsConnectedIgd) {
  ASSERT_TRUE(upnp::is_valid_igd(upnp::igd_status_e::connected));
}

#if (MINIUPNPC_API_VERSION >= 18)
TEST(UpnpIsValidIgdTest, AcceptsPrivateIpIgd) {
  // MiniUPnPc 2.2.8+ reports a valid connected IGD with a private IP address as igd_status_e::private_ip.
  ASSERT_TRUE(upnp::is_valid_igd(upnp::igd_status_e::private_ip));
}
#endif

TEST(UpnpIsValidIgdTest, AcceptsDisconnectedIgd) {
  // Regression test for #5462: MiniUPnPc 2.2.8+ reports a valid but disconnected IGD as
  // igd_status_e::disconnected. The old check (status == 1 || status == 2) rejected it, so UPnP port
  // mapping silently failed for routers advertising a valid IGD with NewConnectionStatus=Disconnected.
  ASSERT_TRUE(upnp::is_valid_igd(upnp::igd_status_e::disconnected));
}

TEST(UpnpIsValidIgdTest, RejectsUnknownDevice) {
  ASSERT_FALSE(upnp::is_valid_igd(upnp::igd_status_e::unknown_device));
}

TEST(UpnpIsValidIgdTest, RejectsOutOfRange) {
  ASSERT_FALSE(upnp::is_valid_igd(static_cast<upnp::igd_status_e>(-1)));
  ASSERT_FALSE(upnp::is_valid_igd(static_cast<upnp::igd_status_e>(5)));
  ASSERT_FALSE(upnp::is_valid_igd(static_cast<upnp::igd_status_e>(100)));
}

namespace {
  using upnp::entry_t;
  using upnp::lease_t;
  const lease_t target {"gateway", "192.0.2.10", "Sunshine - RTSP #abcdef123456"};  ///< Registration requested by the test host.
  const lease_t old {"gateway", "192.0.2.20", "Sunshine - RTSP #654321fedcba"};  ///< Previous DHCP registration.

  /**
   * @brief Single wildcard TCP slot with the failure modes of the test gateway.
   */
  struct fake_gateway_t {
    std::optional<entry_t> slot;  ///< Current occupant.
    bool hidden = false;  ///< Only visible in the generic table.
    bool permanent = false;  ///< Reject finite leases.
    bool rewrite = false;  ///< Discard descriptions after a successful add.
    bool deny_delete = false;  ///< Reject deletion.
    int error = 0;  ///< Specific lookup failure.
    int adds = 0;  ///< Add attempts.
    int deletes = 0;  ///< Delete attempts.
    lease_t active;  ///< Registration tracked for shutdown.

    /** @brief Test fixture's current wired and wireless addresses. */
    bool local(std::string_view client) const {
      return client == target.client || client == "192.0.2.11";
    }

    /** @brief Emulate the specific lookup. */
    int specific(entry_t &entry) const {
      if (error) {
        return error;
      }
      if (hidden || !slot) {
        return 714;
      }
      entry = *slot;
      return 0;
    }

    /** @brief Emulate the generic table. */
    std::optional<entry_t> generic() const {
      return slot;
    }

    /** @brief Simulate a router refusing conflicts or requiring a permanent lease. */
    int add(const lease_t &lease, bool unlimited) {
      ++adds;
      if (permanent && !unlimited) {
        return 725;
      }
      if (slot && (slot->client != lease.client || slot->port != "48010" || slot->description != lease.description)) {
        return 718;
      }
      slot = entry_t {lease.client, "48010", rewrite ? "other" : lease.description, true, unlimited};
      return 0;
    }

    /** @brief Record every attempted delete, even when refused. */
    bool remove(std::string_view client) {
      ++deletes;
      if (!slot || slot->client != client || deny_delete) {
        return false;
      }
      slot.reset();
      return true;
    }

    /** @brief Run the production reconciliation for this slot. */
    bool refresh(const lease_t &previous = {}) {
      return upnp::reconcile(*this, previous, target, "48010", "Sunshine - RTSP", [&]() {
        active = target;
      });
    }

    /** @brief Run the production exit check. */
    bool cleanup() {
      return upnp::release(*this, active, target.gateway, "48010");
    }
  };
}  // namespace

TEST(UpnpLeaseTest, PreservesUnrelatedRulesOnBothLookupPaths) {
  for (const bool hidden : {false, true}) {
    for (const auto &other : {
           entry_t {old.client, "48010", "Sunshine - RTSP", true, true},
           entry_t {old.client, "48010", "Sunshine - RTSP #another", true, false},
           entry_t {target.client, "9999", target.description, true, true},
           entry_t {target.client, "48010", "Other", true, true},
           entry_t {target.client, "48010", old.description, true, true},
         }) {
      fake_gateway_t igd;
      igd.hidden = hidden;
      igd.slot = other;
      EXPECT_FALSE(igd.refresh(old));
      EXPECT_FALSE(igd.cleanup());
      EXPECT_EQ(igd.deletes, 0);
      EXPECT_EQ(igd.adds, hidden ? 1 : 0);
      ASSERT_TRUE(igd.slot);
      EXPECT_EQ(igd.slot->description, other.description);
    }
  }
}

TEST(UpnpLeaseTest, RecoversRecordedDhcpLeaseButNotAnotherGatewayOrAddress) {
  for (const bool hidden : {false, true}) {
    fake_gateway_t igd;
    igd.hidden = hidden;
    igd.slot = entry_t {old.client, "48010", old.description, true, false};
    EXPECT_FALSE(igd.refresh({"elsewhere", old.client, old.description}));
    EXPECT_FALSE(igd.refresh({old.gateway, target.client, old.description}));
    EXPECT_EQ(igd.deletes, 0);
    igd.deny_delete = true;
    EXPECT_FALSE(igd.refresh(old));
    igd.deny_delete = false;
    ASSERT_TRUE(igd.refresh(old));
    ASSERT_TRUE(igd.slot);
    EXPECT_EQ(igd.slot->client, target.client);
    EXPECT_TRUE(igd.cleanup());
    EXPECT_FALSE(igd.slot);
  }
}

TEST(UpnpLeaseTest, MigratesLocalLegacyAndReusesOnlyVerifiedStaticRules) {
  fake_gateway_t igd;
  igd.permanent = true;
  igd.slot = entry_t {"192.0.2.11", "48010", "Sunshine - RTSP", true, true};
  ASSERT_TRUE(igd.refresh());
  EXPECT_EQ(igd.deletes, 1);
  EXPECT_EQ(igd.adds, 2);
  ASSERT_TRUE(igd.refresh(target));
  EXPECT_EQ(igd.adds, 2);
  igd.slot->enabled = false;
  EXPECT_TRUE(igd.refresh(target));
  EXPECT_EQ(igd.adds, 4);
  EXPECT_TRUE(igd.cleanup());
}

TEST(UpnpLeaseTest, TracksPartialSuccessAndRechecksOwnershipOnShutdown) {
  std::array<fake_gateway_t, 6> ports {};
  ports[0].error = 606;
  for (std::size_t i = 0; i < ports.size(); ++i) {
    EXPECT_EQ(ports[i].refresh(), i != 0);
  }
  EXPECT_EQ(ports[0].adds, 0);
  EXPECT_FALSE(ports[0].cleanup());
  for (std::size_t i = 1; i < ports.size(); ++i) {
    EXPECT_TRUE(ports[i].cleanup());
    EXPECT_FALSE(ports[i].slot);
  }
  ports[0].error = 0;
  ASSERT_TRUE(ports[0].refresh());
  ports[0].slot->description = "different host";
  EXPECT_FALSE(ports[0].cleanup());
  EXPECT_EQ(ports[0].deletes, 0);
}

TEST(UpnpLeaseTest, RejectsMisleadingSuccessAndHandlesLostEntries) {
  fake_gateway_t igd;
  igd.rewrite = true;
  EXPECT_FALSE(igd.refresh());
  EXPECT_FALSE(igd.cleanup());
  EXPECT_EQ(igd.deletes, 0);
  igd.slot.reset();
  EXPECT_FALSE(igd.cleanup());
  igd.rewrite = false;
  ASSERT_TRUE(igd.refresh());
  ASSERT_TRUE(igd.refresh(target));
  EXPECT_EQ(igd.adds, 3);
  igd.error = 501;
  EXPECT_FALSE(igd.cleanup());
  EXPECT_EQ(igd.deletes, 0);
}

TEST(UpnpLeaseTest, RequiresMatchingDiscoveryLanAndControlSourceWhenFiltered) {
  EXPECT_TRUE(upnp::route_matches("", old.client, ""));
  EXPECT_FALSE(upnp::route_matches("", "", ""));
  EXPECT_TRUE(upnp::route_matches(target.client, target.client, target.client));
  EXPECT_FALSE(upnp::route_matches(target.client, old.client, target.client));
  EXPECT_FALSE(upnp::route_matches(target.client, target.client, old.client));
  EXPECT_FALSE(upnp::route_matches(target.client, target.client, ""));
}
