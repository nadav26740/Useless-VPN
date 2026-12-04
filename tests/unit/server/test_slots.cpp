#include "test_main.hpp"
#include "vpn/bytes.hpp"
#include "vpn/protocol.hpp"
#include "vpn/server/authorized_client.hpp"
#include "vpn/server/data_session.hpp"
#include "vpn/server/slots.hpp"

#include <array>

using namespace vpn;

TEST(session_id_has_the_worker_where_the_udp_filter_reads_it)
{
	const std::uint32_t id = server::make_session_id(0xABCD, 3, 23);
	std::array<std::uint8_t, proto::UDP_PREFIX_SIZE> wire{};

	bytes::put(wire.data(), id);
	ASSERT_EQ(0xAB, wire[0]);
	ASSERT_EQ(3, wire[proto::UDP_WORKER_BYTE]);
	ASSERT_EQ(23, server::slot_of(id));
}

TEST(slot_owners_start_empty)
{
	server::SlotOwners owners;

	ASSERT_EQ(server::NO_WORKER, owners.get(0));
	ASSERT_EQ(server::NO_WORKER, owners.get(255));
	owners.set(23, 2);
	ASSERT_EQ(2, owners.get(23));
}

TEST(data_session_starts_on_tcp_without_udp)
{
	const server::DataSession session;

	ASSERT_TRUE(server::Transport::tcp == session.transport);
	ASSERT_TRUE(!session.udp_allowed);
}
