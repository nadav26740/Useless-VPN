#include "vpn/os/netlink.hpp"

#include <algorithm>
#include <arpa/inet.h>
#include <cerrno>
#include <charconv>
#include <cstring>
#include <libmnl/libmnl.h>
#include <linux/rtnetlink.h>
#include <memory>
#include <net/if.h>
#include <span>

namespace vpn::os::netlink
{

namespace
{

constexpr std::size_t REQUEST_SIZE = 256;
constexpr int DUMP_ATTEMPTS = 10;
constexpr std::uint32_t IPV6_METRIC = 1; // The best one. For IPv4, that's 0, the default.

using Request = std::vector<std::uint8_t>;

struct SocketCloser
{
	void operator()(mnl_socket* socket) const noexcept
	{
		(void)mnl_socket_close(socket);
	}
};

struct Network
{
	std::uint8_t family = 0;
	std::uint8_t prefix = 0;
	std::array<std::uint8_t, 16> bytes{};

	[[nodiscard]] std::size_t size() const noexcept
	{
		return (AF_INET == family) ? 4 : 16;
	}
};

/** Outcome of a request: 0 or an errno value, and its text. */
struct Result
{
	int code = 0;
	std::string text;
};

/** @brief Parses "address/prefix". Without a prefix, the network is that single address. */
std::optional<Network> parse_network(const std::string& text)
{
	const std::size_t slash = text.find('/');
	const std::string address = text.substr(0, slash);
	Network network;

	network.family = (std::string::npos == address.find(':')) ? AF_INET : AF_INET6;
	if (1 != ::inet_pton(network.family, address.c_str(), network.bytes.data()))
	{
		return std::nullopt;
	}
	network.prefix = static_cast<std::uint8_t>(network.size() * 8);
	if (std::string::npos != slash)
	{
		const char* const end = text.data() + text.size();
		unsigned prefix = 0;
		const auto [stop, code] = std::from_chars(text.data() + slash + 1, end, prefix);

		if (std::errc{} != code || end != stop || network.prefix < prefix)
		{
			return std::nullopt;
		}
		network.prefix = static_cast<std::uint8_t>(prefix);
	}
	return network;
}

/** @brief Tells whether an address has bits after its prefix, as in 10.0.0.1/8. */
bool has_host_bits(const Network& network) noexcept
{
	for (std::size_t bit = network.prefix; network.size() * 8 > bit; ++bit)
	{
		if (0 != (network.bytes[bit / 8] & (0x80U >> (bit % 8))))
		{
			return true;
		}
	}
	return false;
}

nlmsghdr* header_of(Request& request) noexcept
{
	return reinterpret_cast<nlmsghdr*>(request.data());
}

/** @brief Starts a message. @return Its zeroed fixed part, e.g. an rtmsg. */
template <class Body>
Body* start(Request& request, std::uint16_t type, int flags)
{
	nlmsghdr* const header = mnl_nlmsg_put_header(request.data());

	header->nlmsg_type = type;
	header->nlmsg_flags = static_cast<std::uint16_t>(NLM_F_REQUEST | flags);
	return static_cast<Body*>(mnl_nlmsg_put_extra_header(header, sizeof(Body)));
}

/** @brief Calls visit for each attribute after the first offset bytes of a message's payload. */
template <class Visit>
void for_each_attribute(const nlmsghdr* message, std::size_t offset, Visit visit)
{
	const char* const end = static_cast<const char*>(mnl_nlmsg_get_payload_tail(message));
	const auto* attribute =
	    static_cast<const nlattr*>(mnl_nlmsg_get_payload_offset(message, offset));

	while (mnl_attr_ok(attribute,
	                   static_cast<int>(end - reinterpret_cast<const char*>(attribute))))
	{
		visit(attribute);
		attribute = mnl_attr_next(attribute);
	}
}

/** @brief Copies an attribute's payload, up to the size of out. */
void copy_payload(const nlattr* attribute, std::span<std::uint8_t> out)
{
	const std::size_t size = std::min<std::size_t>(mnl_attr_get_payload_len(attribute), out.size());

	std::memcpy(out.data(), mnl_attr_get_payload(attribute), size);
}

/** @brief Reads a u32 attribute. One of the wrong size gives 0. */
std::uint32_t u32_payload(const nlattr* attribute)
{
	return (sizeof(std::uint32_t) == mnl_attr_get_payload_len(attribute))
	           ? mnl_attr_get_u32(attribute)
	           : 0;
}

Result failure(int code)
{
	return { code, std::strerror(code) };
}

/** @brief Reads the kernel's verdict, with its explanation if it sent one. */
Result read_verdict(const nlmsghdr* message)
{
	nlmsgerr verdict = {};

	if (sizeof(verdict) > mnl_nlmsg_get_payload_len(message))
	{
		return failure(EBADMSG);
	}
	std::memcpy(&verdict, mnl_nlmsg_get_payload(message), sizeof(verdict));
	if (0 == verdict.error)
	{
		return {};
	}
	Result result = failure(-verdict.error);
	if (0 != (message->nlmsg_flags & NLM_F_ACK_TLVS))
	{
		// The attributes follow a copy of the request, unless the kernel cut it to its header.
		const std::size_t echoed = (0 != (message->nlmsg_flags & NLM_F_CAPPED))
		                               ? 0
		                               : verdict.msg.nlmsg_len - sizeof(nlmsghdr);
		for_each_attribute(message, sizeof(verdict) + echoed,
		                   [&result](const nlattr* attribute)
		                   {
			                   if (NLMSGERR_ATTR_MSG == mnl_attr_get_type(attribute))
			                   {
				                   const std::string text(
				                       static_cast<const char*>(mnl_attr_get_payload(attribute)),
				                       mnl_attr_get_payload_len(attribute));
				                   // The payload includes the terminating NUL.
				                   result.text += " (" + std::string(text.c_str()) + ")";
			                   }
		                   });
	}
	return result;
}

/** @brief Reads the end of a dump, which carries an error when the dump is incomplete. */
Result read_dump_end(const nlmsghdr* message)
{
	int code = 0;

	if (sizeof(code) <= mnl_nlmsg_get_payload_len(message))
	{
		std::memcpy(&code, mnl_nlmsg_get_payload(message), sizeof(code));
	}
	return (0 > code) ? failure(-code) : Result{};
}

/**
 * @brief Sends a request and waits for the kernel's answer.
 * @param request Message.
 * @param routes Receives the routes of a dump. May be nullptr.
 */
Result transact(Request& request, std::vector<wire::RouteEntry>* routes = nullptr)
{
	const std::unique_ptr<mnl_socket, SocketCloser> socket(
	    mnl_socket_open2(NETLINK_ROUTE, SOCK_CLOEXEC));
	std::vector<std::uint8_t> answer(MNL_SOCKET_DUMP_SIZE);
	int enable = 1;

	if (nullptr == socket || 0 != mnl_socket_bind(socket.get(), 0, MNL_SOCKET_AUTOPID))
	{
		return failure(errno);
	}
	// Without this option, errors only lack their explanation.
	(void)mnl_socket_setsockopt(socket.get(), NETLINK_EXT_ACK, &enable, sizeof(enable));
	if (0 > mnl_socket_sendto(socket.get(), request.data(), header_of(request)->nlmsg_len))
	{
		return failure(errno);
	}
	while (true)
	{
		const ssize_t received =
		    mnl_socket_recvfrom(socket.get(), answer.data(), answer.size());
		int left = static_cast<int>(received);

		if (0 >= received)
		{
			return failure((0 == received) ? EBADMSG : errno);
		}
		for (const nlmsghdr* message = header_of(answer); mnl_nlmsg_ok(message, left);
		     message = mnl_nlmsg_next(message, &left))
		{
			if (0 != (message->nlmsg_flags & NLM_F_DUMP_INTR))
			{
				return failure(EINTR);
			}
			if (NLMSG_ERROR == message->nlmsg_type)
			{
				return read_verdict(message);
			}
			if (NLMSG_DONE == message->nlmsg_type)
			{
				return read_dump_end(message);
			}
			const std::optional<wire::RouteEntry> route = wire::decode_route(message);
			if (nullptr != routes && route)
			{
				routes->push_back(*route);
			}
		}
	}
}

/** @brief Reads all routes, again when they change meanwhile. */
Result dump_routes(std::uint8_t family, std::vector<wire::RouteEntry>& routes)
{
	Request request(REQUEST_SIZE);
	Result result = failure(EINTR);

	start<rtmsg>(request, RTM_GETROUTE, NLM_F_DUMP)->rtm_family = family;
	for (int attempt = 0; DUMP_ATTEMPTS > attempt && EINTR == result.code; ++attempt)
	{
		routes.clear();
		result = transact(request, &routes);
	}
	return result;
}

/** @brief Turns a result into the return value and message of a public function. */
Err report(const Result& result, const std::string& action, std::string& error)
{
	if (0 == result.code)
	{
		return Err::ok;
	}
	error = "can't " + action + ": " + result.text;
	return Err::io;
}

/** @brief Like report(), but the object of a delete may be missing, alone or with its interface. */
Err report_delete(const Result& result, const std::string& action, std::string& error)
{
	const bool missing = ESRCH == result.code || ENODEV == result.code || ENXIO == result.code ||
	                     EADDRNOTAVAIL == result.code;

	return missing ? Err::ok : report(result, action, error);
}

Result find_link(const std::string& interface, unsigned& index)
{
	index = ::if_nametoindex(interface.c_str());
	return (0 == index) ? failure(errno) : Result{};
}

/** @brief Adds or deletes an address. */
Result change_address(std::uint16_t type, int flags, const std::string& interface,
                      const Network& address)
{
	Request request(REQUEST_SIZE);
	unsigned index = 0;

	if (Result result = find_link(interface, index); 0 != result.code)
	{
		return result;
	}
	auto* const body = start<ifaddrmsg>(request, type, NLM_F_ACK | flags);
	body->ifa_family = address.family;
	body->ifa_prefixlen = address.prefix;
	body->ifa_index = index;
	if (AF_INET6 == address.family)
	{
		// Otherwise the address can't be used until the kernel has looked for duplicates.
		body->ifa_flags = IFA_F_NODAD;
	}
	mnl_attr_put(header_of(request), IFA_LOCAL, address.size(), address.bytes.data());
	mnl_attr_put(header_of(request), IFA_ADDRESS, address.size(), address.bytes.data());
	return transact(request);
}

/** @brief Looks for the route of a request. @return Code 0, ESRCH if missing, or an error. */
Result find_route(Request& request)
{
	const std::optional<wire::RouteEntry> wanted = wire::decode_route(header_of(request));
	std::vector<wire::RouteEntry> routes;

	if (!wanted)
	{
		return failure(EINVAL);
	}
	if (Result result = dump_routes(wanted->family, routes); 0 != result.code)
	{
		return result;
	}
	const bool found =
	    std::ranges::any_of(routes,
	                        [&wanted](wire::RouteEntry route)
	                        {
		                        // The kernel fills in the interface when a request has none.
		                        if (0 == wanted->interface)
		                        {
			                        route.interface = 0;
		                        }
		                        return *wanted == route;
	                        });
	return found ? Result{} : failure(ESRCH);
}

} // namespace

namespace wire
{

std::vector<std::uint8_t> encode_route(std::uint16_t type, const Route& route, unsigned interface)
{
	const std::optional<Network> destination = parse_network(route.destination);
	const std::optional<Network> gateway = parse_network(route.gateway);
	const bool has_gateway = !route.gateway.empty();
	const bool has_way = has_gateway || 0 != interface;
	const bool is_delete = RTM_DELROUTE == type;
	Request request(REQUEST_SIZE);

	if (!destination || has_host_bits(*destination) || has_way == route.unreachable ||
	    (has_gateway && (!gateway || gateway->family != destination->family ||
	                     gateway->size() * 8 != gateway->prefix)))
	{
		return {};
	}
	auto* const body =
	    start<rtmsg>(request, type, NLM_F_ACK | (is_delete ? 0 : NLM_F_CREATE | NLM_F_EXCL));
	nlmsghdr* const header = header_of(request);
	body->rtm_family = destination->family;
	body->rtm_dst_len = destination->prefix;
	body->rtm_table = RT_TABLE_MAIN;
	body->rtm_type = route.unreachable ? RTN_UNREACHABLE : RTN_UNICAST;
	if (is_delete)
	{
		body->rtm_scope = RT_SCOPE_NOWHERE; // Any scope.
	}
	else
	{
		body->rtm_protocol = RTPROT_STATIC;
		body->rtm_scope = (has_gateway || route.unreachable) ? RT_SCOPE_UNIVERSE : RT_SCOPE_LINK;
		body->rtm_flags = (has_gateway && 0 != interface) ? RTNH_F_ONLINK : 0;
	}
	mnl_attr_put(header, RTA_DST, destination->size(), destination->bytes.data());
	if (has_gateway)
	{
		mnl_attr_put(header, RTA_GATEWAY, gateway->size(), gateway->bytes.data());
	}
	if (AF_INET6 == destination->family)
	{
		mnl_attr_put_u32(header, RTA_PRIORITY, IPV6_METRIC);
	}
	if (0 != interface)
	{
		mnl_attr_put_u32(header, RTA_OIF, interface);
	}
	return request;
}

std::optional<RouteEntry> decode_route(const nlmsghdr* message)
{
	RouteEntry route;
	rtmsg body = {};

	if ((RTM_NEWROUTE != message->nlmsg_type && RTM_DELROUTE != message->nlmsg_type) ||
	    sizeof(body) > mnl_nlmsg_get_payload_len(message))
	{
		return std::nullopt;
	}
	std::memcpy(&body, mnl_nlmsg_get_payload(message), sizeof(body));
	route.family = body.rtm_family;
	route.prefix = body.rtm_dst_len;
	route.type = body.rtm_type;
	route.table = body.rtm_table;
	for_each_attribute(message, sizeof(body),
	                   [&route](const nlattr* attribute)
	                   {
		                   switch (mnl_attr_get_type(attribute))
		                   {
		                   case RTA_DST:
			                   copy_payload(attribute, route.destination);
			                   break;
		                   case RTA_GATEWAY:
			                   copy_payload(attribute, route.gateway);
			                   break;
		                   case RTA_VIA:
			                   route.foreign_gateway = true;
			                   break;
		                   case RTA_OIF:
			                   route.interface = u32_payload(attribute);
			                   break;
		                   case RTA_PRIORITY:
			                   route.metric = u32_payload(attribute);
			                   break;
		                   case RTA_TABLE:
			                   route.table = u32_payload(attribute);
			                   break;
		                   default:
			                   break;
		                   }
	                   });
	return route;
}

} // namespace wire

Err link_index(const std::string& interface, unsigned& index, std::string& error)
{
	return report(find_link(interface, index), "find interface " + interface, error);
}

Err set_link_up(const std::string& interface, std::uint32_t mtu, std::string& error)
{
	Request request(REQUEST_SIZE);
	unsigned index = 0;

	if (const Err err = link_index(interface, index, error); Err::ok != err)
	{
		return err;
	}
	auto* const body = start<ifinfomsg>(request, RTM_NEWLINK, NLM_F_ACK);
	body->ifi_index = static_cast<int>(index);
	body->ifi_flags = IFF_UP;
	body->ifi_change = IFF_UP;
	mnl_attr_put_u32(header_of(request), IFLA_MTU, mtu);
	return report(transact(request), "bring up " + interface, error);
}

Err delete_link(const std::string& interface, std::string& error)
{
	Request request(REQUEST_SIZE);
	unsigned index = 0;
	Result result = find_link(interface, index);

	if (0 == result.code)
	{
		start<ifinfomsg>(request, RTM_DELLINK, NLM_F_ACK)->ifi_index = static_cast<int>(index);
		result = transact(request);
	}
	return report_delete(result, "delete interface " + interface, error);
}

Err add_address(const std::string& interface, const std::string& address, std::string& error)
{
	const std::optional<Network> parsed = parse_network(address);

	if (!parsed)
	{
		error = "invalid address: " + address;
		return Err::invalid;
	}
	const Result result =
	    change_address(RTM_NEWADDR, NLM_F_CREATE | NLM_F_EXCL, interface, *parsed);
	return (EEXIST == result.code)
	           ? Err::ok
	           : report(result, "add address " + address + " to " + interface, error);
}

Err delete_address(const std::string& interface, const std::string& address, std::string& error)
{
	const std::optional<Network> parsed = parse_network(address);

	if (!parsed)
	{
		error = "invalid address: " + address;
		return Err::invalid;
	}
	return report_delete(change_address(RTM_DELADDR, 0, interface, *parsed),
	                     "delete address " + address + " from " + interface, error);
}

Err add_route(const Route& route, std::string& error)
{
	unsigned index = 0;

	if (!route.interface.empty())
	{
		if (const Err err = link_index(route.interface, index, error); Err::ok != err)
		{
			return err;
		}
	}
	Request request = wire::encode_route(RTM_NEWROUTE, route, index);
	if (request.empty())
	{
		error = "invalid route to " + route.destination;
		return Err::invalid;
	}
	const Result result = transact(request);
	if (EEXIST == result.code && 0 == find_route(request).code)
	{
		return Err::ok;
	}
	return report(result, "add route to " + route.destination, error);
}

Err delete_route(const Route& route, std::string& error)
{
	const std::string action = "delete route to " + route.destination;
	unsigned index = 0;

	if (!route.interface.empty())
	{
		if (const Result result = find_link(route.interface, index); 0 != result.code)
		{
			return report_delete(result, action, error);
		}
	}
	Request request = wire::encode_route(RTM_DELROUTE, route, index);
	if (request.empty())
	{
		error = "invalid route to " + route.destination;
		return Err::invalid;
	}
	// The kernel takes the first route that fits the request, even one of another type or gateway.
	Result result = find_route(request);
	if (0 == result.code)
	{
		result = transact(request);
	}
	return report_delete(result, action, error);
}

Err default_route(Route& route, std::string& error)
{
	std::array<char, INET_ADDRSTRLEN> gateway{};
	std::array<char, IF_NAMESIZE> interface{};
	std::vector<wire::RouteEntry> routes;

	if (const Result result = dump_routes(AF_INET, routes); 0 != result.code)
	{
		return report(result, "read routes", error);
	}
	std::erase_if(routes,
	              [](const wire::RouteEntry& entry)
	              {
		              return 0 != entry.prefix || RTN_UNICAST != entry.type ||
		                     RT_TABLE_MAIN != entry.table || 0 == entry.interface ||
		                     entry.foreign_gateway;
	              });
	const auto best = std::ranges::min_element(routes, {}, &wire::RouteEntry::metric);
	if (routes.end() == best || nullptr == ::if_indextoname(best->interface, interface.data()))
	{
		error = "no IPv4 default route";
		return Err::io;
	}
	route = { .destination = "0.0.0.0/0", .interface = interface.data() };
	if (std::array<std::uint8_t, 16>{} != best->gateway)
	{
		route.gateway = ::inet_ntop(AF_INET, best->gateway.data(), gateway.data(), gateway.size());
	}
	return Err::ok;
}

} // namespace vpn::os::netlink
