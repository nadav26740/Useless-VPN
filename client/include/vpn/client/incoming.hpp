/**
 * @file incoming.hpp
 * @brief What the client receives (SRD/docs/03-client-architecture.md §3): decrypted TLS bytes
 *        become frames, and UDP datagrams are checked and opened in place.
 */
#ifndef VPN_CLIENT_INCOMING_HPP
#define VPN_CLIENT_INCOMING_HPP

#include "vpn/buffer.hpp"
#include "vpn/control_msg.hpp"
#include "vpn/framing.hpp"
#include "vpn/packet.hpp"
#include "vpn/tls_session.hpp"

#include <array>
#include <cstdint>
#include <span>
#include <string_view>

namespace vpn::client
{

/** Where IncomingModule delivers. */
class IIncomingSink
{
public:
	IIncomingSink() = default;
	virtual ~IIncomingSink() = default;
	IIncomingSink(const IIncomingSink&) = delete;
	IIncomingSink& operator=(const IIncomingSink&) = delete;

	/** @brief A valid frame or datagram arrived on a channel. Comes before its content. */
	virtual void on_valid(ctrl::Channel channel) = 0;

	/** @brief An IP packet for tun0. */
	virtual void on_packet(std::span<const std::uint8_t> packet) = 0;

	/**
	 * @brief A control message. Over UDP only UDP_PROBE_PONG gets here; over TCP everything that
	 *        is allowed on TCP.
	 */
	virtual void on_control(const ctrl::Message& message, ctrl::Channel channel) = 0;

	/** @brief A bad frame or message over TCP: send `ERROR PROTOCOL_ERROR` + `CLOSE`. */
	virtual void on_protocol_error(std::string_view reason) = 0;

	/** @brief TLS failed or the server ended it. */
	virtual void on_tls_end(std::string_view reason) = 0;
};

/** One session's receive side. Runs on the network thread. */
class IncomingModule
{
public:
	/** All references must outlive the module. */
	IncomingModule(TlsSession& tls, PacketCodec& codec, IIncomingSink& sink);

	IncomingModule(const IncomingModule&) = delete;
	IncomingModule& operator=(const IncomingModule&) = delete;

	/** @param version From ALPN, once TLS is up. It decides which messages over TCP are known. */
	void set_version(proto::Version version) noexcept;

	/** @param session_id From TUN_CONFIG or WELCOME: datagrams with another one are dropped. */
	void set_session_id(std::uint32_t session_id) noexcept;

	/**
	 * @brief Reads every decrypted byte the TLS session has and delivers its frames. Stops early
	 *        after stop().
	 */
	void read_frames() noexcept;

	/**
	 * @brief Checks and opens a datagram from the server, then delivers it. Bad ones are dropped.
	 * @param datagram The datagram.
	 * @param now_ms The loop's time.
	 * @return Whether it was accepted.
	 */
	bool on_datagram(PacketBuffer& datagram, std::uint64_t now_ms) noexcept;

	/** @brief Delivers nothing more. The session calls it when it ends. */
	void stop() noexcept;

	/** @return Datagrams dropped as bad. */
	[[nodiscard]] std::uint64_t dropped() const noexcept;

private:
	void on_frame(const Frame& frame);

	TlsSession& tls_;
	PacketCodec& codec_;
	IIncomingSink& sink_;
	TcpFramer framer_;
	proto::Version version_ = proto::Version::v2;
	std::uint32_t session_id_ = 0;
	bool stopped_ = false;
	std::uint64_t dropped_ = 0;
	std::array<std::uint8_t, 16384> plain_{};
};

} // namespace vpn::client

#endif // VPN_CLIENT_INCOMING_HPP
