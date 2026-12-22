/**
 * @file protocol.hpp
 * @brief Protocol constants from SRD/docs/02-protocol.md §10.
 *
 * Names ending in _MS are milliseconds, _S are seconds.
 */
#ifndef VPN_PROTOCOL_HPP
#define VPN_PROTOCOL_HPP

#include <cstddef>
#include <cstdint>
#include <string_view>

namespace vpn::proto
{

/** Protocol versions. ALPN picks one per connection. */
enum class Version : std::uint8_t
{
	v2 = 2, /**< What v0.5.0 speaks. It never changes. */
	v3 = 3  /**< Starts with HELLO and WELCOME, and tolerates unknown messages. */
};

/**
 * @brief The TLS ALPN name of a protocol version.
 * @param version One of the listed versions.
 * @return Its name.
 */
[[nodiscard]] constexpr std::string_view alpn(Version version) noexcept
{
	return (Version::v3 == version) ? "useless-vpn/3" : "useless-vpn/2";
}

inline constexpr std::uint16_t DEFAULT_TCP_PORT = 443;
inline constexpr std::uint16_t DEFAULT_UDP_PORT = 52550;

// Frames inside the TLS stream: u16 length, then a body whose first byte is the frame type.
inline constexpr std::size_t TCP_PREFIX_SIZE = 2;
inline constexpr std::size_t MAX_FRAME_BODY = 4096;
inline constexpr std::uint8_t FRAME_CONTROL = 0;
inline constexpr std::uint8_t FRAME_DATA = 1;

// UDP datagrams: session_id, header, ciphertext, tag.
inline constexpr std::size_t UDP_PREFIX_SIZE = 4;
inline constexpr std::size_t HEADER_SIZE = 10;
inline constexpr std::size_t TAG_SIZE = 16;
inline constexpr std::size_t UDP_WORKER_BYTE = 2; /**< Offset of the worker byte in session_id. */

// HELLO and WELCOME: values that never get a meaning, so receivers must ignore them.
inline constexpr std::uint16_t RESERVED_FIELD_FIRST = 0x7A00;
inline constexpr std::uint16_t RESERVED_FIELD_LAST = 0x7AFF;
inline constexpr std::uint8_t RESERVED_ENTRY_FIRST = 0xF0; /**< The last one is 0xFF. */

inline constexpr std::uint16_t DEFAULT_MTU = 1400;
inline constexpr std::uint16_t MIN_MTU = 576;
inline constexpr std::uint16_t MAX_MTU = 1500;

inline constexpr std::uint64_t CONNECT_TIMEOUT_MS = 10000;
inline constexpr std::uint64_t HANDSHAKE_TIMEOUT_MS = 10000;
inline constexpr std::uint64_t TUN_CONFIG_TIMEOUT_MS = 10000;

inline constexpr std::uint64_t QUIET_MS = 10000;
inline constexpr std::uint64_t DEAD_MS = 30000;
inline constexpr std::uint64_t SERVER_IDLE_MS = 40000;

inline constexpr std::uint64_t UDP_PROBE_TIMEOUT_MS = 3000;
inline constexpr std::uint64_t UDP_SWITCH_TIMEOUT_MS = 5000;

inline constexpr std::uint32_t REKEY_INTERVAL_S = 300;
inline constexpr std::uint64_t REKEY_TIMEOUT_MS = 10000;
inline constexpr std::uint64_t KEY_GRACE_MS = 10000;
// AES-GCM limits for packets up to 2^11 bytes (RFC 9001, appendix B.1).
inline constexpr std::uint64_t REKEY_COUNTER_THRESHOLD = std::uint64_t{ 1 } << 27;
inline constexpr std::uint64_t COUNTER_HARD_LIMIT = std::uint64_t{ 1 } << 28;

inline constexpr std::uint32_t IP_LEASE_S = 300;
inline constexpr std::uint32_t HANDSHAKES_IN_PROGRESS = 16;
inline constexpr std::uint32_t HANDSHAKES_PER_IP = 5;
inline constexpr std::uint32_t HANDSHAKE_RATE_WINDOW_S = 10;

inline constexpr std::size_t REPLAY_WINDOW = 2048;

inline constexpr std::uint64_t BACKOFF_INITIAL_MS = 1000;
inline constexpr std::uint64_t BACKOFF_MAX_MS = 60000;

/** Queued TCP bytes per session above which data frames are dropped before SSL_write. */
inline constexpr std::size_t TCP_HIGH_WATER = std::size_t{ 256 } * 1024;
inline constexpr std::size_t IO_BATCH = 64;
inline constexpr std::size_t MAX_WORKERS = 16;

inline constexpr std::string_view LABEL_EXPORTER = "EXPORTER-useless-vpn-v2 udp";
inline constexpr std::string_view LABEL_C2S = "useless-vpn-v2 c2s";
inline constexpr std::string_view LABEL_S2C = "useless-vpn-v2 s2c";

} // namespace vpn::proto

#endif // VPN_PROTOCOL_HPP
