#include "vpn/keyfile.hpp"

#include "vpn/atomic_file.hpp"
#include "vpn/secret.hpp"
#include "vpn/unique_fd.hpp"

#include <algorithm>
#include <arpa/inet.h>
#include <cerrno>
#include <fcntl.h>
#include <filesystem>
#include <openssl/evp.h>
#include <sys/stat.h>
#include <unistd.h>
#include <utility>

namespace vpn::keyfile
{

namespace
{

constexpr std::string_view KEY_TYPE = "ed25519";
constexpr std::string_view BLANKS = " \t\r";
constexpr std::size_t MAX_SEED_FILE = 4096;
constexpr std::size_t MAX_KNOWN_HOSTS = std::size_t{ 1024 } * 1024;
constexpr mode_t MODE_BITS = 07777;

/** @brief Cuts the first blank-separated field off a line. Empty when there is none. */
std::string_view next_field(std::string_view& rest)
{
	rest.remove_prefix(std::min(rest.find_first_not_of(BLANKS), rest.size()));
	const std::string_view field = rest.substr(0, rest.find_first_of(BLANKS));
	rest.remove_prefix(field.size());
	return field;
}

/** @brief True for an IPv4 address. inet_pton accepts one spelling only, so text compares work. */
bool is_ipv4(const std::string& ip)
{
	in_addr address = {};

	return 1 == ::inet_pton(AF_INET, ip.c_str(), &address);
}

/** @brief Finds the only key in the text of a seed file. */
Err parse_seed(std::string_view text, crypto::SecretKey& seed)
{
	std::string_view found;

	while (!text.empty())
	{
		std::string_view line = next_line(text);
		const std::string_view field = next_field(line);

		if (field.empty() || field.starts_with('#'))
		{
			continue;
		}
		if (!found.empty() || !next_field(line).empty())
		{
			return Err::protocol;
		}
		found = field;
	}
	return decode_key(found, seed.span());
}

/** @brief Reads known_hosts. A missing file gives an empty text. */
Err read_known_hosts(const std::string& path, std::string& text)
{
	std::error_code error;

	// symlink_status, so that a dangling symlink is an error and not an empty file.
	if (std::filesystem::file_type::not_found ==
	    std::filesystem::symlink_status(path, error).type())
	{
		text.clear();
		return Err::ok;
	}
	return file::read(path, MAX_KNOWN_HOSTS, text);
}

} // namespace

std::string_view next_line(std::string_view& rest)
{
	const std::string_view line = rest.substr(0, rest.find('\n'));

	rest.remove_prefix(std::min(line.size() + 1, rest.size()));
	return line;
}

void append_key(std::string& text, std::span<const std::uint8_t, crypto::KEY_SIZE> key)
{
	const std::size_t start = text.size();

	text.resize(start + KEY_TEXT_SIZE);
	// EVP_EncodeBlock also writes a NUL, which lands on the string's own terminator.
	EVP_EncodeBlock(reinterpret_cast<unsigned char*>(text.data() + start), key.data(),
	                static_cast<int>(key.size()));
}

Err decode_key(std::string_view text, std::span<std::uint8_t, crypto::KEY_SIZE> key) noexcept
{
	SecretBytes<crypto::KEY_SIZE + 1> bytes; // the padding decodes to one extra byte
	SecretBytes<KEY_TEXT_SIZE + 1> again;

	if (KEY_TEXT_SIZE != text.size() ||
	    0 > EVP_DecodeBlock(bytes.data(), reinterpret_cast<const unsigned char*>(text.data()),
	                        static_cast<int>(text.size())))
	{
		return Err::protocol;
	}
	// EVP_DecodeBlock accepts malformed text, but only the correct text encodes back to itself.
	EVP_EncodeBlock(again.data(), bytes.data(), static_cast<int>(key.size()));
	if (0 != CRYPTO_memcmp(again.data(), text.data(), text.size()))
	{
		return Err::protocol;
	}
	std::copy_n(bytes.data(), key.size(), key.begin());
	return Err::ok;
}

std::string public_text(const crypto::PublicKey& key)
{
	std::string text(KEY_TYPE);

	text += ' ';
	append_key(text, key);
	return text;
}

std::string fingerprint(const crypto::PublicKey& key)
{
	crypto::Hash hash{};
	std::string text = "SHA256:";

	if (Err::ok != crypto::sha256(key, hash))
	{
		return {};
	}
	append_key(text, hash);
	text.pop_back(); // the padding
	return text;
}

Err load_seed(const std::string& path, uid_t owner, crypto::SecretKey& seed)
{
	SecretBytes<MAX_SEED_FILE> buffer;
	struct stat info = {};
	std::size_t size = 0;
	ssize_t n = 0;

	const UniqueFd fd(::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK));
	if (!fd || 0 != ::fstat(fd.get(), &info))
	{
		return Err::io;
	}
	if (!S_ISREG(info.st_mode) || 0600 != (info.st_mode & MODE_BITS) || owner != info.st_uid)
	{
		return Err::invalid;
	}
	do
	{
		n = ::read(fd.get(), buffer.data() + size, MAX_SEED_FILE - size);
		size += (0 < n) ? static_cast<std::size_t>(n) : 0;
	} while (0 < n || (0 > n && EINTR == errno));
	if (0 > n)
	{
		return Err::io;
	}
	if (MAX_SEED_FILE == size)
	{
		return Err::protocol;
	}
	return parse_seed({ reinterpret_cast<const char*>(buffer.data()), size }, seed);
}

Err check_secret_path(const std::string& path, bool overwrite)
{
	struct stat old = {};

	if (0 != ::lstat(path.c_str(), &old))
	{
		return (ENOENT == errno) ? Err::ok : Err::io;
	}
	if (!overwrite)
	{
		return Err::busy;
	}
	// file::write keeps the old owner, so another user's file would hand them the new secret.
	return (S_ISREG(old.st_mode) && ::geteuid() == old.st_uid) ? Err::ok : Err::invalid;
}

Err save_secret(const std::string& path, std::string_view text, bool overwrite)
{
	// Creating the file here makes the "doesn't exist yet" check safe against races.
	const UniqueFd created(::open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600));
	if (!created)
	{
		if (EEXIST != errno)
		{
			return Err::io;
		}
		if (const Err err = check_secret_path(path, overwrite); Err::ok != err)
		{
			return err;
		}
	}
	const Err err = file::write(path, text, 0600);
	if (Err::ok != err && created)
	{
		::unlink(path.c_str());
	}
	return err;
}

Err save_seed(const std::string& path, const crypto::SecretKey& seed, bool overwrite)
{
	std::string text;

	text.reserve(KEY_TEXT_SIZE + 1);
	append_key(text, seed.span());
	text += '\n';
	const Err err = save_secret(path, text, overwrite);
	wipe(text);
	return err;
}

std::string known_host_text(const KnownHost& host)
{
	return host.ip + ' ' + public_text(host.key);
}

Err parse_known_host(std::string_view line, KnownHost& host)
{
	KnownHost parsed{ std::string(next_field(line)), {} };

	if (parsed.ip.empty() || parsed.ip.starts_with('#'))
	{
		return Err::again;
	}
	if (!is_ipv4(parsed.ip) || KEY_TYPE != next_field(line) ||
	    Err::ok != decode_key(next_field(line), parsed.key) || !next_field(line).empty())
	{
		return Err::protocol;
	}
	host = std::move(parsed);
	return Err::ok;
}

Err find_known_host(const std::string& path, std::string_view ip,
                    std::optional<crypto::PublicKey>& key)
{
	std::string text;
	std::optional<crypto::PublicKey> found;

	key.reset();
	if (const Err err = read_known_hosts(path, text); Err::ok != err)
	{
		return err;
	}
	for (std::string_view rest = text; !rest.empty();)
	{
		KnownHost host;
		const Err err = parse_known_host(next_line(rest), host);

		if (Err::ok != err && Err::again != err)
		{
			return err;
		}
		if (Err::ok == err && ip == host.ip && !found)
		{
			found = host.key;
		}
	}
	key = found;
	return Err::ok;
}

Err put_known_host(const std::string& path, const KnownHost& host)
{
	const std::string new_line = known_host_text(host) + '\n';
	std::string text;
	std::string out;
	struct stat info = {};
	bool placed = false;

	if (!is_ipv4(host.ip))
	{
		return Err::invalid;
	}
	if (const Err err = read_known_hosts(path, text); Err::ok != err)
	{
		return err;
	}
	for (std::string_view rest = text; !rest.empty();)
	{
		const std::string_view line = next_line(rest);
		KnownHost old;
		const Err err = parse_known_host(line, old);

		if (Err::ok != err && Err::again != err)
		{
			return err;
		}
		if (Err::ok != err || host.ip != old.ip)
		{
			out.append(line) += '\n';
		}
		else if (!placed)
		{
			out += new_line;
			placed = true;
		}
	}
	if (!placed)
	{
		out += new_line;
	}
	const bool exists = 0 == ::stat(path.c_str(), &info);
	return file::write(path, out, exists ? (info.st_mode & MODE_BITS) : 0644);
}

} // namespace vpn::keyfile
