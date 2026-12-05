#include "vpn/server/authorized.hpp"

#include "vpn/atomic_file.hpp"
#include "vpn/bundle.hpp"
#include "vpn/keyfile.hpp"
#include "vpn/server/slots.hpp"
#include "vpn/values.hpp"

#include <algorithm>
#include <sstream>
#include <utility>

namespace vpn::server
{

namespace
{

constexpr std::size_t MAX_FILE_SIZE = std::size_t{ 1024 } * 1024;
constexpr std::string_view KEY_TYPE = "ed25519";
constexpr std::string_view NAME_FIELD = "name=";
constexpr std::string_view IP_FIELD = "ip=";

/** @brief Parses a user's line. @return nullptr, or what is wrong with it. */
const char* parse_client(std::istringstream& words, AuthorizedClient& client)
{
	std::string word;

	if (!(words >> word) || KEY_TYPE != word)
	{
		return "the line must start with ed25519";
	}
	if (!(words >> word) || Err::ok != keyfile::decode_key(word, client.key))
	{
		return "bad public key";
	}
	while (words >> word)
	{
		if (word.starts_with(NAME_FIELD) && client.name.empty())
		{
			client.name = word.substr(NAME_FIELD.size());
		}
		else if (word.starts_with(IP_FIELD) && !client.pinned_ip)
		{
			client.pinned_ip = values::parse_ip4(word.substr(IP_FIELD.size()));
			if (!client.pinned_ip)
			{
				return "bad ip";
			}
		}
		else
		{
			return "unknown or repeated field";
		}
	}
	return bundle::valid_name(client.name) ? nullptr : "missing or bad name";
}

std::string to_line(const AuthorizedClient& client)
{
	std::string out = keyfile::public_text(client.key);

	out.append(" ").append(NAME_FIELD).append(client.name);
	if (client.pinned_ip)
	{
		out.append(" ").append(IP_FIELD).append(values::to_text(*client.pinned_ip));
	}
	return out;
}

} // namespace

AuthorizedClients::AuthorizedClients(TunConfig::Ip4 subnet) noexcept : subnet_(subnet)
{
}

/** @brief Checks that a pinned address is a client address of the subnet. */
bool AuthorizedClients::pin_allowed(const AuthorizedClient& client) const noexcept
{
	return !client.pinned_ip ||
	       (std::equal(subnet_.begin(), subnet_.end() - 1, client.pinned_ip->begin()) &&
	        FIRST_SLOT <= client.pinned_ip->back() && LAST_SLOT >= client.pinned_ip->back());
}

/** @brief Looks for a user that clashes with a new one. @return nullptr, or what is taken. */
const char* AuthorizedClients::conflict(const std::vector<Line>& lines,
                                        const AuthorizedClient& client)
{
	for (const Line& line : lines)
	{
		if (!line.client)
		{
			continue;
		}
		if (client.name == line.client->name)
		{
			return "the name is used twice";
		}
		if (client.key == line.client->key)
		{
			return "the key is used twice";
		}
		if (client.pinned_ip && client.pinned_ip == line.client->pinned_ip)
		{
			return "the ip is used twice";
		}
	}
	return nullptr;
}

Err AuthorizedClients::parse(std::string_view text, FileError& error)
{
	std::vector<Line> lines;

	while (!text.empty())
	{
		Line line{ std::string(keyfile::next_line(text)), std::nullopt };
		std::istringstream words(line.raw);

		if ((words >> std::ws).eof() || '#' == words.peek())
		{
			lines.push_back(std::move(line));
			continue;
		}
		AuthorizedClient client;
		const char* problem = parse_client(words, client);

		if (nullptr == problem && !pin_allowed(client))
		{
			problem = "the ip isn't a client address of the subnet";
		}
		if (nullptr == problem)
		{
			problem = conflict(lines, client);
		}
		if (nullptr != problem)
		{
			error = { lines.size() + 1, problem };
			return Err::protocol;
		}
		line.client = std::move(client);
		lines.push_back(std::move(line));
	}
	lines_ = std::move(lines);
	return Err::ok;
}

Err AuthorizedClients::load(const std::string& path, FileError& error)
{
	std::string text;

	if (Err::ok != file::read(path, MAX_FILE_SIZE, text))
	{
		error = { 0, "can't read " + path };
		return Err::io;
	}
	return parse(text, error);
}

Err AuthorizedClients::save(const std::string& path) const
{
	return file::write(path, text(), 0600);
}

Err AuthorizedClients::add(const AuthorizedClient& client)
{
	if (!bundle::valid_name(client.name) || !pin_allowed(client))
	{
		return Err::invalid;
	}
	if (nullptr != conflict(lines_, client))
	{
		return Err::busy;
	}
	lines_.push_back({ to_line(client), client });
	return Err::ok;
}

bool AuthorizedClients::remove(std::string_view name)
{
	return 0 != std::erase_if(lines_, [name](const Line& line)
	                          { return line.client && name == line.client->name; });
}

std::optional<AuthorizedClient> AuthorizedClients::find(std::string_view name) const
{
	for (const Line& line : lines_)
	{
		if (line.client && name == line.client->name)
		{
			return line.client;
		}
	}
	return std::nullopt;
}

std::vector<AuthorizedClient> AuthorizedClients::clients() const
{
	std::vector<AuthorizedClient> out;

	for (const Line& line : lines_)
	{
		if (line.client)
		{
			out.push_back(*line.client);
		}
	}
	return out;
}

std::string AuthorizedClients::text() const
{
	std::string out;

	for (const Line& line : lines_)
	{
		out.append(line.raw) += '\n';
	}
	return out;
}

} // namespace vpn::server
