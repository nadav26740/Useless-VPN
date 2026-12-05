/**
 * @file fuzz_ini.cpp
 * @brief The config file parser, and the client and server settings on top of it. A document
 *        that parses must write back as text that parses to the same entries.
 */
#include "fuzz_util.hpp"
#include "vpn/client/settings.hpp"
#include "vpn/ini.hpp"
#include "vpn/server/server_settings.hpp"

#include <algorithm>

using namespace vpn;

namespace
{

bool same(const std::vector<ini::Entry>& a, const std::vector<ini::Entry>& b)
{
	return std::ranges::equal(a, b,
	                          [](const ini::Entry& x, const ini::Entry& y)
	                          { return x.section == y.section && x.key == y.key && x.value == y.value; });
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size)
{
	const fuzz::Input input(data, size);
	const std::string_view text = input.text();
	ini::Document document;

	{
		server::ServerSettings settings;
		FileError error;

		(void)server::parse_server_settings(text, settings, error);
	}
	if (Err::ok != document.parse(text))
	{
		return 0;
	}
	client::Settings settings;
	FileError error;
	ini::Document again;

	(void)client::read_settings(document, settings, error);
	for (const ini::Entry& entry : document.entries())
	{
		FUZZ_CHECK(entry.value == document.get(entry.section, entry.key));
	}
	FUZZ_CHECK(Err::ok == again.parse(document.text()));
	FUZZ_CHECK(same(document.entries(), again.entries()));
	return 0;
}
