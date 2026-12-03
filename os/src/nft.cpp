#include "vpn/os/nft.hpp"

#include <memory>
#include <nftables/libnftables.h>
#include <sstream>

namespace vpn::os::nft
{

namespace
{

struct ContextCloser
{
	void operator()(nft_ctx* context) const noexcept
	{
		nft_ctx_free(context);
	}
};

/** @brief Runs commands and collects what they print. */
Err run_with_output(const std::string& commands, std::string& output, std::string& error)
{
	const std::unique_ptr<nft_ctx, ContextCloser> context(nft_ctx_new(NFT_CTX_DEFAULT));

	// Without buffers, libnftables prints to our stdout and stderr.
	if (nullptr == context || 0 != nft_ctx_buffer_output(context.get()) ||
	    0 != nft_ctx_buffer_error(context.get()))
	{
		error = "can't start libnftables";
		return Err::io;
	}
	if (0 != nft_run_cmd_from_buffer(context.get(), commands.c_str()))
	{
		error = nft_ctx_get_error_buffer(context.get());
		if (error.ends_with('\n'))
		{
			error.pop_back();
		}
		return Err::io;
	}
	output = nft_ctx_get_output_buffer(context.get());
	return Err::ok;
}

} // namespace

Err run(const std::string& commands, std::string& error)
{
	std::string ignored;

	return run_with_output(commands, ignored, error);
}

Err delete_table(const std::string& name, std::string& error)
{
	// Adding the table first makes the delete succeed when it was missing.
	return run("add table inet " + name + "\ndelete table inet " + name + "\n", error);
}

Err find_forward_drops(std::string_view own_table, std::vector<std::string>& chains,
                       std::string& error)
{
	std::string listing;

	if (const Err err = run_with_output("list chains\n", listing, error); Err::ok != err)
	{
		return err;
	}
	chains = parse_forward_drops(listing, own_table);
	return Err::ok;
}

std::vector<std::string> parse_forward_drops(const std::string& listing,
                                             std::string_view own_table)
{
	std::istringstream lines(listing);
	std::vector<std::string> found;
	std::string line;
	std::string family;
	std::string table;
	std::string chain;

	while (std::getline(lines, line))
	{
		std::istringstream words(line);
		std::string keyword;

		words >> keyword;
		if ("table" == keyword)
		{
			words >> family >> table;
		}
		else if ("chain" == keyword)
		{
			words >> chain;
		}
		else if ("type" == keyword && std::string::npos != line.find(" hook forward ") &&
		         std::string::npos != line.find("policy drop;") &&
		         // The other families don't see routed packets.
		         ("ip" == family || "ip6" == family || "inet" == family) &&
		         !("inet" == family && own_table == table))
		{
			found.push_back(family);
			found.back().append(" ").append(table).append(" ").append(chain);
		}
	}
	return found;
}

} // namespace vpn::os::nft
