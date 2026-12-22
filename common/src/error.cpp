#include "vpn/error.hpp"

namespace vpn
{

const char* to_string(Err err) noexcept
{
	switch (err)
	{
	case Err::ok:
		return "ok";
	case Err::invalid:
		return "invalid argument";
	case Err::no_memory:
		return "out of memory";
	case Err::io:
		return "I/O error";
	case Err::protocol:
		return "protocol error";
	case Err::timeout:
		return "timeout";
	case Err::crypto:
		return "crypto error";
	case Err::closed:
		return "closed";
	case Err::busy:
		return "busy";
	case Err::again:
		return "try again";
	case Err::unsupported:
		return "unsupported";
	}
	return "unknown error";
}

} // namespace vpn
