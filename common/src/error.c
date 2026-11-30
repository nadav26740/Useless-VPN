#include "vpn/error.h"

const char* VPN_StrError(int err)
{
	switch (err)
	{
	case VPN_OK:
		return "ok";
	case VPN_EINVAL:
		return "invalid argument";
	case VPN_ENOMEM:
		return "out of memory";
	case VPN_EIO:
		return "i/o error";
	case VPN_EPROTO:
		return "protocol error";
	case VPN_ETIMEOUT:
		return "timeout";
	case VPN_ECRYPTO:
		return "crypto failure";
	case VPN_ECLOSED:
		return "closed";
	case VPN_EBUSY:
		return "busy";
	case VPN_EAGAIN:
		return "try again";
	default:
		return "unknown error";
	}
}
