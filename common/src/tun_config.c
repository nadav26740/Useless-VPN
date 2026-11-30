#include "vpn/tun_config.h"

#include "bytes.h"
#include "vpn/error.h"
#include "vpn/protocol.h"

#include <string.h>

/** @brief Validates the fields shared by encode and decode. */
static bool TUNCFG_Valid(const tun_config_t* cfg);

static bool TUNCFG_Valid(const tun_config_t* cfg)
{
	if (TUNCFG_PREFIX_LEN != cfg->prefix_len || VPN_MIN_MTU > cfg->mtu || VPN_MAX_MTU < cfg->mtu)
	{
		return false;
	}
	if (0 != (cfg->features & TUNCFG_FEATURES_RESERVED))
	{
		return false;
	}
	if (TUNCFG_HasIpv6(cfg) && (0 == cfg->prefix6_len || 128 < cfg->prefix6_len))
	{
		return false;
	}
	if (TUNCFG_HasDns(cfg) && (1 > cfg->dns_count || TUNCFG_MAX_DNS < cfg->dns_count))
	{
		return false;
	}
	return true;
}

bool TUNCFG_HasIpv6(const tun_config_t* cfg)
{
	return 0 != (cfg->features & TUNCFG_FEATURE_IPV6);
}

bool TUNCFG_HasDns(const tun_config_t* cfg)
{
	return 0 != (cfg->features & TUNCFG_FEATURE_DNS);
}

size_t TUNCFG_EncodedSize(const tun_config_t* cfg)
{
	size_t size = TUNCFG_MIN_SIZE;

	if (TUNCFG_HasIpv6(cfg))
	{
		size += 17;
	}
	if (TUNCFG_HasDns(cfg))
	{
		size += 1 + 4 * (size_t)cfg->dns_count;
	}
	return size;
}

int TUNCFG_Encode(const tun_config_t* cfg, uint8_t* out, size_t cap, size_t* written)
{
	size_t pos = 0;
	size_t i = 0;

	if (NULL == cfg || NULL == out || NULL == written || !TUNCFG_Valid(cfg) ||
	    TUNCFG_EncodedSize(cfg) > cap)
	{
		return VPN_EINVAL;
	}
	memcpy(out, cfg->tun_ip, 4);
	out[4] = cfg->prefix_len;
	BYTES_PutU32(out + 5, cfg->session_id);
	BYTES_PutU16(out + 9, cfg->mtu);
	out[11] = cfg->features;
	pos = TUNCFG_MIN_SIZE;
	if (TUNCFG_HasIpv6(cfg))
	{
		memcpy(out + pos, cfg->tun_ip6, 16);
		out[pos + 16] = cfg->prefix6_len;
		pos += 17;
	}
	if (TUNCFG_HasDns(cfg))
	{
		out[pos++] = cfg->dns_count;
		for (i = 0; cfg->dns_count > i; ++i)
		{
			memcpy(out + pos, cfg->dns[i], 4);
			pos += 4;
		}
	}
	*written = pos;
	return VPN_OK;
}

int TUNCFG_Decode(const uint8_t* in, size_t len, tun_config_t* out)
{
	size_t pos = TUNCFG_MIN_SIZE;
	size_t i = 0;

	if (NULL == in || NULL == out)
	{
		return VPN_EINVAL;
	}
	memset(out, 0, sizeof(*out));
	if (TUNCFG_MIN_SIZE > len)
	{
		return VPN_EPROTO;
	}
	memcpy(out->tun_ip, in, 4);
	out->prefix_len = in[4];
	out->session_id = BYTES_GetU32(in + 5);
	out->mtu = BYTES_GetU16(in + 9);
	out->features = in[11];
	if (TUNCFG_HasIpv6(out))
	{
		if (pos + 17 > len)
		{
			return VPN_EPROTO;
		}
		memcpy(out->tun_ip6, in + pos, 16);
		out->prefix6_len = in[pos + 16];
		pos += 17;
	}
	if (TUNCFG_HasDns(out))
	{
		if (pos + 1 > len)
		{
			return VPN_EPROTO;
		}
		out->dns_count = in[pos++];
		if (1 > out->dns_count || TUNCFG_MAX_DNS < out->dns_count ||
		    pos + 4 * (size_t)out->dns_count > len)
		{
			return VPN_EPROTO;
		}
		for (i = 0; out->dns_count > i; ++i)
		{
			memcpy(out->dns[i], in + pos, 4);
			pos += 4;
		}
	}
	if (pos != len || !TUNCFG_Valid(out))
	{
		return VPN_EPROTO;
	}
	return VPN_OK;
}
