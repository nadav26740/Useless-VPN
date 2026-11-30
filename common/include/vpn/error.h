/**
 * @file error.h
 * @brief Error codes shared by every useless-vpn module.
 *
 * Functions return VPN_OK (0) on success and a negative vpn_err_t on failure.
 */
#ifndef VPN_ERROR_H
#define VPN_ERROR_H

typedef enum
{
	VPN_OK = 0,
	VPN_EINVAL = -1,
	VPN_ENOMEM = -2,
	VPN_EIO = -3,
	VPN_EPROTO = -4,
	VPN_ETIMEOUT = -5,
	VPN_ECRYPTO = -6,
	VPN_ECLOSED = -7,
	VPN_EBUSY = -8,
	VPN_EAGAIN = -9
} vpn_err_t;

/**
 * @brief Returns a short, static, human-readable name for an error code.
 *
 * @param err A vpn_err_t value (any int is accepted).
 * @return A static NUL-terminated string. Never NULL: unknown values give "unknown error".
 */
const char* VPN_StrError(int err);

#endif /* VPN_ERROR_H */
