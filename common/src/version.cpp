#include "vpn/version.hpp"

namespace vpn
{

std::string_view software_version() noexcept
{
	return VPN_SOFTWARE_VERSION; // defined in common/CMakeLists.txt
}

} // namespace vpn
