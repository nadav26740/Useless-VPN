#include "vpn/replay.hpp"

namespace vpn
{

bool ReplayWindow::check(std::uint64_t counter) const noexcept
{
	return counter > highest_ || (proto::REPLAY_WINDOW > highest_ - counter &&
	                              !seen_[counter % proto::REPLAY_WINDOW]);
}

void ReplayWindow::update(std::uint64_t counter) noexcept
{
	if (counter > highest_)
	{
		if (proto::REPLAY_WINDOW <= counter - highest_)
		{
			seen_.reset();
		}
		else
		{
			for (std::uint64_t skipped = highest_ + 1; counter != skipped; ++skipped)
			{
				seen_[skipped % proto::REPLAY_WINDOW] = false;
			}
		}
		highest_ = counter;
	}
	else if (proto::REPLAY_WINDOW <= highest_ - counter)
	{
		return;
	}
	seen_[counter % proto::REPLAY_WINDOW] = true;
}

} // namespace vpn
