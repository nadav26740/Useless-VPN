/**
 * @file state_file.hpp
 * @brief Record of the network changes a program has made, so that the next start can undo them
 *        after a crash: SRD/docs/05-os-integration.md §6, SRD/docs/11-server-os-integration.md §5.
 *
 * The file is INI, with the entries in the order they were recorded. A section header can appear
 * more than once because of that.
 */
#ifndef VPN_OS_STATE_FILE_HPP
#define VPN_OS_STATE_FILE_HPP

#include "vpn/error.hpp"
#include "vpn/unique_fd.hpp"

#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace vpn::os
{

/** Every change is on disk when its function returns Err::ok. Not thread-safe. */
class StateFile
{
public:
	struct Entry
	{
		std::string section;
		std::string key;
		std::string value;
	};

	/** Undoes one change. Undoing something that is already gone must return Err::ok. */
	using Undo = std::function<Err(const Entry&)>;

	/**
	 * @brief Creates an empty record. The file isn't touched yet.
	 * @param path The state file.
	 */
	explicit StateFile(std::string path);

	/**
	 * @brief Reads what an earlier run recorded. A missing or empty file means a clean shutdown.
	 * @return Err::ok, Err::io when the file can't be read, or Err::protocol when it has damaged
	 *         lines. Then entries() holds the undamaged ones, which can still be undone.
	 */
	Err load();

	/**
	 * @brief Opens the file now, and writes through that descriptor from then on. Call it before
	 *        dropping privileges: later writes then need no permissions on the path.
	 * @return Err::ok or Err::io.
	 */
	Err keep_open();

	/** @brief The recorded changes, oldest first. */
	[[nodiscard]] const std::vector<Entry>& entries() const noexcept
	{
		return entries_;
	}

	/**
	 * @brief Looks up a value.
	 * @param section Section name.
	 * @param key Key name.
	 * @return The value, or nothing when it isn't recorded.
	 */
	[[nodiscard]] std::optional<std::string> get(std::string_view section,
	                                             std::string_view key) const;

	/**
	 * @brief Records a change. Call it before making the change, and don't make the change if this
	 *        fails. An entry that exists gets the new value and keeps its place in the order.
	 * @param section Section name, e.g. "network".
	 * @param key Key name, e.g. "tun_created".
	 * @param value What undoing the change needs to know.
	 * @return Err::ok, Err::invalid for a name or value that INI can't hold, or Err::io.
	 */
	Err record(std::string_view section, std::string_view key, std::string_view value);

	/**
	 * @brief Removes an entry after its change was undone. A missing entry is ignored.
	 * @param section Section name.
	 * @param key Key name.
	 * @return Err::ok or Err::io.
	 */
	Err forget(std::string_view section, std::string_view key);

	/**
	 * @brief Undoes every change, newest first, and forgets each one that succeeds. A failure doesn't
	 *        stop the rest, and its entry stays in the file for a later try.
	 * @param undo Called once per entry. It must not change this object, but it may call get(): the
	 *        entries recorded before the current one are still there.
	 * @return Err::ok, or the first error.
	 */
	Err undo_all(const Undo& undo);

	/**
	 * @brief Forgets everything. Like after the last forget(), the file is then deleted, or emptied
	 *        if keep_open() was called.
	 * @return Err::ok or Err::io.
	 */
	Err clear();

private:
	/** @brief Writes the new entries, and keeps the old ones if that fails. */
	Err commit(std::vector<Entry> entries);

	std::string path_;
	UniqueFd fd_; // none: replace the file on every write
	std::vector<Entry> entries_;
};

} // namespace vpn::os

#endif // VPN_OS_STATE_FILE_HPP
