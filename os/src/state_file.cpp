#include "vpn/os/state_file.hpp"

#include "vpn/atomic_file.hpp"
#include "vpn/ini.hpp"

#include <algorithm>
#include <cerrno>
#include <fcntl.h>
#include <format>
#include <sys/stat.h>
#include <unistd.h>
#include <utility>

namespace vpn::os
{

namespace
{

constexpr mode_t MODE = 0600;

auto find(auto& entries, std::string_view section, std::string_view key)
{
	return std::ranges::find_if(entries,
	                            [section, key](const StateFile::Entry& entry)
	                            { return section == entry.section && key == entry.key; });
}

std::string to_text(const std::vector<StateFile::Entry>& entries)
{
	std::string_view section;
	std::string text;

	for (const StateFile::Entry& entry : entries)
	{
		if (section != entry.section)
		{
			section = entry.section;
			text += std::format("[{}]\n", section);
		}
		text += std::format("{} = {}\n", entry.key, entry.value);
	}
	return text;
}

/**
 * @brief Replaces a file's contents through its descriptor. The text is padded with blank lines up
 *        to the old length, so a crash before the truncation leaves no remains of the old text.
 */
Err overwrite(int fd, const std::string& text)
{
	struct stat info = {};
	std::size_t done = 0;

	if (0 != ::fstat(fd, &info))
	{
		return Err::io;
	}
	std::string padded = text;
	padded.resize(std::max(text.size(), static_cast<std::size_t>(info.st_size)), '\n');
	while (padded.size() > done)
	{
		const ssize_t n = ::pwrite(fd, padded.data() + done, padded.size() - done,
		                           static_cast<off_t>(done));

		if (0 <= n)
		{
			done += static_cast<std::size_t>(n);
		}
		else if (EINTR != errno)
		{
			return Err::io;
		}
	}
	return (0 == ::ftruncate(fd, static_cast<off_t>(text.size())) && 0 == ::fsync(fd)) ? Err::ok
	                                                                                   : Err::io;
}

/** @brief Deletes a file. It is emptied first, in case a power cut brings it back. */
Err remove(const std::string& path)
{
	const UniqueFd fd(::open(path.c_str(), O_RDWR | O_CLOEXEC));

	if (!fd)
	{
		return (ENOENT == errno) ? Err::ok : Err::io;
	}
	const Err err = overwrite(fd.get(), "");
	if (Err::ok != err)
	{
		return err;
	}
	return (0 == ::unlink(path.c_str())) ? Err::ok : Err::io;
}

} // namespace

StateFile::StateFile(std::string path) : path_(std::move(path))
{
}

Err StateFile::load()
{
	std::vector<Entry> entries;
	std::string section;
	std::string text;
	struct stat info = {};
	Err result = Err::ok;

	if (0 != ::stat(path_.c_str(), &info) && ENOENT == errno)
	{
		entries_.clear();
		return Err::ok;
	}
	if (Err::ok != file::read(path_, ini::MAX_FILE_SIZE, text))
	{
		return Err::io;
	}
	// A last line without a newline was cut short by a crash, so its change was never made.
	text.resize(text.rfind('\n') + 1);
	for (std::size_t begin = 0; text.size() > begin; begin = text.find('\n', begin) + 1)
	{
		const std::string_view raw =
		    std::string_view(text).substr(begin, text.find('\n', begin) - begin);
		const std::optional<ini::Line> line = ini::parse_line(raw);

		if (!line || (section.empty() && !line->key.empty()))
		{
			result = Err::protocol;
			if (raw.starts_with('['))
			{
				section.clear(); // the next entries don't belong to the section before
			}
		}
		else if (!line->section.empty())
		{
			section = line->section;
		}
		else if (!line->key.empty())
		{
			entries.push_back({ section, std::string(line->key),
			                    std::string(raw.substr(line->value_begin,
			                                           line->value_end - line->value_begin)) });
		}
	}
	entries_ = std::move(entries);
	return result;
}

Err StateFile::keep_open()
{
	fd_.reset(::open(path_.c_str(), O_RDWR | O_CREAT | O_CLOEXEC, MODE));
	return fd_ ? Err::ok : Err::io;
}

std::optional<std::string> StateFile::get(std::string_view section, std::string_view key) const
{
	const auto entry = find(entries_, section, key);

	return (entries_.end() == entry) ? std::nullopt : std::optional(entry->value);
}

Err StateFile::record(std::string_view section, std::string_view key, std::string_view value)
{
	std::vector<Entry> entries = entries_;
	const auto entry = find(entries, section, key);

	if (!ini::valid_name(section) || !ini::valid_name(key) || !ini::valid_value(value))
	{
		return Err::invalid;
	}
	if (entries.end() == entry)
	{
		entries.push_back({ std::string(section), std::string(key), std::string(value) });
	}
	else
	{
		entry->value = value;
	}
	return commit(std::move(entries));
}

Err StateFile::forget(std::string_view section, std::string_view key)
{
	std::vector<Entry> entries = entries_;
	const auto entry = find(entries, section, key);

	if (entries.end() == entry)
	{
		return Err::ok;
	}
	entries.erase(entry);
	return commit(std::move(entries));
}

Err StateFile::undo_all(const Undo& undo)
{
	Err result = Err::ok;

	for (std::size_t i = entries_.size(); 0 < i; --i)
	{
		Err err = undo(entries_[i - 1]);

		if (Err::ok == err)
		{
			std::vector<Entry> entries = entries_;

			entries.erase(entries.begin() + static_cast<std::ptrdiff_t>(i - 1));
			err = commit(std::move(entries));
		}
		if (Err::ok == result)
		{
			result = err;
		}
	}
	return result;
}

Err StateFile::clear()
{
	return commit({});
}

Err StateFile::commit(std::vector<Entry> entries)
{
	const std::string text = to_text(entries);
	Err err = Err::ok;

	if (fd_)
	{
		err = overwrite(fd_.get(), text);
	}
	else
	{
		err = text.empty() ? remove(path_) : file::write(path_, text, MODE);
	}
	if (Err::ok == err)
	{
		entries_ = std::move(entries);
	}
	return err;
}

} // namespace vpn::os
