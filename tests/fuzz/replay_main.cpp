/**
 * @file replay_main.cpp
 * @brief Runs a fuzz target once over every file of its corpus, for builds without libFuzzer.
 *
 * Usage: fuzz_<name> <corpus directory or file>...
 * Exits 0 when every input ran, 1 when an argument is missing or no input was found. A failed
 * check aborts, as it does under libFuzzer.
 */
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <vector>

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size);

namespace
{

/** @brief Runs one file. @return Whether it could be read. */
bool replay(const std::filesystem::path& path)
{
	std::ifstream file(path, std::ios::binary);

	if (!file)
	{
		std::cerr << "can't read " << path << "\n";
		return false;
	}
	const std::vector<char> bytes((std::istreambuf_iterator<char>(file)),
	                              std::istreambuf_iterator<char>());

	(void)LLVMFuzzerTestOneInput(reinterpret_cast<const std::uint8_t*>(bytes.data()), bytes.size());
	return true;
}

} // namespace

int main(int argc, char** argv)
{
	std::size_t inputs = 0;

	(void)LLVMFuzzerTestOneInput(nullptr, 0);
	for (int i = 1; argc > i; ++i)
	{
		const std::filesystem::path path(argv[i]);
		std::error_code error;

		if (std::filesystem::is_directory(path, error))
		{
			for (const auto& entry : std::filesystem::recursive_directory_iterator(path))
			{
				if (!entry.is_regular_file())
				{
					continue;
				}
				if (!replay(entry.path()))
				{
					return 1;
				}
				++inputs;
			}
			continue;
		}
		if (!replay(path))
		{
			return 1;
		}
		++inputs;
	}
	std::cout << inputs << " inputs replayed\n";
	return (0 == inputs) ? 1 : 0;
}
