/**
 * @file atomic_file.h
 * @brief Private helper for vpn_common: crash-safe file replacement (write <path>.tmp, fsync,
 *        rename over <path>, fsync the directory).
 */
#ifndef VPN_ATOMIC_FILE_H
#define VPN_ATOMIC_FILE_H

#include <stddef.h>
#include <sys/types.h>

/**
 * @brief Atomically replaces (or creates) a file with the given contents.
 * @param path Target path.
 * @param data Contents (may be NULL when len is 0).
 * @param len Number of bytes.
 * @param mode File mode of the new file (applied with fchmod, so the umask doesn't matter).
 * @return VPN_OK; VPN_EINVAL for NULL arguments or a path too long; VPN_EIO when any step fails
 *         (the temp file is removed and the original is left untouched).
 */
int ATOMIC_WriteFile(const char* path, const void* data, size_t len, mode_t mode);

/**
 * @brief Reads a whole regular file into a NUL-terminated heap buffer.
 * @param path File path.
 * @param max_len Largest accepted size.
 * @param out Receives the buffer (free() it).
 * @param len Receives the length (may be NULL).
 * @return VPN_OK; VPN_EINVAL for NULL arguments; VPN_EIO when the file can't be read, isn't a
 *         regular file or is larger than max_len; VPN_ENOMEM.
 */
int ATOMIC_ReadFile(const char* path, size_t max_len, char** out, size_t* len);

#endif /* VPN_ATOMIC_FILE_H */
