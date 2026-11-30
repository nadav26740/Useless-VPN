/**
 * @file ini.h
 * @brief INI parser and line-preserving writer (prefix INI_): SRD/docs/04-config-and-control.md §1.
 *
 * Rules: `[section]` headers and `key = value` entries, whitespace around keys and values
 * trimmed. Comments start with ';' or '#' on their own line, or after a value when preceded by
 * whitespace. Every line is kept, so saving changes only the value part of changed entries
 * (a trailing comment stays). A missing key is appended at the end of its section, a missing
 * section at the end of the file. Saving is atomic (<path>.tmp, fsync, rename).
 *
 * The parser rejects syntax errors, entries before the first section, duplicate sections and
 * duplicate keys. Unknown sections or keys are the caller's business (see INI_ForEach).
 */
#ifndef VPN_INI_H
#define VPN_INI_H

#include <stdbool.h>
#include <stddef.h>

#define INI_MAX_FILE_SIZE (1024 * 1024)

typedef struct ini_doc ini_doc_t;

/**
 * Visitor for INI_ForEach. Returning non-zero stops the walk, and INI_ForEach returns that value.
 */
typedef int (*ini_visit_fn_t)(void* ctx, const char* section, const char* key, const char* value,
                              int line_no);

/**
 * @brief Creates an empty document.
 * @return The document, or NULL when out of memory.
 */
ini_doc_t* INI_CreateEmpty(void);

/**
 * @brief Parses INI text.
 * @param text Text (need not be NUL-terminated).
 * @param len Text length.
 * @param out Receives the document.
 * @param err_line Receives the 1-based line number of a syntax error, 0 otherwise (may be NULL).
 * @return VPN_OK; VPN_EINVAL for NULL arguments; VPN_EPROTO for a syntax error (bad line, entry
 *         before any section, duplicate section or key, bad name); VPN_ENOMEM.
 */
int INI_Parse(const char* text, size_t len, ini_doc_t** out, int* err_line);

/**
 * @brief Reads and parses a file (at most INI_MAX_FILE_SIZE bytes).
 * @param path File path.
 * @param out Receives the document.
 * @param err_line Receives the line of a syntax error, 0 otherwise (may be NULL).
 * @return VPN_OK; VPN_EIO when the file can't be read; otherwise as INI_Parse.
 */
int INI_Load(const char* path, ini_doc_t** out, int* err_line);

/** @brief Destroys a document. @param doc Document; NULL is ignored. */
void INI_Destroy(ini_doc_t* doc);

/**
 * @brief Looks up a value.
 * @param doc Document.
 * @param section Section name.
 * @param key Key name.
 * @return The trimmed value (owned by doc, valid until the next INI_Set or INI_Destroy), "" for
 *         an empty value, or NULL when the key is missing.
 */
const char* INI_Get(const ini_doc_t* doc, const char* section, const char* key);

/**
 * @brief Tells whether a section exists.
 * @param doc Document.
 * @param section Section name.
 * @return true when present.
 */
bool INI_HasSection(const ini_doc_t* doc, const char* section);

/**
 * @brief Sets a value, keeping the rest of the line (padding and trailing comment). A missing key
 *        is appended after the last entry of its section; a missing section is appended at the end.
 * @param doc Document.
 * @param section Section name ([A-Za-z0-9_.-]+).
 * @param key Key name ([A-Za-z0-9_.-]+).
 * @param value Value; must not contain a newline, start or end with whitespace, or contain ';' or
 *        '#' right after whitespace (it would read back as a comment).
 * @return VPN_OK; VPN_EINVAL for NULL arguments, a bad name or a bad value; VPN_ENOMEM.
 */
int INI_Set(ini_doc_t* doc, const char* section, const char* key, const char* value);

/**
 * @brief Calls fn for every entry, in file order.
 * @param doc Document.
 * @param fn Visitor.
 * @param ctx Visitor context.
 * @return VPN_OK, VPN_EINVAL for NULL arguments, or the visitor's non-zero return value.
 */
int INI_ForEach(const ini_doc_t* doc, ini_visit_fn_t fn, void* ctx);

/**
 * @brief Renders the document to text.
 * @param doc Document.
 * @param out Receives a NUL-terminated heap buffer (free() it).
 * @param len Receives the length (may be NULL).
 * @return VPN_OK; VPN_EINVAL for NULL arguments; VPN_ENOMEM.
 */
int INI_Serialize(const ini_doc_t* doc, char** out, size_t* len);

/**
 * @brief Saves the document atomically. An existing file keeps its mode; a new file gets 0644.
 * @param doc Document.
 * @param path File path.
 * @return VPN_OK; VPN_EINVAL for NULL arguments; VPN_ENOMEM; VPN_EIO when writing fails (the
 *         original file is left untouched).
 */
int INI_Save(const ini_doc_t* doc, const char* path);

/**
 * @brief Parses a boolean: true/false, on/off, 1/0.
 * @param value Text.
 * @param out Receives the value.
 * @return VPN_OK, or VPN_EINVAL for NULL arguments or any other text.
 */
int INI_ParseBool(const char* value, bool* out);

#endif /* VPN_INI_H */
