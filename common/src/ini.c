#include "vpn/ini.h"

#include "atomic_file.h"
#include "vpn/error.h"

#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

typedef enum
{
	INI_LINE_OTHER = 0, /* blank or comment */
	INI_LINE_SECTION,
	INI_LINE_ENTRY
} ini_line_kind_t;

typedef struct
{
	char* raw;
	ini_line_kind_t kind;
	size_t section;     /* index into sections, for SECTION and ENTRY lines */
	char* key;          /* ENTRY only */
	char* value;        /* ENTRY only, trimmed */
	size_t value_start; /* ENTRY only: offsets of the value part inside raw */
	size_t value_end;
} ini_line_t;

struct ini_doc
{
	ini_line_t* lines;
	size_t line_count;
	size_t line_cap;
	char** sections;
	size_t section_count;
	size_t section_cap;
	bool trailing_newline;
};

/** @brief True for space or tab (or CR, so CRLF files trim cleanly). */
static bool INI_IsSpace(char c);
/** @brief True for a valid section or key name. */
static bool INI_ValidName(const char* s, size_t len);
/** @brief Copies len bytes into a new NUL-terminated string. */
static char* INI_Dup(const char* s, size_t len);
/** @brief Frees the strings of one line. */
static void INI_FreeLine(ini_line_t* line);
/** @brief Inserts a line at index (takes ownership of its strings). */
static int INI_InsertLine(ini_doc_t* doc, size_t index, const ini_line_t* line);
/** @brief Adds a section name and returns its index. */
static int INI_AddSection(ini_doc_t* doc, const char* name, size_t len, size_t* index);
/** @brief Finds a section index. */
static bool INI_FindSection(const ini_doc_t* doc, const char* name, size_t* index);
/** @brief Finds the line of an entry. */
static ini_line_t* INI_FindEntry(const ini_doc_t* doc, const char* section, const char* key);
/** @brief Parses one raw line into line (raw already set). */
static int INI_ParseLine(ini_doc_t* doc, ini_line_t* line, bool* have_section, size_t* cur);
/** @brief Builds an entry line "key = value". */
static int INI_MakeEntry(ini_line_t* line, size_t section, const char* key, const char* value);
/** @brief Checks that a value can be written and read back unchanged. */
static bool INI_ValidValue(const char* value);

static bool INI_IsSpace(char c)
{
	return ' ' == c || '\t' == c || '\r' == c;
}

static bool INI_ValidName(const char* s, size_t len)
{
	size_t i = 0;

	if (0 == len)
	{
		return false;
	}
	for (i = 0; len > i; ++i)
	{
		char c = s[i];

		if (!(('a' <= c && 'z' >= c) || ('A' <= c && 'Z' >= c) || ('0' <= c && '9' >= c) ||
		      '_' == c || '.' == c || '-' == c))
		{
			return false;
		}
	}
	return true;
}

static bool INI_ValidValue(const char* value)
{
	size_t len = strlen(value);
	size_t i = 0;

	if (0 < len && (INI_IsSpace(value[0]) || INI_IsSpace(value[len - 1])))
	{
		return false;
	}
	for (i = 0; len > i; ++i)
	{
		if ('\n' == value[i] || '\r' == value[i])
		{
			return false;
		}
		if ((';' == value[i] || '#' == value[i]) && (0 == i || INI_IsSpace(value[i - 1])))
		{
			return false;
		}
	}
	return true;
}

static char* INI_Dup(const char* s, size_t len)
{
	char* out = malloc(len + 1);

	if (NULL != out)
	{
		memcpy(out, s, len);
		out[len] = '\0';
	}
	return out;
}

static void INI_FreeLine(ini_line_t* line)
{
	free(line->raw);
	free(line->key);
	free(line->value);
	memset(line, 0, sizeof(*line));
}

static int INI_InsertLine(ini_doc_t* doc, size_t index, const ini_line_t* line)
{
	if (doc->line_count == doc->line_cap)
	{
		size_t cap = (0 == doc->line_cap) ? 32 : doc->line_cap * 2;
		ini_line_t* grown = realloc(doc->lines, cap * sizeof(*grown));

		if (NULL == grown)
		{
			return VPN_ENOMEM;
		}
		doc->lines = grown;
		doc->line_cap = cap;
	}
	memmove(&doc->lines[index + 1], &doc->lines[index],
	        (doc->line_count - index) * sizeof(*doc->lines));
	doc->lines[index] = *line;
	++doc->line_count;
	return VPN_OK;
}

static int INI_AddSection(ini_doc_t* doc, const char* name, size_t len, size_t* index)
{
	char* copy = NULL;

	if (doc->section_count == doc->section_cap)
	{
		size_t cap = (0 == doc->section_cap) ? 8 : doc->section_cap * 2;
		char** grown = realloc(doc->sections, cap * sizeof(*grown));

		if (NULL == grown)
		{
			return VPN_ENOMEM;
		}
		doc->sections = grown;
		doc->section_cap = cap;
	}
	copy = INI_Dup(name, len);
	if (NULL == copy)
	{
		return VPN_ENOMEM;
	}
	doc->sections[doc->section_count] = copy;
	*index = doc->section_count++;
	return VPN_OK;
}

static bool INI_FindSection(const ini_doc_t* doc, const char* name, size_t* index)
{
	size_t i = 0;

	for (i = 0; doc->section_count > i; ++i)
	{
		if (0 == strcmp(doc->sections[i], name))
		{
			*index = i;
			return true;
		}
	}
	return false;
}

static ini_line_t* INI_FindEntry(const ini_doc_t* doc, const char* section, const char* key)
{
	size_t sec = 0;
	size_t i = 0;

	if (!INI_FindSection(doc, section, &sec))
	{
		return NULL;
	}
	for (i = 0; doc->line_count > i; ++i)
	{
		ini_line_t* line = &doc->lines[i];

		if (INI_LINE_ENTRY == line->kind && sec == line->section && 0 == strcmp(line->key, key))
		{
			return line;
		}
	}
	return NULL;
}

static int INI_ParseLine(ini_doc_t* doc, ini_line_t* line, bool* have_section, size_t* cur)
{
	const char* raw = line->raw;
	size_t len = strlen(raw);
	size_t b = 0;
	size_t e = len;
	const char* eq = NULL;

	while (b < e && INI_IsSpace(raw[b]))
	{
		++b;
	}
	while (e > b && INI_IsSpace(raw[e - 1]))
	{
		--e;
	}
	if (b == e || ';' == raw[b] || '#' == raw[b])
	{
		line->kind = INI_LINE_OTHER;
		return VPN_OK;
	}
	if ('[' == raw[b])
	{
		size_t nb = b + 1;
		size_t ne = 0;
		size_t after = 0;
		size_t index = 0;
		int rc = VPN_OK;

		ne = nb;
		while (ne < e && ']' != raw[ne])
		{
			++ne;
		}
		if (ne == e)
		{
			return VPN_EPROTO;
		}
		after = ne + 1;
		while (after < e && INI_IsSpace(raw[after]))
		{
			++after;
		}
		if (after != e && ';' != raw[after] && '#' != raw[after])
		{
			return VPN_EPROTO;
		}
		while (nb < ne && INI_IsSpace(raw[nb]))
		{
			++nb;
		}
		while (ne > nb && INI_IsSpace(raw[ne - 1]))
		{
			--ne;
		}
		if (!INI_ValidName(raw + nb, ne - nb))
		{
			return VPN_EPROTO;
		}
		{
			char name[256];

			if (sizeof(name) <= ne - nb)
			{
				return VPN_EPROTO;
			}
			memcpy(name, raw + nb, ne - nb);
			name[ne - nb] = '\0';
			if (INI_FindSection(doc, name, &index))
			{
				return VPN_EPROTO;
			}
		}
		rc = INI_AddSection(doc, raw + nb, ne - nb, &index);
		if (VPN_OK != rc)
		{
			return rc;
		}
		line->kind = INI_LINE_SECTION;
		line->section = index;
		*have_section = true;
		*cur = index;
		return VPN_OK;
	}

	eq = memchr(raw + b, '=', e - b);
	if (NULL == eq || !*have_section)
	{
		return VPN_EPROTO;
	}
	{
		size_t kb = b;
		size_t ke = (size_t)(eq - raw);
		size_t vs = ke + 1;
		size_t ve = 0;
		size_t i = 0;

		while (ke > kb && INI_IsSpace(raw[ke - 1]))
		{
			--ke;
		}
		if (!INI_ValidName(raw + kb, ke - kb))
		{
			return VPN_EPROTO;
		}
		while (vs < len && INI_IsSpace(raw[vs]))
		{
			++vs;
		}
		ve = len;
		for (i = vs; len > i; ++i)
		{
			if ((';' == raw[i] || '#' == raw[i]) && INI_IsSpace(raw[i - 1]))
			{
				ve = i;
				break;
			}
		}
		while (ve > vs && INI_IsSpace(raw[ve - 1]))
		{
			--ve;
		}
		if (ve == vs)
		{
			/* Empty value: anchor right after "=" and one blank, if there is one. */
			vs = (size_t)(eq - raw) + 1;
			if (vs < len && INI_IsSpace(raw[vs]) && '\r' != raw[vs])
			{
				++vs;
			}
			ve = vs;
		}
		line->key = INI_Dup(raw + kb, ke - kb);
		line->value = INI_Dup(raw + vs, ve - vs);
		if (NULL == line->key || NULL == line->value)
		{
			return VPN_ENOMEM;
		}
		line->kind = INI_LINE_ENTRY;
		line->section = *cur;
		line->value_start = vs;
		line->value_end = ve;
	}
	return VPN_OK;
}

ini_doc_t* INI_CreateEmpty(void)
{
	ini_doc_t* doc = calloc(1, sizeof(*doc));

	if (NULL != doc)
	{
		doc->trailing_newline = true;
	}
	return doc;
}

void INI_Destroy(ini_doc_t* doc)
{
	size_t i = 0;

	if (NULL == doc)
	{
		return;
	}
	for (i = 0; doc->line_count > i; ++i)
	{
		INI_FreeLine(&doc->lines[i]);
	}
	for (i = 0; doc->section_count > i; ++i)
	{
		free(doc->sections[i]);
	}
	free(doc->lines);
	free(doc->sections);
	free(doc);
}

int INI_Parse(const char* text, size_t len, ini_doc_t** out, int* err_line)
{
	ini_doc_t* doc = NULL;
	bool have_section = false;
	size_t cur = 0;
	size_t pos = 0;
	int line_no = 0;

	if (NULL != err_line)
	{
		*err_line = 0;
	}
	if ((NULL == text && 0 != len) || NULL == out)
	{
		return VPN_EINVAL;
	}
	doc = INI_CreateEmpty();
	if (NULL == doc)
	{
		return VPN_ENOMEM;
	}
	doc->trailing_newline = (0 == len) || '\n' == text[len - 1];
	while (pos < len)
	{
		const char* nl = memchr(text + pos, '\n', len - pos);
		size_t end = (NULL == nl) ? len : (size_t)(nl - text);
		ini_line_t line;
		int rc = VPN_OK;

		++line_no;
		memset(&line, 0, sizeof(line));
		line.raw = INI_Dup(text + pos, end - pos);
		rc = (NULL == line.raw) ? VPN_ENOMEM : (memchr(line.raw, '\0', end - pos) ? VPN_EPROTO : VPN_OK);
		if (VPN_OK == rc)
		{
			rc = INI_ParseLine(doc, &line, &have_section, &cur);
		}
		if (VPN_OK == rc && INI_LINE_ENTRY == line.kind &&
		    NULL != INI_FindEntry(doc, doc->sections[cur], line.key))
		{
			rc = VPN_EPROTO;
		}
		if (VPN_OK == rc)
		{
			rc = INI_InsertLine(doc, doc->line_count, &line);
		}
		if (VPN_OK != rc)
		{
			INI_FreeLine(&line);
			INI_Destroy(doc);
			if (NULL != err_line && VPN_EPROTO == rc)
			{
				*err_line = line_no;
			}
			return rc;
		}
		pos = end + 1;
	}
	*out = doc;
	return VPN_OK;
}

int INI_Load(const char* path, ini_doc_t** out, int* err_line)
{
	char* text = NULL;
	size_t len = 0;
	int rc = VPN_OK;

	if (NULL != err_line)
	{
		*err_line = 0;
	}
	if (NULL == path || NULL == out)
	{
		return VPN_EINVAL;
	}
	rc = ATOMIC_ReadFile(path, INI_MAX_FILE_SIZE, &text, &len);
	if (VPN_OK != rc)
	{
		return rc;
	}
	rc = INI_Parse(text, len, out, err_line);
	free(text);
	return rc;
}

const char* INI_Get(const ini_doc_t* doc, const char* section, const char* key)
{
	const ini_line_t* line = NULL;

	if (NULL == doc || NULL == section || NULL == key)
	{
		return NULL;
	}
	line = INI_FindEntry(doc, section, key);
	return (NULL == line) ? NULL : line->value;
}

bool INI_HasSection(const ini_doc_t* doc, const char* section)
{
	size_t index = 0;

	return NULL != doc && NULL != section && INI_FindSection(doc, section, &index);
}

static int INI_MakeEntry(ini_line_t* line, size_t section, const char* key, const char* value)
{
	size_t klen = strlen(key);
	size_t vlen = strlen(value);

	memset(line, 0, sizeof(*line));
	line->raw = malloc(klen + 3 + vlen + 1);
	line->key = INI_Dup(key, klen);
	line->value = INI_Dup(value, vlen);
	if (NULL == line->raw || NULL == line->key || NULL == line->value)
	{
		INI_FreeLine(line);
		return VPN_ENOMEM;
	}
	memcpy(line->raw, key, klen);
	memcpy(line->raw + klen, " = ", 3);
	memcpy(line->raw + klen + 3, value, vlen + 1);
	line->kind = INI_LINE_ENTRY;
	line->section = section;
	line->value_start = klen + 3;
	line->value_end = klen + 3 + vlen;
	return VPN_OK;
}

int INI_Set(ini_doc_t* doc, const char* section, const char* key, const char* value)
{
	ini_line_t* existing = NULL;
	ini_line_t line;
	size_t sec = 0;
	size_t insert_at = 0;
	size_t i = 0;
	int rc = VPN_OK;

	if (NULL == doc || NULL == section || NULL == key || NULL == value ||
	    !INI_ValidName(section, strlen(section)) || !INI_ValidName(key, strlen(key)) ||
	    !INI_ValidValue(value))
	{
		return VPN_EINVAL;
	}
	existing = INI_FindEntry(doc, section, key);
	if (NULL != existing)
	{
		const char* raw = existing->raw;
		size_t vs = existing->value_start;
		size_t ve = existing->value_end;
		size_t vlen = strlen(value);
		size_t tail = strlen(raw + ve);
		bool pad_front = 0 < vlen && (0 == vs || !INI_IsSpace(raw[vs - 1]));
		bool pad_back = 0 < vlen && 0 < tail && !INI_IsSpace(raw[ve]);
		char* raw_new = malloc(vs + 1 + vlen + 1 + tail + 1);
		char* value_new = INI_Dup(value, vlen);
		size_t pos = 0;

		if (NULL == raw_new || NULL == value_new)
		{
			free(raw_new);
			free(value_new);
			return VPN_ENOMEM;
		}
		memcpy(raw_new, raw, vs);
		pos = vs;
		if (pad_front)
		{
			raw_new[pos++] = ' ';
		}
		memcpy(raw_new + pos, value, vlen);
		pos += vlen;
		existing->value_start = pos - vlen;
		existing->value_end = pos;
		if (pad_back)
		{
			raw_new[pos++] = ' ';
		}
		memcpy(raw_new + pos, raw + ve, tail + 1);
		free(existing->raw);
		free(existing->value);
		existing->raw = raw_new;
		existing->value = value_new;
		return VPN_OK;
	}

	if (!INI_FindSection(doc, section, &sec))
	{
		ini_line_t header;
		size_t slen = strlen(section);

		if (0 < doc->line_count && INI_LINE_OTHER != doc->lines[doc->line_count - 1].kind)
		{
			memset(&header, 0, sizeof(header));
			header.raw = INI_Dup("", 0);
			if (NULL == header.raw)
			{
				return VPN_ENOMEM;
			}
			rc = INI_InsertLine(doc, doc->line_count, &header);
			if (VPN_OK != rc)
			{
				INI_FreeLine(&header);
				return rc;
			}
		}
		rc = INI_AddSection(doc, section, slen, &sec);
		if (VPN_OK != rc)
		{
			return rc;
		}
		memset(&header, 0, sizeof(header));
		header.raw = malloc(slen + 3);
		if (NULL == header.raw)
		{
			return VPN_ENOMEM;
		}
		header.raw[0] = '[';
		memcpy(header.raw + 1, section, slen);
		header.raw[slen + 1] = ']';
		header.raw[slen + 2] = '\0';
		header.kind = INI_LINE_SECTION;
		header.section = sec;
		rc = INI_InsertLine(doc, doc->line_count, &header);
		if (VPN_OK != rc)
		{
			INI_FreeLine(&header);
			return rc;
		}
		doc->trailing_newline = true;
	}
	for (i = 0; doc->line_count > i; ++i)
	{
		const ini_line_t* l = &doc->lines[i];

		if ((INI_LINE_SECTION == l->kind || INI_LINE_ENTRY == l->kind) && sec == l->section)
		{
			insert_at = i + 1;
		}
	}
	rc = INI_MakeEntry(&line, sec, key, value);
	if (VPN_OK != rc)
	{
		return rc;
	}
	rc = INI_InsertLine(doc, insert_at, &line);
	if (VPN_OK != rc)
	{
		INI_FreeLine(&line);
	}
	return rc;
}

int INI_ForEach(const ini_doc_t* doc, ini_visit_fn_t fn, void* ctx)
{
	size_t i = 0;

	if (NULL == doc || NULL == fn)
	{
		return VPN_EINVAL;
	}
	for (i = 0; doc->line_count > i; ++i)
	{
		const ini_line_t* l = &doc->lines[i];

		if (INI_LINE_ENTRY == l->kind)
		{
			int rc = fn(ctx, doc->sections[l->section], l->key, l->value, (int)i + 1);

			if (0 != rc)
			{
				return rc;
			}
		}
	}
	return VPN_OK;
}

int INI_Serialize(const ini_doc_t* doc, char** out, size_t* len)
{
	size_t total = 1;
	size_t pos = 0;
	size_t i = 0;
	char* buf = NULL;

	if (NULL == doc || NULL == out)
	{
		return VPN_EINVAL;
	}
	for (i = 0; doc->line_count > i; ++i)
	{
		total += strlen(doc->lines[i].raw) + 1;
	}
	buf = malloc(total);
	if (NULL == buf)
	{
		return VPN_ENOMEM;
	}
	for (i = 0; doc->line_count > i; ++i)
	{
		size_t n = strlen(doc->lines[i].raw);

		memcpy(buf + pos, doc->lines[i].raw, n);
		pos += n;
		if (i + 1 < doc->line_count || doc->trailing_newline)
		{
			buf[pos++] = '\n';
		}
	}
	buf[pos] = '\0';
	*out = buf;
	if (NULL != len)
	{
		*len = pos;
	}
	return VPN_OK;
}

int INI_Save(const ini_doc_t* doc, const char* path)
{
	struct stat st;
	mode_t mode = 0644;
	char* text = NULL;
	size_t len = 0;
	int rc = VPN_OK;

	if (NULL == doc || NULL == path)
	{
		return VPN_EINVAL;
	}
	if (0 == stat(path, &st))
	{
		mode = st.st_mode & 07777;
	}
	rc = INI_Serialize(doc, &text, &len);
	if (VPN_OK != rc)
	{
		return rc;
	}
	rc = ATOMIC_WriteFile(path, text, len, mode);
	free(text);
	return rc;
}

int INI_ParseBool(const char* value, bool* out)
{
	if (NULL == value || NULL == out)
	{
		return VPN_EINVAL;
	}
	if (0 == strcmp(value, "true") || 0 == strcmp(value, "on") || 0 == strcmp(value, "1"))
	{
		*out = true;
		return VPN_OK;
	}
	if (0 == strcmp(value, "false") || 0 == strcmp(value, "off") || 0 == strcmp(value, "0"))
	{
		*out = false;
		return VPN_OK;
	}
	return VPN_EINVAL;
}
