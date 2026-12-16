#include <config.h>

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#include <log.h>
#include <msgbuf.h>
#include <util.h>

#define MSGBUF_STREAM_CHUNK 65536
#define MSGBUF_INIT_HDR_CAP 16
#define MSGBUF_INIT_RCPT_CAP 8

static int
write_all_fd(int fd, const void *buf, size_t len)
{
	const unsigned char *p = (const unsigned char *)buf;
	size_t left = len;

	while (left > 0) {
		ssize_t n = write(fd, p, left);
		if (n < 0) {
			if (errno == EINTR)
				continue;
			return -1;
		}
		if (n == 0)
			return -1;
		p += n;
		left -= (size_t)n;
	}
	return 0;
}

static int
open_unlinked_tmpfile(const char *spool_dir)
{
	const char *dir = (spool_dir && *spool_dir) ? spool_dir : "/tmp";
	int fd = -1;
	char tmpl[PATH_MAX];
	int n;

#ifdef O_TMPFILE
	fd = open(dir, O_TMPFILE | O_RDWR | O_CLOEXEC, 0600);
	if (fd >= 0)
		return fd;
#endif

	n = snprintf(tmpl, sizeof(tmpl), "%s/mopher-msg-XXXXXX", dir);
	if (n < 0 || (size_t)n >= sizeof(tmpl)) {
		log_error("msgbuf: spool_dir path too long");
		return -1;
	}

#ifdef HAVE_MKOSTEMP
	fd = mkostemp(tmpl, O_CLOEXEC);
#else
	fd = mkstemp(tmpl);
	if (fd >= 0) {
		int flags = fcntl(fd, F_GETFD);
		if (flags >= 0)
			fcntl(fd, F_SETFD, flags | FD_CLOEXEC);
	}
#endif
	if (fd < 0) {
		log_sys_error("msgbuf: mkstemp(%s)", tmpl);
		return -1;
	}

	if (unlink(tmpl) != 0) {
		log_sys_error("msgbuf: unlink(%s)", tmpl);
		close(fd);
		return -1;
	}

	return fd;
}

static void
msgbuf_unmap(msgbuf_t *mb)
{
	if (mb->mb_body_mmap != NULL) {
		munmap(mb->mb_body_mmap, mb->mb_body_mmap_len);
		mb->mb_body_mmap = NULL;
		mb->mb_body_mmap_len = 0;
	}
}

static void
msgbuf_free_hdr_item(msgbuf_hdr_t *h)
{
	free(h->mh_name);
	free(h->mh_value);
	free(h->mh_raw);
	h->mh_name = NULL;
	h->mh_value = NULL;
	h->mh_raw = NULL;
	h->mh_raw_len = 0;
}

static void
msgbuf_free_rcpts(msgbuf_t *mb)
{
	size_t i;

	for (i = 0; i < mb->mb_rcpt_count; i++) {
		free(mb->mb_rcpts[i].mr_addr);
		free(mb->mb_rcpts[i].mr_esmtp);
	}
	free(mb->mb_rcpts);
	mb->mb_rcpts = NULL;
	mb->mb_rcpt_count = 0;
	mb->mb_rcpt_cap = 0;
}

static void
msgbuf_free_hdrs(msgbuf_t *mb)
{
	size_t i;

	for (i = 0; i < mb->mb_hdr_count; i++)
		msgbuf_free_hdr_item(&mb->mb_hdrs[i]);
	free(mb->mb_hdrs);
	mb->mb_hdrs = NULL;
	mb->mb_hdr_count = 0;
	mb->mb_hdr_cap = 0;
	mb->mb_hdr_bytes = 0;

	free(mb->mb_hdr_cache);
	mb->mb_hdr_cache = NULL;
	mb->mb_hdr_cache_len = 0;
	mb->mb_hdr_dirty = 1;
}

static void
msgbuf_free_body(msgbuf_t *mb)
{
	msgbuf_unmap(mb);
	free(mb->mb_body_ram);
	mb->mb_body_ram = NULL;
	mb->mb_body_cap = 0;
	mb->mb_body_len = 0;
	if (mb->mb_body_fd >= 0) {
		close(mb->mb_body_fd);
		mb->mb_body_fd = -1;
	}
}

msgbuf_t *
msgbuf_create(size_t mem_limit, size_t max_size, size_t hdr_max_size,
    const char *spool_dir)
{
	msgbuf_t *mb;

	mb = (msgbuf_t *)calloc(1, sizeof(*mb));
	if (mb == NULL) {
		log_sys_error("msgbuf_create: calloc");
		return NULL;
	}

	mb->mb_mem_limit = mem_limit;
	mb->mb_max_size = max_size;
	mb->mb_hdr_max_size = hdr_max_size;
	mb->mb_body_fd = -1;
	mb->mb_hdr_dirty = 1;

	if (spool_dir != NULL && *spool_dir != '\0') {
		mb->mb_spool_dir = strdup(spool_dir);
		if (mb->mb_spool_dir == NULL) {
			log_sys_error("msgbuf_create: strdup");
			free(mb);
			return NULL;
		}
	}

	return mb;
}

void
msgbuf_reset(msgbuf_t *mb)
{
	if (mb == NULL)
		return;

	free(mb->mb_from);
	mb->mb_from = NULL;
	free(mb->mb_from_esmtp);
	mb->mb_from_esmtp = NULL;

	msgbuf_free_rcpts(mb);
	mb->mb_env_state = MSGBUF_ENV_CLEAN;

	msgbuf_free_hdrs(mb);
	msgbuf_free_body(mb);
}

void
msgbuf_delete(msgbuf_t *mb)
{
	if (mb == NULL)
		return;

	msgbuf_reset(mb);
	free(mb->mb_spool_dir);
	free(mb);
}

static void
strip_angle_brackets(const char *in, char *out, size_t out_size)
{
	size_t len;

	if (in == NULL || out_size == 0) {
		if (out_size > 0)
			out[0] = '\0';
		return;
	}

	while (*in == ' ' || *in == '\t')
		in++;

	len = strlen(in);
	while (len > 0 && (in[len - 1] == ' ' || in[len - 1] == '\t'))
		len--;

	if (len >= 2 && in[0] == '<' && in[len - 1] == '>') {
		in++;
		len -= 2;
	}

	if (len >= out_size)
		len = out_size - 1;

	memcpy(out, in, len);
	out[len] = '\0';
}

int
msgbuf_has_crlf(const char *s)
{
	return (s != NULL && (strchr(s, '\r') != NULL ||
	    strchr(s, '\n') != NULL));
}

int
msgbuf_set_from(msgbuf_t *mb, const char *from, const char *esmtp, int is_mod)
{
	char clean[512];
	char *new_from;
	char *new_esmtp = NULL;

	if (mb == NULL || from == NULL)
		return -1;
	if (msgbuf_has_crlf(from) || msgbuf_has_crlf(esmtp)) {
		log_error("msgbuf_set_from: CR/LF in sender");
		return -1;
	}

	strip_angle_brackets(from, clean, sizeof(clean));

	new_from = strdup(clean);
	if (new_from == NULL) {
		log_sys_error("msgbuf_set_from: strdup");
		return -1;
	}

	if (esmtp != NULL && *esmtp != '\0') {
		new_esmtp = strdup(esmtp);
		if (new_esmtp == NULL) {
			free(new_from);
			log_sys_error("msgbuf_set_from: strdup");
			return -1;
		}
	}

	free(mb->mb_from);
	free(mb->mb_from_esmtp);
	mb->mb_from = new_from;
	mb->mb_from_esmtp = new_esmtp;

	if (is_mod)
		mb->mb_env_state = MSGBUF_ENV_NEEDS_RSET;

	return 0;
}

int
msgbuf_add_rcpt(msgbuf_t *mb, const char *rcpt, const char *esmtp, int is_mod)
{
	char clean[512];
	char *new_addr;
	char *new_esmtp = NULL;

	if (mb == NULL || rcpt == NULL)
		return -1;
	if (msgbuf_has_crlf(rcpt) || msgbuf_has_crlf(esmtp)) {
		log_error("msgbuf_add_rcpt: CR/LF in recipient");
		return -1;
	}

	strip_angle_brackets(rcpt, clean, sizeof(clean));
	if (clean[0] == '\0') {
		log_error("msgbuf_add_rcpt: empty recipient");
		return -1;
	}

	if (mb->mb_rcpt_count >= mb->mb_rcpt_cap) {
		size_t new_cap = (mb->mb_rcpt_cap == 0) ?
		    MSGBUF_INIT_RCPT_CAP : mb->mb_rcpt_cap * 2;
		msgbuf_rcpt_t *tmp = (msgbuf_rcpt_t *)realloc(mb->mb_rcpts,
		    new_cap * sizeof(*tmp));
		if (tmp == NULL) {
			log_sys_error("msgbuf_add_rcpt: realloc");
			return -1;
		}
		mb->mb_rcpts = tmp;
		mb->mb_rcpt_cap = new_cap;
	}

	new_addr = strdup(clean);
	if (new_addr == NULL) {
		log_sys_error("msgbuf_add_rcpt: strdup");
		return -1;
	}

	if (esmtp != NULL && *esmtp != '\0') {
		new_esmtp = strdup(esmtp);
		if (new_esmtp == NULL) {
			free(new_addr);
			log_sys_error("msgbuf_add_rcpt: strdup");
			return -1;
		}
	}

	mb->mb_rcpts[mb->mb_rcpt_count].mr_addr = new_addr;
	mb->mb_rcpts[mb->mb_rcpt_count].mr_esmtp = new_esmtp;
	mb->mb_rcpts[mb->mb_rcpt_count].mr_sent_backend = is_mod ? 0 : 1;
	mb->mb_rcpt_count++;

	if (is_mod && mb->mb_env_state == MSGBUF_ENV_CLEAN)
		mb->mb_env_state = MSGBUF_ENV_ADDED_RCPT;

	return 0;
}

int
msgbuf_del_rcpt(msgbuf_t *mb, const char *rcpt)
{
	char clean[512];
	size_t i;

	if (mb == NULL || rcpt == NULL)
		return -1;

	strip_angle_brackets(rcpt, clean, sizeof(clean));

	for (i = 0; i < mb->mb_rcpt_count; i++) {
		if (strcasecmp(mb->mb_rcpts[i].mr_addr, clean) == 0) {
			int was_sent = mb->mb_rcpts[i].mr_sent_backend;
			free(mb->mb_rcpts[i].mr_addr);
			free(mb->mb_rcpts[i].mr_esmtp);
			if (i + 1 < mb->mb_rcpt_count) {
				memmove(&mb->mb_rcpts[i], &mb->mb_rcpts[i + 1],
				    (mb->mb_rcpt_count - i - 1) *
				    sizeof(msgbuf_rcpt_t));
			}
			mb->mb_rcpt_count--;
			if (was_sent)
				mb->mb_env_state = MSGBUF_ENV_NEEDS_RSET;
			return 0;
		}
	}

	/* libmilter smfi_delrcpt succeeds even if recipient isn't matched */
	return 0;
}

int
msgbuf_mark_rcpts_sent(msgbuf_t *mb)
{
	size_t i;

	if (mb == NULL)
		return -1;

	for (i = 0; i < mb->mb_rcpt_count; i++)
		mb->mb_rcpts[i].mr_sent_backend = 1;
	mb->mb_env_state = MSGBUF_ENV_CLEAN;
	return 0;
}

static int
msgbuf_make_hdr(msgbuf_hdr_t *out, const char *name, const char *value,
    const char *raw_line, size_t raw_len)
{
	memset(out, 0, sizeof(*out));

	out->mh_name = strdup(name);
	out->mh_value = strdup(value ? value : "");
	if (out->mh_name == NULL || out->mh_value == NULL) {
		msgbuf_free_hdr_item(out);
		return -1;
	}

	if (raw_line != NULL && raw_len > 0) {
		out->mh_raw = (char *)malloc(raw_len + 1);
		if (out->mh_raw == NULL) {
			msgbuf_free_hdr_item(out);
			return -1;
		}
		memcpy(out->mh_raw, raw_line, raw_len);
		out->mh_raw[raw_len] = '\0';
		out->mh_raw_len = raw_len;
	} else {
		size_t nlen = strlen(name);
		size_t vlen = strlen(out->mh_value);
		size_t total = nlen + 2 + vlen + 2;

		out->mh_raw = (char *)malloc(total + 1);
		if (out->mh_raw == NULL) {
			msgbuf_free_hdr_item(out);
			return -1;
		}
		memcpy(out->mh_raw, name, nlen);
		out->mh_raw[nlen] = ':';
		out->mh_raw[nlen + 1] = ' ';
		memcpy(out->mh_raw + nlen + 2, out->mh_value, vlen);
		out->mh_raw[nlen + 2 + vlen] = '\r';
		out->mh_raw[nlen + 2 + vlen + 1] = '\n';
		out->mh_raw[total] = '\0';
		out->mh_raw_len = total;
	}

	return 0;
}

static int
msgbuf_ensure_hdr_cap(msgbuf_t *mb)
{
	if (mb->mb_hdr_count < mb->mb_hdr_cap)
		return 0;

	size_t new_cap = (mb->mb_hdr_cap == 0) ?
	    MSGBUF_INIT_HDR_CAP : mb->mb_hdr_cap * 2;
	msgbuf_hdr_t *tmp = (msgbuf_hdr_t *)realloc(mb->mb_hdrs,
	    new_cap * sizeof(*tmp));
	if (tmp == NULL) {
		log_sys_error("msgbuf: header realloc");
		return -1;
	}
	mb->mb_hdrs = tmp;
	mb->mb_hdr_cap = new_cap;
	return 0;
}

int
msgbuf_append_raw_header(msgbuf_t *mb, const char *name, const char *value,
    const char *raw_line, size_t raw_len)
{
	msgbuf_hdr_t h;

	if (mb == NULL || name == NULL || *name == '\0')
		return -1;

	if (msgbuf_make_hdr(&h, name, value, raw_line, raw_len) != 0)
		return -1;

	if (mb->mb_hdr_max_size > 0 &&
	    (h.mh_raw_len > mb->mb_hdr_max_size ||
	     mb->mb_hdr_bytes > mb->mb_hdr_max_size - h.mh_raw_len))
	{
		log_error("msgbuf: header size limit exceeded");
		msgbuf_free_hdr_item(&h);
		return -1;
	}

	if (msgbuf_ensure_hdr_cap(mb) != 0) {
		msgbuf_free_hdr_item(&h);
		return -1;
	}

	mb->mb_hdrs[mb->mb_hdr_count++] = h;
	mb->mb_hdr_bytes += h.mh_raw_len;
	mb->mb_hdr_dirty = 1;
	return 0;
}

int
msgbuf_add_header(msgbuf_t *mb, const char *name, const char *value)
{
	if (mb == NULL || name == NULL || *name == '\0' || value == NULL)
		return -1;
	if (msgbuf_has_crlf(name) || msgbuf_has_crlf(value)) {
		log_error("msgbuf_add_header: header contains CR/LF");
		return -1;
	}

	return msgbuf_append_raw_header(mb, name, value, NULL, 0);
}

int
msgbuf_insert_header(msgbuf_t *mb, long index, const char *name,
    const char *value)
{
	msgbuf_hdr_t h;
	size_t pos;

	if (mb == NULL || name == NULL || *name == '\0' || value == NULL)
		return -1;
	if (msgbuf_has_crlf(name) || msgbuf_has_crlf(value)) {
		log_error("msgbuf_insert_header: header contains CR/LF");
		return -1;
	}

	if (msgbuf_make_hdr(&h, name, value, NULL, 0) != 0)
		return -1;

	if (mb->mb_hdr_max_size > 0 &&
	    (h.mh_raw_len > mb->mb_hdr_max_size ||
	     mb->mb_hdr_bytes > mb->mb_hdr_max_size - h.mh_raw_len))
	{
		log_error("msgbuf_insert_header: header size limit exceeded");
		msgbuf_free_hdr_item(&h);
		return -1;
	}

	if (msgbuf_ensure_hdr_cap(mb) != 0) {
		msgbuf_free_hdr_item(&h);
		return -1;
	}

	if (index <= 0)
		pos = 0;
	else if ((size_t)index >= mb->mb_hdr_count)
		pos = mb->mb_hdr_count;
	else
		pos = (size_t)index;

	if (pos < mb->mb_hdr_count) {
		memmove(&mb->mb_hdrs[pos + 1], &mb->mb_hdrs[pos],
		    (mb->mb_hdr_count - pos) * sizeof(msgbuf_hdr_t));
	}
	mb->mb_hdrs[pos] = h;
	mb->mb_hdr_count++;
	mb->mb_hdr_bytes += h.mh_raw_len;
	mb->mb_hdr_dirty = 1;
	return 0;
}

int
msgbuf_change_header(msgbuf_t *mb, const char *name, long index,
    const char *value)
{
	size_t i;
	long match = 0;

	if (mb == NULL || name == NULL || *name == '\0')
		return -1;
	if (msgbuf_has_crlf(name) || (value != NULL && msgbuf_has_crlf(value))) {
		log_error("msgbuf_change_header: header contains CR/LF");
		return -1;
	}

	if (index < 1)
		index = 1;

	for (i = 0; i < mb->mb_hdr_count; i++) {
		if (strcasecmp(mb->mb_hdrs[i].mh_name, name) != 0)
			continue;
		match++;
		if (match != index)
			continue;

		if (value == NULL) {
			/* Delete matching header */
			mb->mb_hdr_bytes -= mb->mb_hdrs[i].mh_raw_len;
			msgbuf_free_hdr_item(&mb->mb_hdrs[i]);
			if (i + 1 < mb->mb_hdr_count) {
				memmove(&mb->mb_hdrs[i], &mb->mb_hdrs[i + 1],
				    (mb->mb_hdr_count - i - 1) *
				    sizeof(msgbuf_hdr_t));
			}
			mb->mb_hdr_count--;
			mb->mb_hdr_dirty = 1;
			return 0;
		} else {
			/* Replace matching header */
			msgbuf_hdr_t h;
			size_t old_len = mb->mb_hdrs[i].mh_raw_len;
			if (msgbuf_make_hdr(&h, name, value, NULL, 0) != 0)
				return -1;
			if (mb->mb_hdr_max_size > 0 &&
			    h.mh_raw_len > old_len &&
			    (mb->mb_hdr_bytes - old_len) >
			    mb->mb_hdr_max_size - h.mh_raw_len)
			{
				log_error("msgbuf_change_header: size limit exceeded");
				msgbuf_free_hdr_item(&h);
				return -1;
			}
			msgbuf_free_hdr_item(&mb->mb_hdrs[i]);
			mb->mb_hdrs[i] = h;
			mb->mb_hdr_bytes = mb->mb_hdr_bytes - old_len + h.mh_raw_len;
			mb->mb_hdr_dirty = 1;
			return 0;
		}
	}

	/*
	 * Match libmilter smfi_chgheader semantics: if not found and value != NULL,
	 * append a new header; if value == NULL (delete), succeed as no-op.
	 */
	if (value != NULL)
		return msgbuf_add_header(mb, name, value);

	return 0;
}

int
msgbuf_delete_header(msgbuf_t *mb, const char *name, long index)
{
	return msgbuf_change_header(mb, name, index, NULL);
}

int
msgbuf_headers_serialize(msgbuf_t *mb, const char **out, size_t *out_len)
{
	char *buf;
	size_t pos = 0, i;

	if (mb == NULL || out == NULL || out_len == NULL)
		return -1;

	if (!mb->mb_hdr_dirty && mb->mb_hdr_cache != NULL) {
		*out = mb->mb_hdr_cache;
		*out_len = mb->mb_hdr_cache_len;
		return 0;
	}

	buf = (char *)malloc(mb->mb_hdr_bytes + 1);
	if (buf == NULL) {
		log_sys_error("msgbuf_headers_serialize: malloc");
		return -1;
	}

	for (i = 0; i < mb->mb_hdr_count; i++) {
		memcpy(buf + pos, mb->mb_hdrs[i].mh_raw,
		    mb->mb_hdrs[i].mh_raw_len);
		pos += mb->mb_hdrs[i].mh_raw_len;
	}
	buf[pos] = '\0';

	free(mb->mb_hdr_cache);
	mb->mb_hdr_cache = buf;
	mb->mb_hdr_cache_len = pos;
	mb->mb_hdr_dirty = 0;

	*out = mb->mb_hdr_cache;
	*out_len = mb->mb_hdr_cache_len;
	return 0;
}

static int
msgbuf_spill_to_disk(msgbuf_t *mb)
{
	int fd;

	if (mb->mb_body_fd >= 0)
		return 0;

	fd = open_unlinked_tmpfile(mb->mb_spool_dir);
	if (fd < 0)
		return -1;

	if (mb->mb_body_len > 0 && mb->mb_body_ram != NULL) {
		if (write_all_fd(fd, mb->mb_body_ram, mb->mb_body_len) != 0) {
			log_sys_error("msgbuf_spill_to_disk: write");
			close(fd);
			return -1;
		}
	}

	free(mb->mb_body_ram);
	mb->mb_body_ram = NULL;
	mb->mb_body_cap = 0;
	mb->mb_body_fd = fd;
	return 0;
}

int
msgbuf_body_append(msgbuf_t *mb, const void *data, size_t len)
{
	size_t new_len;

	if (mb == NULL)
		return -1;
	if (len == 0)
		return 0;
	if (data == NULL)
		return -1;

	if (len > SIZE_MAX - mb->mb_body_len)
		return -1;
	new_len = mb->mb_body_len + len;

	if (mb->mb_max_size > 0) {
		size_t total = mb->mb_hdr_bytes + 2;
		if (new_len > mb->mb_max_size ||
		    (total < mb->mb_max_size && new_len > mb->mb_max_size - total) ||
		    total >= mb->mb_max_size)
		{
			log_error("msgbuf_body_append: message_max_size (%zu) exceeded",
			    mb->mb_max_size);
			return -1;
		}
	}

	if (mb->mb_body_fd < 0 && new_len <= mb->mb_mem_limit) {
		if (new_len + 1 > mb->mb_body_cap) {
			size_t new_cap = (mb->mb_body_cap == 0) ? 4096 : mb->mb_body_cap * 2;
			while (new_cap < new_len + 1) {
				if (new_cap > SIZE_MAX / 2) {
					new_cap = new_len + 1;
					break;
				}
				new_cap *= 2;
			}
			if (new_cap > mb->mb_mem_limit + 1)
				new_cap = mb->mb_mem_limit + 1;

			char *tmp = (char *)realloc(mb->mb_body_ram, new_cap);
			if (tmp == NULL) {
				log_sys_error("msgbuf_body_append: realloc");
				return -1;
			}
			mb->mb_body_ram = tmp;
			mb->mb_body_cap = new_cap;
		}

		memcpy(mb->mb_body_ram + mb->mb_body_len, data, len);
		mb->mb_body_len = new_len;
		mb->mb_body_ram[mb->mb_body_len] = '\0';
		return 0;
	}

	/* Spill to disk if still in RAM */
	if (mb->mb_body_fd < 0) {
		if (msgbuf_spill_to_disk(mb) != 0)
			return -1;
	}

	msgbuf_unmap(mb);

	if (lseek(mb->mb_body_fd, (off_t)mb->mb_body_len, SEEK_SET) == (off_t)-1) {
		log_sys_error("msgbuf_body_append: lseek");
		return -1;
	}
	if (write_all_fd(mb->mb_body_fd, data, len) != 0) {
		log_sys_error("msgbuf_body_append: write");
		return -1;
	}

	mb->mb_body_len = new_len;
	return 0;
}

int
msgbuf_replace_body(msgbuf_t *mb, const void *data, size_t len)
{
	if (mb == NULL)
		return -1;

	msgbuf_free_body(mb);
	return msgbuf_body_append(mb, data, len);
}

int
msgbuf_body_view(msgbuf_t *mb, const char **out, size_t *out_len)
{
	if (mb == NULL || out == NULL || out_len == NULL)
		return -1;

	if (mb->mb_body_len == 0) {
		*out = "";
		*out_len = 0;
		return 0;
	}

	if (mb->mb_body_fd < 0) {
		*out = mb->mb_body_ram ? mb->mb_body_ram : "";
		*out_len = mb->mb_body_len;
		return 0;
	}

	if (mb->mb_body_mmap == NULL) {
		char nul = '\0';
		void *map;

		if (lseek(mb->mb_body_fd, (off_t)mb->mb_body_len, SEEK_SET) == (off_t)-1 ||
		    write_all_fd(mb->mb_body_fd, &nul, 1) != 0)
		{
			log_sys_error("msgbuf_body_view: trailing NUL write");
			return -1;
		}

		map = mmap(NULL, mb->mb_body_len + 1, PROT_READ, MAP_PRIVATE,
		    mb->mb_body_fd, 0);
		if (map == MAP_FAILED) {
			log_sys_error("msgbuf_body_view: mmap");
			return -1;
		}
		mb->mb_body_mmap = map;
		mb->mb_body_mmap_len = mb->mb_body_len + 1;
	}

	*out = (const char *)mb->mb_body_mmap;
	*out_len = mb->mb_body_len;
	return 0;
}

int
msgbuf_on_disk(const msgbuf_t *mb)
{
	return (mb != NULL && mb->mb_body_fd >= 0);
}

size_t
msgbuf_message_size(msgbuf_t *mb)
{
	if (mb == NULL)
		return 0;
	return mb->mb_hdr_bytes + 2 + mb->mb_body_len;
}

typedef struct dotstuff_state {
	int             dot_stuff;
	int             at_line_start;
	int             last_cr;
	int             ended_crlf;
	msgbuf_write_fn write_fn;
	void           *ctx;
} dotstuff_state_t;

static int
stream_chunk(dotstuff_state_t *st, const unsigned char *data, size_t len)
{
	size_t i, seg_start = 0;

	if (len == 0)
		return 0;

	if (!st->dot_stuff) {
		if (st->write_fn(data, len, st->ctx) != 0)
			return -1;
		if (len >= 2) {
			st->ended_crlf = (data[len - 2] == '\r' && data[len - 1] == '\n');
			st->last_cr = (data[len - 1] == '\r');
		} else {
			st->ended_crlf = (st->last_cr && data[0] == '\n');
			st->last_cr = (data[0] == '\r');
		}
		st->at_line_start = (data[len - 1] == '\n');
		return 0;
	}

	for (i = 0; i < len; i++) {
		unsigned char c = data[i];

		if (st->at_line_start && c == '.') {
			if (i > seg_start) {
				if (st->write_fn(data + seg_start, i - seg_start, st->ctx) != 0)
					return -1;
			}
			if (st->write_fn(".", 1, st->ctx) != 0)
				return -1;
			seg_start = i;
		}

		st->ended_crlf = (st->last_cr && c == '\n');
		st->last_cr = (c == '\r');
		st->at_line_start = (c == '\n');
	}

	if (len > seg_start) {
		if (st->write_fn(data + seg_start, len - seg_start, st->ctx) != 0)
			return -1;
	}

	return 0;
}

int
msgbuf_stream(msgbuf_t *mb, const char *prefix, size_t prefix_len, int flags,
    msgbuf_write_fn write_fn, void *ctx, int *ended_with_crlf)
{
	dotstuff_state_t st;
	const char *hdrs = NULL;
	size_t hdrs_len = 0;
	static const unsigned char crlf[2] = { '\r', '\n' };

	if (mb == NULL || write_fn == NULL)
		return -1;

	memset(&st, 0, sizeof(st));
	st.dot_stuff = (flags & MSGBUF_STREAM_DOTSTUFF) != 0;
	st.at_line_start = 1;
	st.write_fn = write_fn;
	st.ctx = ctx;

	if (prefix != NULL && prefix_len > 0) {
		if (stream_chunk(&st, (const unsigned char *)prefix, prefix_len) != 0)
			return -1;
	}

	if (msgbuf_headers_serialize(mb, &hdrs, &hdrs_len) != 0)
		return -1;

	if (hdrs_len > 0) {
		if (stream_chunk(&st, (const unsigned char *)hdrs, hdrs_len) != 0)
			return -1;
	}

	if (stream_chunk(&st, crlf, 2) != 0)
		return -1;

	if (mb->mb_body_len > 0) {
		if (mb->mb_body_fd < 0) {
			if (stream_chunk(&st, (const unsigned char *)mb->mb_body_ram,
			    mb->mb_body_len) != 0)
				return -1;
		} else {
			unsigned char *buf = (unsigned char *)malloc(MSGBUF_STREAM_CHUNK);
			size_t off = 0;

			if (buf == NULL) {
				log_sys_error("msgbuf_stream: malloc");
				return -1;
			}

			while (off < mb->mb_body_len) {
				size_t want = mb->mb_body_len - off;
				ssize_t n;

				if (want > MSGBUF_STREAM_CHUNK)
					want = MSGBUF_STREAM_CHUNK;

				n = pread(mb->mb_body_fd, buf, want, (off_t)off);
				if (n < 0) {
					if (errno == EINTR)
						continue;
					log_sys_error("msgbuf_stream: pread");
					free(buf);
					return -1;
				}
				if (n == 0) {
					log_error("msgbuf_stream: unexpected EOF on spool fd");
					free(buf);
					return -1;
				}

				if (stream_chunk(&st, buf, (size_t)n) != 0) {
					free(buf);
					return -1;
				}
				off += (size_t)n;
			}

			free(buf);
		}
	}

	if (ended_with_crlf != NULL)
		*ended_with_crlf = st.ended_crlf;

	return 0;
}
