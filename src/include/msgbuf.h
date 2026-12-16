#ifndef _MSGBUF_H_
#define _MSGBUF_H_

#include <stddef.h>
#include <sys/types.h>

typedef enum msgbuf_env_state {
	MSGBUF_ENV_CLEAN      = 0,
	MSGBUF_ENV_ADDED_RCPT = 1,
	MSGBUF_ENV_NEEDS_RSET = 2
} msgbuf_env_state_t;

typedef struct msgbuf_rcpt {
	char *mr_addr;
	char *mr_esmtp;
	int   mr_sent_backend;
} msgbuf_rcpt_t;

typedef struct msgbuf_hdr {
	char   *mh_name;
	char   *mh_value;
	char   *mh_raw;
	size_t  mh_raw_len;
} msgbuf_hdr_t;

typedef int (*msgbuf_write_fn)(const void *buf, size_t len, void *ctx);

typedef struct msgbuf {
	/* Configuration limits */
	size_t  mb_mem_limit;
	size_t  mb_max_size;
	size_t  mb_hdr_max_size;
	char   *mb_spool_dir;

	/* Envelope */
	char               *mb_from;
	char               *mb_from_esmtp;
	msgbuf_rcpt_t      *mb_rcpts;
	size_t              mb_rcpt_count;
	size_t              mb_rcpt_cap;
	msgbuf_env_state_t  mb_env_state;

	/* Headers */
	msgbuf_hdr_t *mb_hdrs;
	size_t        mb_hdr_count;
	size_t        mb_hdr_cap;
	size_t        mb_hdr_bytes;
	char         *mb_hdr_cache;
	size_t        mb_hdr_cache_len;
	int           mb_hdr_dirty;

	/* Body (RAM or unlinked temp file on disk) */
	char   *mb_body_ram;
	size_t  mb_body_cap;
	size_t  mb_body_len;
	int     mb_body_fd;
	void   *mb_body_mmap;
	size_t  mb_body_mmap_len;
} msgbuf_t;

msgbuf_t *msgbuf_create(size_t mem_limit, size_t max_size,
    size_t hdr_max_size, const char *spool_dir);
void msgbuf_reset(msgbuf_t *mb);
void msgbuf_delete(msgbuf_t *mb);

/* Envelope operations */
int msgbuf_set_from(msgbuf_t *mb, const char *from, const char *esmtp,
    int is_mod);
int msgbuf_add_rcpt(msgbuf_t *mb, const char *rcpt, const char *esmtp,
    int is_mod);
int msgbuf_del_rcpt(msgbuf_t *mb, const char *rcpt);
int msgbuf_mark_rcpts_sent(msgbuf_t *mb);

/* Header operations */
int msgbuf_has_crlf(const char *s);
int msgbuf_append_raw_header(msgbuf_t *mb, const char *name,
    const char *value, const char *raw_line, size_t raw_len);
int msgbuf_add_header(msgbuf_t *mb, const char *name, const char *value);
int msgbuf_insert_header(msgbuf_t *mb, long index, const char *name,
    const char *value);
int msgbuf_change_header(msgbuf_t *mb, const char *name, long index,
    const char *value);
int msgbuf_delete_header(msgbuf_t *mb, const char *name, long index);
int msgbuf_headers_serialize(msgbuf_t *mb, const char **out, size_t *out_len);

/* Body operations */
int msgbuf_body_append(msgbuf_t *mb, const void *data, size_t len);
int msgbuf_replace_body(msgbuf_t *mb, const void *data, size_t len);
int msgbuf_body_view(msgbuf_t *mb, const char **out, size_t *out_len);
int msgbuf_on_disk(const msgbuf_t *mb);
size_t msgbuf_message_size(msgbuf_t *mb);

/* Streaming */
#define MSGBUF_STREAM_RAW       0
#define MSGBUF_STREAM_DOTSTUFF  1

int msgbuf_stream(msgbuf_t *mb, const char *prefix, size_t prefix_len,
    int flags, msgbuf_write_fn write_fn, void *ctx, int *ended_with_crlf);

#endif /* _MSGBUF_H_ */
