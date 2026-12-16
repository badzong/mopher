#include <config.h>

#include <limits.h>
#include <stdlib.h>
#include <string.h>

#include <mopher.h>

#define BUFLEN 8192


static vp_t *
vp_create(void)
{
	vp_t *vp;

	vp = (vp_t *) malloc(sizeof(vp_t));
	if (vp == NULL) {
		log_sys_error("vp_create: malloc");
		return NULL;
	}

	memset(vp, 0, sizeof(vp_t));

	return vp;
}

void
vp_delete(vp_t *vp)
{
	if (vp->vp_key) {
		free(vp->vp_key);
	}

	if (vp->vp_data) {
		free(vp->vp_data);
	}

	free(vp);

	return;
}

void
vp_init(vp_t *vp, void *key, int klen, void *data, int dlen)
{
	vp->vp_key = key;
	vp->vp_klen = klen;
	vp->vp_data = data;
	vp->vp_dlen = dlen;

	if (data != NULL && dlen >= (int) sizeof (vp_null_t))
	{
		vp->vp_null_fields = (vp_null_t *) data;
		vp->vp_fields = (unsigned char *) data + sizeof (vp_null_t);
	}
	else
	{
		vp->vp_null_fields = NULL;
		vp->vp_fields = NULL;
	}

	return;
}


static int
vp_field_is_null(vp_t *vp, int field)
{
	if (*vp->vp_null_fields & ((vp_null_t) 1 << field))
	{
		return 1;
	}
	return 0;
}

static void
vp_set_null(vp_t *vp, int field)
{
	// vp_data might be reallocd
	vp->vp_null_fields = (vp_null_t *) vp->vp_data;
	*vp->vp_null_fields |= ((vp_null_t) 1 << field);
	return;
}

static int
vp_prepend_meta(vp_t *vp)
{
	vp->vp_data = malloc(sizeof (vp_null_t));
	if (vp->vp_data == NULL)
	{
		log_sys_error("vp_prepend_meta: malloc");
		return -1;
	}
	vp->vp_null_fields = (vp_null_t *) vp->vp_data;

	*vp->vp_null_fields = 0;

	vp->vp_dlen += sizeof (vp_null_t);

	return 0;
}

static int
vp_pack_data(void **buffer, int *len, var_t *v)
{
	char *p;
	void *data;
	int size;
	char dump[BUFLEN];

	// CAVEAT: Lists and tables are packed as strings
	switch (v->v_type)
	{
	case VT_LIST:
	case VT_TABLE:
		size = var_dump_data(v, dump, sizeof dump);
		if (size == -1)
		{
			log_error("vp_pack: var_dump_data failed");
			return -1;
		}

		// Add \0 to size
		++size;
		data = dump;
		break;

	default:
		size = var_data_size(v);
		data = v->v_data;
		break;
	}

	if (size < 0 || *len < 0 || size > INT_MAX - *len)
	{
		log_error("vp_pack_data: size overflow");
		return -1;
	}

	p = realloc(*buffer, (size_t) (*len + size));
	if (p == NULL) {
		log_sys_error("vp_pack_data: realloc");
		return -1;
	}

	memcpy(p + *len, data, size);

	*buffer = p;
	*len += size;


	return *len;
}

vp_t *
vp_pack(var_t *record)
{
	vp_t *vp = NULL;
	var_t *item;
	ll_t *ll;
	ll_entry_t *pos;
	int field_is_key = 0;
	int n;
	int r;

	if(record->v_type != VT_LIST) {
		log_error("vp_pack: bad v_type");
		goto error;
	}

	ll = record->v_data;
	if (ll->ll_size > VP_FIELD_LIMIT)
	{
		log_error("vp_pack: Too many fields to pack");
		goto error;
	}

	vp = vp_create();
	if (vp == NULL) {
		log_error("vp_pack: vp_create failed");
		goto error;
	}

	if(vp_prepend_meta(vp))
	{
		log_error("vp_pack: vp_prepend_meta failed");
		goto error;
	}

	pos = LL_START(ll);
	for (n = 0; (item = ll_next(ll, &pos)); ++n)
	{
		field_is_key = item->v_flags & VF_KEY;

		// NULL item
		if (item->v_data == NULL)
		{
			if (field_is_key)
			{
				log_error("vp_pack: key %s has no value", item->v_name);
				goto error;
			}

			vp_set_null(vp, n);
			continue;
		}

		if (field_is_key)
		{
			r = vp_pack_data(&vp->vp_key, &vp->vp_klen, item);
		}
		else
		{
			r = vp_pack_data(&vp->vp_data, &vp->vp_dlen, item);
		}


		if (r == -1)
		{
			log_error("vp_pack: vp_pack_data failed");
			goto error;
		}
	}

	vp_init(vp, vp->vp_key, vp->vp_klen, vp->vp_data, vp->vp_dlen);

	return vp;

error:
	if(vp)
	{
		vp_delete(vp);
	}

	return NULL;
}


var_t *
vp_unpack(vp_t *vp, var_t *scheme)
{
	var_t *v = NULL;
	var_t *item = NULL;
	var_t *record = NULL;
	ll_t *ll;
	ll_entry_t *pos;
	int field_is_key;
	void *field;
	int key_offset = 0;
	int field_offset = 0;
	int data_avail;
	int n;

	if (vp == NULL || scheme == NULL || scheme->v_type != VT_LIST) {
		log_error("vp_unpack: bad type");
		goto error;
	}

	record = vlist_create(scheme->v_name, VF_COPYNAME);
	if(record == NULL) {
		log_error("vp_unpack: var_create failed");
		goto error;
	}

	// Make sure vp was correctly initialized
	if (vp->vp_null_fields == NULL || vp->vp_fields == NULL ||
	    vp->vp_dlen < (int) sizeof (vp_null_t))
	{
		log_error("vp_unpack: vp struct not initialized");
		goto error;
	}

	data_avail = vp->vp_dlen - (int) sizeof (vp_null_t);
	ll = scheme->v_data;
	if (ll->ll_size > VP_FIELD_LIMIT)
	{
		log_error("vp_unpack: too many fields in scheme");
		goto error;
	}
	pos = LL_START(ll);

	for (n = 0; (item = ll_next(ll, &pos)); ++n) {
		int avail;
		unsigned char *base;
		size_t need = 0;

		field_is_key = item->v_flags & VF_KEY;

		// This should not be possible
		if (vp_field_is_null(vp, n) && field_is_key)
		{
			log_error("vp_unpack: afraid to unpack null key in "
				"field %s (%d)", item->v_name, n);
			goto error;
		}

		if (field_is_key)
		{
			if (vp->vp_key == NULL || key_offset >= vp->vp_klen)
			{
				log_error("vp_unpack: truncated key buffer");
				goto error;
			}
			base = (unsigned char *) vp->vp_key + key_offset;
			avail = vp->vp_klen - key_offset;
			field = base;
		}
		else if (vp_field_is_null(vp, n))
		{
			base = NULL;
			avail = 0;
			field = NULL;
		}
		else
		{
			if (field_offset >= data_avail)
			{
				log_error("vp_unpack: truncated data buffer");
				goto error;
			}
			base = (unsigned char *) vp->vp_fields + field_offset;
			avail = data_avail - field_offset;
			field = base;
		}

		// Validate available bytes before copying
		if (field != NULL)
		{
			switch (item->v_type)
			{
			case VT_INT:
				need = sizeof (VAR_INT_T);
				break;
			case VT_FLOAT:
				need = sizeof (VAR_FLOAT_T);
				break;
			case VT_ADDR:
				need = sizeof (var_sockaddr_t);
				break;
			case VT_STRING:
				{
					unsigned char *nul = memchr(base, 0, (size_t) avail);
					if (nul == NULL)
					{
						log_error("vp_unpack: unterminated string");
						goto error;
					}
					need = (size_t) (nul - base) + 1;
				}
				break;
			case VT_BLOB:
				{
					blob_t bsize;
					if ((size_t) avail < sizeof (blob_t))
					{
						log_error("vp_unpack: truncated blob header");
						goto error;
					}
					memcpy(&bsize, base, sizeof bsize);
					if (bsize < (blob_t) sizeof (blob_t) || bsize > avail)
					{
						log_error("vp_unpack: invalid blob size");
						goto error;
					}
					need = (size_t) bsize;
				}
				break;
			default:
				log_error("vp_unpack: unsupported type %d", item->v_type);
				goto error;
			}

			if (need > (size_t) avail)
			{
				log_error("vp_unpack: truncated field %s", item->v_name);
				goto error;
			}
		}

		v = var_create(item->v_type, item->v_name, field, VF_COPY);
		if(v == NULL)
		{
			log_error("vp_unpack: var_create failed");
			goto error;
		}

		if (field_is_key)
		{
			key_offset += (int) need;
		}
		else if (field != NULL)
		{
			field_offset += (int) need;
		}

		// Set VF_KEY for keys
		if (field_is_key)
		{
			v->v_flags |= VF_KEY;
		}

		// Append item to record
		if(vlist_append(record, v) == -1) {
			log_error("vp_unpack: vlist_append failed");
			goto error;
		}

		// Prevent multiple free in case of goto error
		v = NULL;
	}

	return record;


error:

	if (v) {
		var_delete(v);
	}

	if (record) {
		var_delete(record);
	}

	return NULL;
}

#ifdef DEBUG

void
vp_test(int n)
{
	var_t *scheme;
	vp_t *vp;
	static char bkey_str[] = "foobar";
	static char bdata_str[] = "hello world";
	blob_t *bkey;
	blob_t *bdata;
	blob_t *b;

	VAR_INT_T key_int = 1;
	VAR_INT_T data_int = 2;
	VAR_FLOAT_T key_float = 3.3;
	VAR_FLOAT_T data_float = 4.4;
	char *key_string = "foo";
	char *data_string = "bar";
	var_t *record;
	var_t *v;

	VAR_INT_T *pi;
	VAR_FLOAT_T *pf;
	char *ps;

	bkey = blob_create(bkey_str, strlen(bkey_str) + 1);
	bdata = blob_create(bdata_str, strlen(bdata_str) + 1);
	TEST_ASSERT(bkey != NULL && bdata != NULL);

	scheme = vlist_scheme("test",
		"key_int",		VT_INT,		VF_KEEPNAME | VF_KEY,
		"key_float",		VT_FLOAT,	VF_KEEPNAME | VF_KEY,
		"key_string",		VT_STRING,	VF_KEEPNAME | VF_KEY,
		"key_blob",		VT_BLOB,	VF_KEEPNAME | VF_KEY,
		"data_int",		VT_INT,		VF_KEEPNAME,
		"data_int_null",	VT_INT,		VF_KEEPNAME,
		"data_float",		VT_FLOAT,	VF_KEEPNAME,
		"data_float_null",	VT_FLOAT,	VF_KEEPNAME,
		"data_string",		VT_STRING,	VF_KEEPNAME,
		"data_string_null",	VT_STRING,	VF_KEEPNAME,
		"data_blob",		VT_BLOB,	VF_KEEPNAME,
		"data_blob_null",	VT_BLOB,	VF_KEEPNAME,
		NULL);
	TEST_ASSERT(scheme != NULL);

	TEST_ASSERT((record = vlist_record(scheme, &key_int, &key_float,
		key_string, bkey, &data_int, NULL, &data_float, NULL, data_string,
		NULL, bdata, NULL)) != NULL);

	TEST_ASSERT((vp = vp_pack(record)) != NULL);

	free(bkey);
	free(bdata);

	var_delete(record);
	record = vp_unpack(vp, scheme);
	vp_delete(vp);
	TEST_ASSERT(record != NULL);

	// Int key
	v = vlist_record_lookup(record, "key_int");
	TEST_ASSERT(v != NULL);
	pi = (VAR_INT_T *) v->v_data;
	TEST_ASSERT(v->v_type == VT_INT);
	TEST_ASSERT(v->v_flags & VF_KEY);
	TEST_ASSERT(pi != NULL);
	TEST_ASSERT(*pi == key_int);

	// Int data
	v = vlist_record_lookup(record, "data_int");
	TEST_ASSERT(v != NULL);
	pi = (VAR_INT_T *) v->v_data;
	TEST_ASSERT(v->v_type == VT_INT);
	TEST_ASSERT((v->v_flags & VF_KEY) == 0);
	TEST_ASSERT(pi != NULL);
	TEST_ASSERT(*pi == data_int);

	// Int NULL
	v = vlist_record_lookup(record, "data_int_null");
	TEST_ASSERT(v != NULL);
	pi = (VAR_INT_T *) v->v_data;
	TEST_ASSERT(v->v_type == VT_INT);
	TEST_ASSERT((v->v_flags & VF_KEY) == 0);
	TEST_ASSERT(pi == NULL);

	// Float key
	v = vlist_record_lookup(record, "key_float");
	TEST_ASSERT(v != NULL);
	pf = (VAR_FLOAT_T *) v->v_data;
	TEST_ASSERT(v->v_type == VT_FLOAT);
	TEST_ASSERT(v->v_flags & VF_KEY);
	TEST_ASSERT(pf != NULL);
	TEST_ASSERT(*pf == key_float);

	// Float data
	v = vlist_record_lookup(record, "data_float");
	TEST_ASSERT(v != NULL);
	pf = (VAR_FLOAT_T *) v->v_data;
	TEST_ASSERT(v->v_type == VT_FLOAT);
	TEST_ASSERT((v->v_flags & VF_KEY) == 0);
	TEST_ASSERT(pf != NULL);
	TEST_ASSERT(*pf == data_float);

	// Float NULL
	v = vlist_record_lookup(record, "data_float_null");
	TEST_ASSERT(v != NULL);
	pf = (VAR_FLOAT_T *) v->v_data;
	TEST_ASSERT(v->v_type == VT_FLOAT);
	TEST_ASSERT((v->v_flags & VF_KEY) == 0);
	TEST_ASSERT(pf == NULL);

	// String key
	v = vlist_record_lookup(record, "key_string");
	TEST_ASSERT(v != NULL);
	ps = (char *) v->v_data;
	TEST_ASSERT(v->v_type == VT_STRING);
	TEST_ASSERT(v->v_flags & VF_KEY);
	TEST_ASSERT(ps != NULL);
	TEST_ASSERT(strcmp(ps, key_string) == 0);

	// String data
	v = vlist_record_lookup(record, "data_string");
	TEST_ASSERT(v != NULL);
	ps = (char *) v->v_data;
	TEST_ASSERT(v->v_type == VT_STRING);
	TEST_ASSERT((v->v_flags & VF_KEY) == 0);
	TEST_ASSERT(ps != NULL);
	TEST_ASSERT(strcmp(ps, data_string) == 0);

	// String data
	v = vlist_record_lookup(record, "data_string_null");
	TEST_ASSERT(v != NULL);
	ps = (char *) v->v_data;
	TEST_ASSERT(v->v_type == VT_STRING);
	TEST_ASSERT((v->v_flags & VF_KEY) == 0);
	TEST_ASSERT(ps == NULL);

	// Blob key
	v = vlist_record_lookup(record, "key_blob");
	TEST_ASSERT(v != NULL);
	b = v->v_data;
	TEST_ASSERT(v->v_type == VT_BLOB);
	TEST_ASSERT(v->v_flags & VF_KEY);
	TEST_ASSERT(b != NULL);
	TEST_ASSERT(strcmp((char *) blob_data(b), bkey_str) == 0);

	// Blob data
	v = vlist_record_lookup(record, "data_blob");
	TEST_ASSERT(v != NULL);
	b = v->v_data;
	TEST_ASSERT(v->v_type == VT_BLOB);
	TEST_ASSERT((v->v_flags & VF_KEY) == 0);
	TEST_ASSERT(b != NULL);
	TEST_ASSERT(strcmp((char *) blob_data(b), bdata_str) == 0);

	// Blob null
	v = vlist_record_lookup(record, "data_blob_null");
	TEST_ASSERT(v != NULL);
	b = v->v_data;
	TEST_ASSERT(v->v_type == VT_BLOB);
	TEST_ASSERT((v->v_flags & VF_KEY) == 0);
	TEST_ASSERT(b == NULL);

	var_delete(record);
	var_delete(scheme);

	// VT_ADDR round-trip & malformed vp_unpack bounds checks
	{
		var_t *ascheme = vlist_scheme("addrtest",
			"k_addr", VT_ADDR, VF_KEEPNAME | VF_KEY,
			"d_addr", VT_ADDR, VF_KEEPNAME,
			"d_str",  VT_STRING, VF_KEEPNAME,
			"d_blob", VT_BLOB, VF_KEEPNAME,
			NULL);
		struct sockaddr_storage *a4 = util_strtoaddr("10.20.30.40");
		struct sockaddr_storage *a6 = util_strtoaddr("2001:db8::1");
		blob_t *tb = blob_create("xyz", 3);
		var_t *arec, *unp;
		vp_t *avp;
		vp_t bad;

		TEST_ASSERT(ascheme != NULL && a4 != NULL && a6 != NULL && tb != NULL);
		arec = vlist_record(ascheme, a4, a6, "hello", tb);
		TEST_ASSERT(arec != NULL);
		avp = vp_pack(arec);
		TEST_ASSERT(avp != NULL);

		unp = vp_unpack(avp, ascheme);
		TEST_ASSERT(unp != NULL);
		TEST_ASSERT(util_addrcmp(vlist_record_get(unp, "k_addr"), a4) == 0);
		TEST_ASSERT(util_addrcmp(vlist_record_get(unp, "d_addr"), a6) == 0);
		TEST_ASSERT(strcmp(vlist_record_get(unp, "d_str"), "hello") == 0);
		var_delete(unp);

		// Truncated key must fail cleanly
		vp_init(&bad, avp->vp_key, 4, avp->vp_data, avp->vp_dlen);
		TEST_ASSERT(vp_unpack(&bad, ascheme) == NULL);

		// Truncated data (smaller than null bitmap) must fail cleanly
		vp_init(&bad, avp->vp_key, avp->vp_klen, avp->vp_data, 2);
		TEST_ASSERT(vp_unpack(&bad, ascheme) == NULL);

		// Truncated data (cutting off string/blob) must fail cleanly
		vp_init(&bad, avp->vp_key, avp->vp_klen, avp->vp_data, avp->vp_dlen - 2);
		TEST_ASSERT(vp_unpack(&bad, ascheme) == NULL);

		// NULL scheme/vp must fail cleanly
		TEST_ASSERT(vp_unpack(avp, NULL) == NULL);
		TEST_ASSERT(vp_unpack(NULL, ascheme) == NULL);

		vp_delete(avp);
		var_delete(arec);
		var_delete(ascheme);
		free(a4);
		free(a6);
		free(tb);
	}
}
#endif
