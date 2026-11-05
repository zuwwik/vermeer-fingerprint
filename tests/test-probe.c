// SPDX-License-Identifier: MIT
#define _POSIX_C_SOURCE 200809L
/* Exercise both UAPIs and fail-closed discovery without a TEE device. */
#include <assert.h>
#include <stdarg.h>

static int mock_open(const char *path, int flags, ...);
static int mock_close(int fd);
static int mock_ioctl(int fd, unsigned long request, ...);

#define open mock_open
#define close mock_close
#define ioctl mock_ioctl
#define main probe_main
#include "../src/qtee-wire.c"
#include "../tools/qtee-probe.c"
#undef main
#undef ioctl
#undef close
#undef open

static bool android, bad_version, missing_app;
static unsigned int calls, closes;

static int mock_open(const char *path, int flags, ...)
{
	(void)flags;
	assert(!strcmp(path, android ? "/dev/smcinvoke" : "/dev/tee0"));
	return 10;
}

static int mock_close(int fd)
{
	assert(fd == 10 || (android && fd >= 11 && fd <= 13));
	closes++;
	return 0;
}

static int mock_ioctl(int fd, unsigned long request, ...)
{
	va_list ap;
	void *arg;
	va_start(ap, request);
	arg = va_arg(ap, void *);
	va_end(ap);
	if (request == TEE_IOC_VERSION) {
		struct tee_ioctl_version_data *v = arg;
		assert(!android && fd == 10);
		v->impl_id = bad_version ? TEE_IMPL_ID_OPTEE : TEE_IMPL_ID_QTEE;
		v->gen_caps = TEE_GEN_CAP_OBJREF;
		return 0;
	}
	if (request == SMCINVOKE_INVOKE) {
		struct smcinvoke_request *r = arg;
		union smcinvoke_arg *p = (void *)(uintptr_t)r->args;
		assert(android && r->argsize == 16);
		calls++;
		if (calls == 1) {
			assert(fd == 10 && r->op == 1 && r->counts == 0x1001);
			assert(p[0].buffer.size <= 32);
			p[1].object.fd = 11;
		} else if (calls == 2) {
			assert(fd == 11 && r->op == 0 && r->counts == 0x1001);
			assert(*(uint32_t *)(uintptr_t)p[0].buffer.address == 122);
			p[1].object.fd = 12;
		} else {
			assert(calls == 3 && fd == 12 && r->op == 2 && r->counts == 0x1011);
			assert(p[0].buffer.size == 9);
			assert(!memcmp((void *)(uintptr_t)p[0].buffer.address, "gfvermeer", 9));
			if (missing_app) { r->result = 24; return 0; }
			*(uint32_t *)(uintptr_t)p[1].buffer.address = 2;
			p[2].object.fd = 13;
		}
		return 0;
	}
	assert(request == TEE_IOC_OBJECT_INVOKE && !android && fd == 10);
	struct tee_ioctl_buf_data *b = arg;
	struct tee_ioctl_object_invoke_arg *r = (void *)(uintptr_t)b->buf_ptr;
	struct tee_ioctl_param *p = r->params;
	if (r->op == 0xffff) {
		/* Include object zero: it is a valid ID, distinct from NULL. */
		assert(r->id <= 2 && r->num_params == 0);
		closes++;
		return 0;
	}
	calls++;
	assert(b->buf_len == sizeof(*r) + r->num_params * sizeof(*p));
	if (calls == 1) {
		assert(r->id == UINT64_MAX && r->op == 1 && r->num_params == 2);
		assert(p[0].attr == TEE_IOCTL_PARAM_ATTR_TYPE_UBUF_INPUT);
		p[1].a = 0;
		p[1].b = QTEE_OBJREF_FLAG_TEE;
	} else if (calls == 2) {
		assert(r->id == 0 && r->op == 0 && r->num_params == 2);
		assert(*(uint32_t *)(uintptr_t)p[0].a == 122);
		p[1].a = 1;
		p[1].b = QTEE_OBJREF_FLAG_TEE;
	} else {
		assert(calls == 3 && r->id == 1 && r->op == 2 && r->num_params == 3);
		assert(p[0].b == 9);
		assert(!memcmp((void *)(uintptr_t)p[0].a, "gfvermeer", 9));
		if (missing_app) { r->ret = 24; return 0; }
		*(uint32_t *)(uintptr_t)p[1].a = 2;
		p[2].a = 2;
		p[2].b = QTEE_OBJREF_FLAG_TEE;
	}
	return 0;
}

static void run(bool use_android, bool wrong_tee, bool no_app)
{
	android = use_android;
	bad_version = wrong_tee;
	missing_app = no_app;
	calls = closes = 0;
	char *args[] = { "probe", "--inspect", android ? "/dev/smcinvoke" : "/dev/tee0" };
	int result = probe_main(3, args);
	assert(result == (wrong_tee || no_app ? 1 : 0));
	assert(calls == (wrong_tee ? 0 : 3));
	assert(closes == (wrong_tee ? 1 : no_app ? 3 : 4));
}

int main(void)
{
	uint8_t data[32];
	const uint8_t expected[] = { 0xa2, 1, 0x19, 3, 0xe8, 6, 0x1a, 0, 1, 0, 0 };
	assert(vfp_tee_credentials(data, 1000, 65536) == sizeof(expected));
	assert(!memcmp(data, expected, sizeof(expected)));
	assert(cbor_uint(data, 23) == 1 && data[0] == 23);
	assert(cbor_uint(data, 24) == 2 && data[0] == 24 && data[1] == 24);
	assert(cbor_uint(data, UINT64_MAX) == 9 && data[0] == 27);
	for (unsigned int i = 1; i < 9; i++) assert(data[i] == 255);
	run(false, false, false);
	run(false, false, true);
	run(false, true, false);
	run(true, false, false);
	run(true, false, true);
	puts("probe UAPI, vfp_tee_credentials, cleanup and rejection tests passed");
	return 0;
}
