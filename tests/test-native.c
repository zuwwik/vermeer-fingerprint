// SPDX-License-Identifier: MIT
#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <stdio.h>
#include <stdarg.h>
#include <sys/types.h>
static off_t fake_lseek(int, off_t, int);
static ssize_t fake_write(int, const void *, size_t);
#define lseek fake_lseek
#define write fake_write
#include "../src/vermeer-fingerprint.c"
#undef lseek
#undef write
static unsigned calls, writes, cancel_checks, fail, cancel_at;
static bool enroll;
static int failed_status = 1004;
static off_t fake_lseek(int fd, off_t offset, int whence)
{ assert(fd == 13 && offset == 0 && whence == SEEK_SET); return 0; }
static ssize_t fake_write(int fd, const void *data, size_t size)
{
	assert(fd == 13 && size == 2);
	assert(!memcmp(data, writes ? "0\n" : "1\n", 2)); writes++; return 2;
}
int vfp_tee_invoke(struct vfp_transport *t, uint64_t o, uint32_t op, struct vfp_parameter *p, unsigned n)
{ (void)t; (void)o; (void)op; (void)p; (void)n; assert(false); return -1; }
void vfp_tee_release(struct vfp_transport *t, uint64_t o) { (void)t; assert(o == UINT64_MAX); }
size_t vfp_tee_credentials(uint8_t *p, uint32_t uid, uint64_t ms) { (void)p;(void)uid;(void)ms; assert(false); return 0; }
int vfp_ta_load(struct vfp_transport *t, uint64_t l, const char *p, uint64_t *a)
{ (void)t;(void)l;(void)p;(void)a; assert(false); return -1; }
void vfp_command_header(void *data, uint32_t module, uint32_t op)
{ memcpy((uint8_t *)data+4,&module,4); memcpy((uint8_t *)data+8,&op,4); }
int vfp_ta_command(struct vfp_transport *t, uint64_t app, void *data, size_t size, uint32_t seq, uint64_t ms)
{
	(void)ms; assert(t->fd == 9 && app == 7 && seq == ++calls);
	uint32_t module, op; memcpy(&module,(uint8_t *)data+4,4); memcpy(&op,(uint8_t *)data+8,4);
	if (module == 1002) {
		assert((op == 9 && size == 32) || (op == 14 && size == 28) ||
		       (op == 3 && size == 40) || ((op == 11 || op == 8) && size == 28));
		if (op == 3) { uint32_t mode; memcpy(&mode,(uint8_t *)data+32,4); assert(mode == (enroll ? 1U : 2U)); }
	} else {
		assert(module == 1001 && op == (enroll ? 1U : 2U) && size == (enroll ? 48U : 160U));
		uint32_t id = 42; memcpy((uint8_t *)data+(enroll ? 32 : 48),&id,4);
		if (enroll) { uint16_t remaining = 0; memcpy((uint8_t *)data+40,&remaining,2); }
	}
	return fail == calls ? failed_status : 0;
}
static bool cancelled(void *data)
{ assert(data == (void *)1); return ++cancel_checks == cancel_at; }
static struct vfp_device device(void)
{
	calls = writes = cancel_checks = fail = cancel_at = 0;
	return (struct vfp_device){ .transport = { .fd = 9 }, .application = 7,
		.illumination_fd = 13, .operation = enroll ? ENROLLING : AUTHENTICATING };
}
int main(void)
{
	for (unsigned mode = 0; mode < 2; mode++) {
		enroll = mode;
		struct vfp_device d = device(); struct vfp_sample result;
		assert(vfp_sample(&d,&result,NULL,NULL) == 0 && result.finger_id == 42 && !result.cleanup_failed);
		assert(calls == 6 && writes == 2 && d.enrollment_complete == enroll);
		if (enroll) assert(vfp_sample(&d,&result,NULL,NULL) == -EALREADY);
		for (unsigned at = 1; at <= 6; at++) {
			d = device(); fail = at;
			assert(vfp_sample(&d,&result,NULL,NULL) == 1004);
			assert(result.cleanup_failed == (at >= 5));
			assert(!d.illumination_attempted && (!writes || writes == 2));
		}
		for (unsigned at = 1; at <= 3; at++) {
			d = device(); cancel_at = at;
			assert(vfp_sample(&d,&result,cancelled,(void *)1) == -ECANCELED);
			assert(!result.cleanup_failed && !d.illumination_attempted && (!writes || writes == 2));
		}
	}
	struct vfp_device d = device(); d.operation = IDLE;
	assert(vfp_save(&d,42) == -EINVAL && calls == 0);
	assert(vfp_begin_enrollment(&d,1) == -EINVAL && calls == 0);
	assert(vfp_select_group(&d,1,"/../android/") == -EINVAL && calls == 0);
	assert(vfp_select_group(&d,1,"relative") == -EINVAL && calls == 0);
	assert(vfp_close(NULL) == 0);
	puts("native backend: sample result, cancellation, illumination cleanup and save guards passed");
}
