// SPDX-License-Identifier: MIT
#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <stdio.h>
#include <stdarg.h>
#include <sys/types.h>
static off_t fake_lseek(int, off_t, int);
static ssize_t fake_write(int, const void *, size_t);
static int fake_ioctl(int, unsigned long, ...);
#define lseek fake_lseek
#define write fake_write
#define ioctl fake_ioctl
#include "../src/vermeer-fingerprint.c"
#undef lseek
#undef write
#undef ioctl
static unsigned calls, writes, cancel_checks, fail, cancel_at;
static bool enroll;
static unsigned list_case;
static bool listing, removing;
static int failed_status = 1004;
static int sample_status;
static unsigned resets, irq_enables;
static bool initializing;
static unsigned long fail_ioctl;
static int fake_ioctl(int fd, unsigned long command, ...)
{
	assert(fd == 14);
	assert(initializing && calls == 1);
	if (command == fail_ioctl) { errno = EIO; return -1; }
	if (command == GOODIX_FP_IOC_ENABLE_IRQ) irq_enables++;
	else { assert(command == GOODIX_FP_IOC_RESET); resets++; }
	return 0;
}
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
	if (initializing) {
		if (fail == calls) return failed_status;
		if (calls <= 2) {
			assert(module == 1002 && op == 9 && size == 32);
			assert(((uint8_t *)data)[29] == 0xff);
			assert(((uint8_t *)data)[30] == (calls == 1));
			assert(resets == (calls == 2) && irq_enables == (calls == 2));
		} else if (calls == 4) {
			assert(module == 1002 && op == 1 && size == 44);
			memcpy((uint8_t *)data + 28, (uint32_t[]){0, 9, 224, 192}, 16);
		}
		return 0;
	}
	if (listing) {
		assert(module == 1000 && op == 7 && size == 112);
		uint32_t reported = list_case == 1 ? 11 : list_case == 4 ? 3 : 2;
		uint32_t group = list_case == 2 ? 8 : 7, first = 42, second = list_case == 3 ? 42 : 43;
		memcpy((uint8_t *)data+28,&reported,4);
		memcpy((uint8_t *)data+32,&group,4); memcpy((uint8_t *)data+64,&group,4);
		memcpy((uint8_t *)data+72,&first,4); memcpy((uint8_t *)data+104,&second,4);
		return 0;
	}
	if (removing) {
		uint32_t group, id; memcpy(&group,(uint8_t *)data+28,4); memcpy(&id,(uint8_t *)data+32,4);
		assert(module == 1000 && op == 6 && size == 120 && group == 7 && id == 42);
		return 0;
	}
	if (module == 1000) {
		assert(!enroll && size == 48 && (op == 12 || op == 17));
		uint32_t a, b;
		memcpy(&a, (uint8_t *)data + 28, 4);
		memcpy(&b, (uint8_t *)data + (op == 12 ? 40 : 32), 4);
		assert(a == (op == 12 ? 0U : (uint32_t)sample_status));
		assert(b == (sample_status ? 0U : 42U));
		if (op == 12) {
			uint64_t context;
			memcpy(&context, (uint8_t *)data + 32, 8);
			assert(context == 1234);
		}
		return fail == calls ? failed_status : 0;
	}
	if (module == 1002) {
		assert((op == 9 && size == 32) || (op == 14 && size == 28) ||
		       (op == 3 && size == 40) || ((op == 11 || op == 8) && size == 28));
		if (op == 3) { uint32_t mode; memcpy(&mode,(uint8_t *)data+32,4); assert(mode == (enroll ? 1U : 2U)); }
	} else {
		assert(module == 1001 && op == (enroll ? 1U : 2U) && size == (enroll ? 48U : 160U));
		if (!enroll) {
			int32_t temperature, ambient;
			memcpy(&temperature, (uint8_t *)data + 144, 4);
			memcpy(&ambient, (uint8_t *)data + 148, 4);
			assert(temperature == -1000 && ambient == -1000);
		}
		uint32_t id = 42; memcpy((uint8_t *)data+(enroll ? 32 : 48),&id,4);
		if (!enroll) {
			uint64_t context = 1234;
			memcpy((uint8_t *)data + 40, &context, 8);
			sample_status = fail == calls ? failed_status : 0;
		}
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
	initializing = true;
	for (unsigned at = 0; at <= 8; at++) {
		struct vfp_device d = device();
		d.sensor_fd = 14;
		resets = irq_enables = 0;
		fail = at;
		assert(initialize(&d) == (at ? failed_status : 0));
		assert(calls == (at ? at : 8));
		assert(resets == (at != 1) && irq_enables == (at != 1));
	}
	for (unsigned i = 0; i < 2; i++) {
		struct vfp_device d = device(); d.sensor_fd = 14;
		resets = irq_enables = 0;
		fail_ioctl = i ? GOODIX_FP_IOC_ENABLE_IRQ : GOODIX_FP_IOC_RESET;
		assert(initialize(&d) == -EIO && calls == 1 && !irq_enables);
		assert(resets == i);
	}
	fail_ioctl = 0;
	initializing = false;
	for (unsigned mode = 0; mode < 2; mode++) {
		enroll = mode;
		struct vfp_device d = device(); struct vfp_sample result;
		assert(vfp_sample(&d,&result,NULL,NULL) == 0 && result.finger_id == 42 && !result.cleanup_failed);
		assert(calls == (enroll ? 6U : 8U) && writes == 2 && d.enrollment_complete == enroll);
		assert(d.operation == (enroll ? ENROLLING : IDLE));
		if (!enroll) assert(vfp_cancel(&d) == 0 && calls == 8);
		if (enroll) assert(vfp_sample(&d,&result,NULL,NULL) == -EALREADY);
		for (unsigned at = 1; at <= (enroll ? 6U : 8U); at++) {
			d = device(); fail = at;
			assert(vfp_sample(&d,&result,NULL,NULL) == 1004);
			assert(result.cleanup_failed == (at >= 5));
			assert(!d.illumination_attempted && (!writes || writes == 2));
		}
		if (!enroll) {
			const int statuses[] = {1008, 1141, 1011};
			for (size_t i = 0; i < sizeof(statuses) / sizeof(statuses[0]); i++) {
				d = device(); fail = 4; failed_status = statuses[i];
				assert(vfp_sample(&d, &result, NULL, NULL) == statuses[i]);
				assert(!result.cleanup_failed && d.operation == IDLE && calls == 7);
				assert(vfp_cancel(&d) == 0 && calls == 7);
			}
			failed_status = 1004;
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
	listing = true;
	for (list_case = 0; list_case <= 4; list_case++) {
		d = device(); d.operation = IDLE; d.group_selected = true; d.group = 7;
		struct vfp_finger fingers[VFP_MAX_FINGERS]; size_t count = 99;
		assert(vfp_list(&d,fingers,&count) == (list_case ? -EPROTO : 0));
		assert(count == (list_case ? 0U : 2U));
		if (!list_case) assert(fingers[0].finger_id == 42 && fingers[1].finger_id == 43);
	}
	listing = false; removing = true;
	d = device(); d.operation = IDLE; d.group_selected = true; d.group = 7;
	assert(vfp_remove(&d,0) == -EINVAL && calls == 0);
	assert(vfp_remove(&d,42) == 0 && calls == 1);
	puts("native backend: sample result, cancellation, illumination cleanup and save guards passed");
}
