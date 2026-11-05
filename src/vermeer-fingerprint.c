// SPDX-License-Identifier: MIT
#include "../include/vermeer-fingerprint.h"
#include "qtee-wire.h"
#include <errno.h>
#include <fcntl.h>
#include <linux/goodix-fingerprint.h>
#include <linux/tee.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

enum operation { IDLE, AUTHENTICATING, ENROLLING };
struct vfp_device {
	struct vfp_transport transport;
	uint64_t environment, loader, application;
	int sensor_fd, illumination_fd;
	uint32_t sequence, group;
	enum operation operation;
	bool owned, authorize_enrollment, group_selected;
	bool illumination_attempted, enrollment_complete;
	uint32_t completed_id;
};
static int error_result(int ret) { return ret == -1 ? -errno : ret; }
static int command(struct vfp_device *d, void *data, size_t size, uint32_t module, uint32_t op)
{
	struct timespec now;
	if (clock_gettime(CLOCK_REALTIME, &now)) return -errno;
	if (d->sequence == UINT32_MAX) return -EOVERFLOW;
	uint64_t ms = (uint64_t)now.tv_sec * 1000 + now.tv_nsec / 1000000;
	vfp_command_header(data, module, op);
	return error_result(vfp_ta_command(&d->transport, d->application, data, size,
	                                  ++d->sequence, ms));
}
static int simple_command(struct vfp_device *d, uint32_t module, uint32_t op)
{
	uint8_t data[28] = {};
	return command(d, data, sizeof(data), module, op);
}
static int illumination(struct vfp_device *d, bool on)
{
	const char *value = on ? "1\n" : "0\n";
	if (on) d->illumination_attempted = true;
	if (lseek(d->illumination_fd, 0, SEEK_SET) < 0) return -errno;
	ssize_t written;
	do { written = write(d->illumination_fd, value, 2); }
	while (written < 0 && errno == EINTR);
	if (written < 0) return -errno;
	if (written != 2) return -EIO;
	if (!on) d->illumination_attempted = false;
	return 0;
}
int vfp_cancel(struct vfp_device *d)
{
	if (!d) return -EINVAL;
	if (d->operation == IDLE) return 0;
	int ret = simple_command(d, 1000, 8);
	if (d->operation == ENROLLING) {
		int post = simple_command(d, 1000, 4);
		if (!ret) ret = post;
	}
	d->operation = IDLE;
	d->enrollment_complete = false;
	d->completed_id = 0;
	return ret;
}
int vfp_close(struct vfp_device *d)
{
	if (!d) return 0;
	int ret = 0;
	if (d->illumination_attempted) ret = illumination(d, false);
	if (d->owned) {
		int cancel = vfp_cancel(d);
		if (!ret) ret = cancel;
		int shutdown = error_result(vfp_tee_invoke(&d->transport, d->application, 2, NULL, 0));
		if (!ret) ret = shutdown;
	}
	vfp_tee_release(&d->transport, d->application);
	vfp_tee_release(&d->transport, d->loader);
	vfp_tee_release(&d->transport, d->environment);
	if (d->transport.fd >= 0) close(d->transport.fd);
	if (d->sensor_fd >= 0) close(d->sensor_fd);
	if (d->illumination_fd >= 0) close(d->illumination_fd);
	free(d);
	return ret;
}
static int initialize(struct vfp_device *d)
{
	uint8_t wake[32] = {}, prepare[40] = {}, detect[44] = {}, board[776] = {};
	uint8_t config[512] = {}, algorithm[180] = {};
	struct timespec now;
	uint32_t info[4], one = 1, panel = 5;
	int ret;
	wake[29] = 0xff;
	/* Release the TA's sensor state before pulsing hardware reset. A GPIO
	 * reset alone does not reset the secure driver's wakeup state. */
	wake[30] = 1;
	if ((ret = command(d, wake, sizeof(wake), 1002, 9))) return ret;
	if (ioctl(d->sensor_fd, GOODIX_FP_IOC_RESET, 0) ||
	    ioctl(d->sensor_fd, GOODIX_FP_IOC_ENABLE_IRQ, 0)) return -errno;
	memset(wake, 0, sizeof(wake));
	wake[29] = 0xff;
	if ((ret = command(d, wake, sizeof(wake), 1002, 9))) return ret;
	if (clock_gettime(CLOCK_REALTIME, &now)) return -errno;
	uint64_t seconds = now.tv_sec;
	memcpy(prepare + 32, &seconds, sizeof(seconds));
	if ((ret = command(d, prepare, sizeof(prepare), 1002, 0))) return ret;
	if ((ret = command(d, detect, sizeof(detect), 1002, 1))) return ret;
	memcpy(info, detect + 28, sizeof(info));
	if (info[0] != 0 || info[1] != 9 || info[2] != 224 || info[3] != 192) return -ENODEV;
	if ((ret = command(d, board, sizeof(board), 1002, 2))) return ret;
	memcpy(config + 32, board + 32, 480);
	memcpy(config + 32 + 192, &one, 4);
	memcpy(config + 32 + 388, &panel, 4);
	memcpy(config + 32 + 420, (uint8_t[]){1, 1, 6, 1, 7}, 5);
	if (d->authorize_enrollment) memset(config + 32 + 28, 0, 4);
	if ((ret = command(d, config, sizeof(config), 1002, 6))) return ret;
	memcpy(algorithm + 36, &one, 4);
	if ((ret = command(d, algorithm, sizeof(algorithm), 1001, 0))) return ret;
	return simple_command(d, 1000, 13);
}
int vfp_open(struct vfp_device **out, const char *firmware, const char *attribute,
             bool authorize_enrollment)
{
	struct timespec now;
	struct vfp_device *d;
	int ret = -EINVAL;
	if (!out) return ret;
	*out = NULL;
	if (!firmware || !attribute) return ret;
	if (getuid() || geteuid()) return -EPERM;
	d = calloc(1, sizeof(*d));
	if (!d) return -ENOMEM;
	d->transport.fd = d->sensor_fd = d->illumination_fd = -1;
	d->environment = d->loader = d->application = UINT64_MAX;
	d->authorize_enrollment = authorize_enrollment;
	d->illumination_fd = open(attribute, O_RDWR | O_CLOEXEC | O_NOFOLLOW);
	if (d->illumination_fd < 0) { ret = -errno; goto fail; }
	char state[3];
	ssize_t length = read(d->illumination_fd, state, sizeof(state));
	if (length < 0) { ret = -errno; goto fail; }
	if (length != 2 || memcmp(state, "0\n", 2)) { ret = -EBUSY; goto fail; }
	d->transport.fd = open("/dev/tee0", O_RDWR | O_CLOEXEC);
	if (d->transport.fd < 0) { ret = -errno; goto fail; }
	struct tee_ioctl_version_data version = {};
	if (ioctl(d->transport.fd, TEE_IOC_VERSION, &version)) { ret = -errno; goto fail; }
	if (version.impl_id != TEE_IMPL_ID_QTEE || !(version.gen_caps & TEE_GEN_CAP_OBJREF)) {
		ret = -ENODEV; goto fail;
	}
	if (clock_gettime(CLOCK_REALTIME, &now)) { ret = -errno; goto fail; }
	uint8_t credentials[32];
	size_t size = vfp_tee_credentials(credentials, getuid(),
	                                 (uint64_t)now.tv_sec * 1000 + now.tv_nsec / 1000000);
	struct vfp_parameter registration[] = {
		{ .type = BUFFER_IN, .buffer = credentials, .size = size }, { .type = OBJECT_OUT },
	};
	ret = error_result(vfp_tee_invoke(&d->transport, UINT64_MAX, 1, registration, 2));
	if (ret) goto fail;
	d->environment = registration[1].object;
	uint32_t uid = COMPAT_APPLOADER_UID;
	struct vfp_parameter service[] = {
		{ .type = BUFFER_IN, .buffer = &uid, .size = sizeof(uid) }, { .type = OBJECT_OUT },
	};
	ret = error_result(vfp_tee_invoke(&d->transport, d->environment, 0, service, 2));
	if (ret) goto fail;
	d->loader = service[1].object;
	char name[] = "gfvermeer";
	uint32_t architecture;
	struct vfp_parameter connection[] = {
		{ .type = BUFFER_IN, .buffer = name, .size = sizeof(name)-1 },
		{ .type = BUFFER_OUT, .buffer = &architecture, .size = sizeof(architecture) },
		{ .type = OBJECT_OUT },
	};
	ret = error_result(vfp_tee_invoke(&d->transport, d->loader, 2, connection, 3));
	if (!ret) {
		d->application = connection[2].object;
		ret = -EBUSY; goto fail;
	}
	if (ret != 23) goto fail;
	/* The TA constructor may access the sensor. Own and power the hardware
	 * before loading firmware; shutdown keeps it powered until the TA exits. */
	d->sensor_fd = open("/dev/goodix_fp", O_RDWR | O_CLOEXEC | O_NONBLOCK);
	if (d->sensor_fd < 0) { ret = -errno; goto fail; }
	if (ioctl(d->sensor_fd, GOODIX_FP_IOC_RESET, 0) ||
	    ioctl(d->sensor_fd, GOODIX_FP_IOC_ENABLE_IRQ, 0)) { ret = -errno; goto fail; }
	ret = error_result(vfp_ta_load(&d->transport, d->loader, firmware, &d->application));
	if (ret) goto fail;
	d->owned = true;
	if ((ret = initialize(d))) goto fail;
	*out = d;
	return 0;
fail:
	vfp_close(d);
	return ret;
}
int vfp_select_group(struct vfp_device *d, uint32_t group, const char *path)
{
	uint8_t data[288] = {};
	if (!d || !path || !group || path[0] != '/' || !path[1] || strlen(path) >= 256 || strstr(path, "..")) return -EINVAL;
	if (d->operation != IDLE) return -EBUSY;
	memcpy(data + 28, &group, 4);
	memcpy(data + 32, path, strlen(path) + 1);
	int ret = command(d, data, sizeof(data), 1000, 0);
	d->group_selected = !ret;
	if (!ret) d->group = group;
	return ret;
}
int vfp_begin_authentication(struct vfp_device *d)
{
	uint8_t data[48] = {};
	if (!d || !d->group_selected) return -EINVAL;
	if (d->operation != IDLE) return -EBUSY;
	memcpy(data + 28, &d->group, 4);
	d->operation = AUTHENTICATING; /* Cancellation is required even on a failed start. */
	return command(d, data, sizeof(data), 1000, 1);
}
int vfp_begin_enrollment(struct vfp_device *d, uint64_t identity)
{
	uint8_t before[40] = {}, data[108] = {};
	uint64_t challenge;
	if (!d || !d->group_selected || !identity) return -EINVAL;
	if (!d->authorize_enrollment) return -EPERM;
	if (d->operation != IDLE) return -EBUSY;
	d->operation = ENROLLING;
	int ret = command(d, before, sizeof(before), 1000, 2);
	if (ret) return ret;
	memcpy(&challenge, before + 32, 8);
	if (!challenge) return -EPROTO;
	memcpy(data + 28, &d->group, 4);
	memcpy(data + 34, &challenge, 8);
	memcpy(data + 42, &identity, 8);
	return command(d, data, sizeof(data), 1000, 3);
}
int vfp_sample(struct vfp_device *d, struct vfp_sample *out,
               bool (*cancelled)(void *), void *user_data)
{
	uint8_t wake[32] = {}, capture[40] = {}, image[160] = {};
	bool enrolling;
	int ret, cleanup = 0;
	if (!d || !out || d->operation == IDLE) return -EINVAL;
	memset(out, 0, sizeof(*out));
	enrolling = d->operation == ENROLLING;
	if (d->enrollment_complete) return -EALREADY;
	if ((ret = command(d, wake, sizeof(wake), 1002, 9))) goto done;
	if ((ret = simple_command(d, 1002, 14))) goto done;
	if (cancelled && cancelled(user_data)) { ret = -ECANCELED; goto done; }
	if ((ret = illumination(d, true))) goto done;
	if (cancelled && cancelled(user_data)) { ret = -ECANCELED; goto done; }
	uint32_t mode = enrolling ? 1 : 2;
	memcpy(capture + 32, &mode, 4);
	if ((ret = command(d, capture, sizeof(capture), 1002, 3))) goto done;
	if ((ret = illumination(d, false))) goto done;
	if (cancelled && cancelled(user_data)) { ret = -ECANCELED; goto done; }
	if (!enrolling) {
		uint32_t one = 1;
		int32_t unavailable = -1000;
		memcpy(image + 36, &one, 4);
		image[88] = 2;
		/* This board disables ambient/temperature input. Zero is a reading;
		 * the sensor protocol uses -1000 for unavailable measurements. */
		memcpy(image + 144, &unavailable, 4);
		memcpy(image + 148, &unavailable, 4);
	}
	ret = command(d, image, enrolling ? 48 : sizeof(image), 1001, enrolling ? 1 : 2);
	if (!ret) {
		memcpy(&out->finger_id, image + (enrolling ? 32 : 48), 4);
		if (enrolling) {
			memcpy(&out->remaining, image + 40, 2);
			if (!out->remaining) {
				if (!out->finger_id) { ret = -EPROTO; goto done; }
				d->enrollment_complete = true;
				d->completed_id = out->finger_id;
			}
		} else if (!out->finger_id) ret = -EPROTO;
	}
	if (!enrolling && (ret == 0 || ret == 1008 || ret == 1141 || ret == 1011)) {
		/* Complete an evaluated authentication before resetting capture state.
		 * Successful matches also commit the TA's pending template adaptation.
		 * Cancellation is reserved for an interrupted or failed transaction. */
		uint8_t update[48] = {}, finish[48] = {};
		uint32_t status = ret, finger = ret ? 0 : out->finger_id;
		if (!ret) {
			memcpy(update + 28, image + 28, 4);
			memcpy(update + 32, image + 40, 8);
			memcpy(update + 40, &finger, 4);
			cleanup = command(d, update, sizeof(update), 1000, 12);
		}
		memcpy(finish + 28, &status, 4);
		memcpy(finish + 32, &finger, 4);
		int stop = command(d, finish, sizeof(finish), 1000, 17);
		if (!cleanup) cleanup = stop;
		if (!stop) d->operation = IDLE;
	}
done:
	if (d->illumination_attempted) {
		int off = illumination(d, false);
		if (!cleanup) cleanup = off;
	}
	int reset = simple_command(d, 1002, 11);
	int sleep = simple_command(d, 1002, 8);
	if (!cleanup) cleanup = reset ? reset : sleep;
	if (cleanup) { out->cleanup_failed = true; return cleanup; }
	return ret;
}
int vfp_save(struct vfp_device *d, uint32_t id)
{
	uint8_t data[36] = {};
	if (!d || !id || d->operation != ENROLLING || !d->enrollment_complete || id != d->completed_id) return -EINVAL;
	memcpy(data + 28, &d->group, 4);
	memcpy(data + 32, &id, 4);
	return command(d, data, sizeof(data), 1000, 9);
}

int vfp_list(struct vfp_device *d, struct vfp_finger fingers[VFP_MAX_FINGERS], size_t *count)
{
	uint8_t data[112] = {};
	uint32_t reported;
	if (!count) return -EINVAL;
	*count = 0;
	if (!d || !fingers || !d->group_selected) return -EINVAL;
	memset(fingers, 0, VFP_MAX_FINGERS * sizeof(*fingers));
	if (d->operation != IDLE) return -EBUSY;
	int ret = command(d, data, sizeof(data), 1000, 7);
	if (ret) return ret;
	memcpy(&reported, data + 28, 4);
	if (reported > VFP_MAX_FINGERS) return -EPROTO;
	size_t found = 0;
	for (unsigned i = 0; i < VFP_MAX_FINGERS; i++) {
		uint32_t group, id;
		memcpy(&group, data + 32 + i * 4, 4);
		memcpy(&id, data + 72 + i * 4, 4);
		if (!id) continue;
		if (group != d->group) return -EPROTO;
		for (size_t j = 0; j < found; j++)
			if (fingers[j].finger_id == id) return -EPROTO;
		fingers[found++] = (struct vfp_finger){ group, id };
	}
	if (found != reported) return -EPROTO;
	*count = found;
	return 0;
}
int vfp_remove(struct vfp_device *d, uint32_t id)
{
	uint8_t data[120] = {};
	if (!d || !d->group_selected || !id) return -EINVAL;
	if (d->operation != IDLE) return -EBUSY;
	memcpy(data + 28, &d->group, 4);
	memcpy(data + 32, &id, 4);
	return command(d, data, sizeof(data), 1000, 6);
}
