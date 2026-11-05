// SPDX-License-Identifier: MIT
#pragma once
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>

/* One owner and one worker thread per device. No Android runtime dependency. */
struct vfp_device;
struct vfp_sample {
	uint32_t finger_id;
	uint16_t remaining;
	bool cleanup_failed;
};
/* Return zero, a positive Goodix status, or negative errno. */
int vfp_open(struct vfp_device **out, const char *firmware, const char *illumination,
             bool authorize_enrollment);
int vfp_close(struct vfp_device *device);
int vfp_select_group(struct vfp_device *, uint32_t group, const char *namespace_path);
int vfp_begin_authentication(struct vfp_device *);
int vfp_begin_enrollment(struct vfp_device *, uint64_t identity);
/* An evaluated authentication finishes its TA transaction. Begin a new
 * authentication for another sample; enrollment remains active until save/cancel. */
int vfp_sample(struct vfp_device *, struct vfp_sample *,
               bool (*cancelled)(void *), void *user_data);
int vfp_save(struct vfp_device *, uint32_t finger_id);
int vfp_cancel(struct vfp_device *);

#define VFP_MAX_FINGERS 10
struct vfp_finger { uint32_t group_id, finger_id; };
int vfp_list(struct vfp_device *, struct vfp_finger fingers[VFP_MAX_FINGERS], size_t *count);
int vfp_remove(struct vfp_device *, uint32_t finger_id);
