// SPDX-License-Identifier: MIT
#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/ioctl.h>

enum param_type { BUFFER_IN, BUFFER_OUT, OBJECT_IN, OBJECT_OUT };
struct vfp_parameter {
	enum param_type type;
	void *buffer;
	size_t size;
	uint64_t object;
	uint64_t object_flags;
};

struct vfp_transport {
	int fd;
	bool android;
};

/* Downstream SMCINVOKE ABI, not a new kernel interface. */
struct smcinvoke_request {
	uint32_t op;
	uint32_t counts;
	int32_t result;
	uint32_t argsize;
	uint64_t args;
};
union smcinvoke_arg {
	struct { uint64_t address, size; } buffer;
	struct { int64_t fd; int32_t server_fd; uint32_t reserved; } object;
};
#define SMCINVOKE_INVOKE _IOWR(0x98, 1, struct smcinvoke_request)
#define COMPAT_APPLOADER_UID 122
#define QTEE_OBJREF_FLAG_TEE (1U << 0)
#define QTEE_OBJREF_FLAG_MEM (1U << 2)
#define MAX_PARAMS 10

struct vfp_command_envelope {
	uint64_t payload_address;
	uint32_t payload_size;
	uint32_t sequence;
	uint64_t time_ms;
	uint32_t extra_data;
	int32_t status;
	uint64_t carveout_address;
	uint32_t carveout_size;
	uint32_t reserved;
};
_Static_assert(sizeof(struct vfp_command_envelope) == 48, "Goodix envelope ABI");


int vfp_tee_invoke(struct vfp_transport *, uint64_t, uint32_t, struct vfp_parameter *, unsigned);
void vfp_tee_release(struct vfp_transport *, uint64_t);
size_t vfp_tee_credentials(uint8_t *, uint32_t, uint64_t);
int vfp_ta_load(struct vfp_transport *, uint64_t, const char *, uint64_t *);
int vfp_ta_command(struct vfp_transport *, uint64_t, void *, size_t, uint32_t, uint64_t);
void vfp_command_header(void *, uint32_t, uint32_t);
