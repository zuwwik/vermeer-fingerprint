// SPDX-License-Identifier: MIT
/* Shared signed-TA transport, no global state or desktop dependencies. */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <poll.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include <linux/tee.h>
#include <linux/goodix-fingerprint.h>
#include <linux/dma-buf.h>
#include <linux/dma-heap.h>

#include "qtee-wire.h"

_Static_assert(sizeof(struct smcinvoke_request) == 24, "SMCINVOKE request ABI");
_Static_assert(sizeof(union smcinvoke_arg) == 16, "SMCINVOKE argument ABI");

int vfp_tee_invoke(struct vfp_transport *t, uint64_t object, uint32_t op,
		  struct vfp_parameter *params, unsigned int count)
{
	if (count > MAX_PARAMS) {
		errno = E2BIG;
		return -1;
	}
	if (t->android) {
		union smcinvoke_arg args[MAX_PARAMS] = {};
		struct smcinvoke_request req = {
			.op = op, .argsize = sizeof(args[0]),
			.args = (uintptr_t)args,
		};

		for (unsigned int i = 0; i < count; i++) {
			switch (params[i].type) {
			case BUFFER_IN:
				req.counts += 1;
				args[i].buffer.address = (uintptr_t)params[i].buffer;
				args[i].buffer.size = params[i].size;
				break;
			case BUFFER_OUT:
				req.counts += 0x10;
				args[i].buffer.address = (uintptr_t)params[i].buffer;
				args[i].buffer.size = params[i].size;
				break;
			case OBJECT_OUT:
				req.counts += 0x1000;
				args[i].object.fd = -1;
				break;
			case OBJECT_IN:
				req.counts += 0x100;
				args[i].object.fd = (int64_t)params[i].object;
				break;
			}
		}
		if (ioctl((int)object, SMCINVOKE_INVOKE, &req) < 0)
			return -1;
		if (req.result)
			return req.result;
		for (unsigned int i = 0; i < count; i++) {
			if (params[i].type == OBJECT_OUT)
				params[i].object = args[i].object.fd;
			else if (params[i].type != OBJECT_IN)
				params[i].size = args[i].buffer.size;
		}
		return 0;
	}

	struct {
		struct tee_ioctl_object_invoke_arg arg;
		struct tee_ioctl_param params[MAX_PARAMS];
	} message = { .arg = { .id = object, .op = op, .num_params = count } };
	struct tee_ioctl_buf_data buf = {
		.buf_ptr = (uintptr_t)&message,
		.buf_len = sizeof(message.arg) + count * sizeof(message.params[0]),
	};

	for (unsigned int i = 0; i < count; i++) {
		switch (params[i].type) {
		case BUFFER_IN:
			message.params[i].attr = TEE_IOCTL_PARAM_ATTR_TYPE_UBUF_INPUT;
			break;
		case BUFFER_OUT:
			message.params[i].attr = TEE_IOCTL_PARAM_ATTR_TYPE_UBUF_OUTPUT;
			break;
		case OBJECT_OUT:
			message.params[i].attr = TEE_IOCTL_PARAM_ATTR_TYPE_OBJREF_OUTPUT;
			break;
		case OBJECT_IN:
			message.params[i].attr = TEE_IOCTL_PARAM_ATTR_TYPE_OBJREF_INPUT;
			break;
		}
		message.params[i].a = (uintptr_t)params[i].buffer;
		message.params[i].b = params[i].size;
		if (params[i].type == OBJECT_IN) {
			message.params[i].a = params[i].object;
			message.params[i].b = params[i].object_flags;
		}
	}
	if (ioctl(t->fd, TEE_IOC_OBJECT_INVOKE, &buf) < 0)
		return -1;
	if (message.arg.ret)
		return (int32_t)message.arg.ret;
	for (unsigned int i = 0; i < count; i++) {
		if (params[i].type == OBJECT_OUT) {
			if (message.params[i].b != QTEE_OBJREF_FLAG_TEE) {
				errno = EPROTO;
				return -1;
			}
			params[i].object = message.params[i].a;
		} else if (params[i].type != OBJECT_IN) {
			params[i].size = message.params[i].b;
		}
	}
	return 0;
}

void vfp_tee_release(struct vfp_transport *t, uint64_t object)
{
	if (object == UINT64_MAX)
		return;
	if (t->android)
		close((int)object);
	else
		(void)vfp_tee_invoke(t, object, 0xffff, NULL, 0);
}

/* Encode the two integer vfp_tee_credentials used by Qualcomm's public client. */
static size_t cbor_uint(uint8_t *out, uint64_t value)
{
	unsigned int size;
	if (value < 24) {
		out[0] = value;
		return 1;
	}
	if (value <= UINT8_MAX) { out[0] = 24; size = 1; }
	else if (value <= UINT16_MAX) { out[0] = 25; size = 2; }
	else if (value <= UINT32_MAX) { out[0] = 26; size = 4; }
	else { out[0] = 27; size = 8; }
	for (unsigned int i = 0; i < size; i++)
		out[1 + i] = value >> (8 * (size - i - 1));
	return 1 + size;
}

size_t vfp_tee_credentials(uint8_t *out, uint32_t uid, uint64_t time_ms)
{
	size_t len = 0;
	out[len++] = 0xa2;
	out[len++] = 1;
	len += cbor_uint(out + len, uid);
	out[len++] = 6;
	len += cbor_uint(out + len, time_ms);
	return len;
}

/* Load the signed full ELF layout reconstructed from the vendor split files. */
int vfp_ta_load(struct vfp_transport *t, uint64_t loader,
			    const char *path, uint64_t *application)
{
	int image_fd = -1, memory_fd = -1, ret = -1, saved_errno;
	struct stat st;
	const uint8_t *image = MAP_FAILED;
	void *shared = MAP_FAILED;
	size_t size = 0, mapped_size = 0;
	struct tee_ioctl_shm_alloc_data allocation = {};
	char name[] = "gfvermeer";

	if (t->android) { errno = EOPNOTSUPP; return -1; }
	image_fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
	if (image_fd < 0 || fstat(image_fd, &st))
		goto out;
	if (!S_ISREG(st.st_mode) || st.st_size < (off_t)sizeof(Elf64_Ehdr) ||
	    st.st_size > (32L << 20)) {
		errno = EINVAL;
		goto out;
	}
	size = st.st_size;
	image = mmap(NULL, size, PROT_READ, MAP_PRIVATE, image_fd, 0);
	if (image == MAP_FAILED)
		goto out;
	Elf64_Ehdr header;
	memcpy(&header, image, sizeof(header));
	if (memcmp(header.e_ident, ELFMAG, SELFMAG) ||
	    header.e_ident[EI_CLASS] != ELFCLASS64 ||
	    header.e_ident[EI_DATA] != ELFDATA2LSB ||
	    header.e_machine != EM_AARCH64 || header.e_type != ET_DYN ||
	    header.e_ehsize != sizeof(header) ||
	    header.e_phentsize != sizeof(Elf64_Phdr) || !header.e_phnum ||
	    header.e_phnum > 128 || header.e_phoff > size ||
	    header.e_phnum > (size - header.e_phoff) / sizeof(Elf64_Phdr)) {
		errno = EINVAL;
		goto out;
	}
	for (unsigned int i = 0; i < header.e_phnum; i++) {
		Elf64_Phdr segment;
		memcpy(&segment, image + header.e_phoff + i * sizeof(segment), sizeof(segment));
		if (segment.p_offset > size || segment.p_filesz > size - segment.p_offset) {
			errno = EINVAL;
			goto out;
		}
	}
	allocation.size = size;
	memory_fd = ioctl(t->fd, TEE_IOC_SHM_ALLOC, &allocation);
	if (memory_fd < 0)
		goto out;
	mapped_size = allocation.size;
	if (mapped_size < size) { errno = EPROTO; goto out; }
	shared = mmap(NULL, mapped_size, PROT_READ | PROT_WRITE, MAP_SHARED, memory_fd, 0);
	if (shared == MAP_FAILED)
		goto out;
	memcpy(shared, image, size);
	struct vfp_parameter p[] = {
		{ .type = BUFFER_IN, .buffer = name, .size = sizeof(name) - 1 },
		{ .type = OBJECT_IN, .object = allocation.id, .object_flags = QTEE_OBJREF_FLAG_MEM },
		{ .type = OBJECT_OUT },
	};
	/* ICompatAppLoader::loadFromRegion, used by QSEECom_start_app(). */
	ret = vfp_tee_invoke(t, loader, 0, p, 3);
	if (!ret)
		*application = p[2].object;
out:
	saved_errno = errno;
	if (shared != MAP_FAILED) munmap(shared, mapped_size);
	if (memory_fd >= 0) close(memory_fd);
	if (image != MAP_FAILED) munmap((void *)image, size);
	if (image_fd >= 0) close(image_fd);
	errno = saved_errno;
	return ret;
}

/* Only bounded bring-up commands use this helper; no image/template dumps. */
int vfp_ta_command(struct vfp_transport *t, uint64_t app, void *command,
                          size_t command_size, uint32_t sequence, uint64_t time_ms)
{
	const size_t length = 4096;
	int memory_fd = -1, heap_fd = -1, ret = -1, saved_errno;
	uint64_t memory_id;
	uint8_t *payload = MAP_FAILED;
	struct vfp_command_envelope envelope = {
		.payload_size = command_size, .sequence = sequence, .time_ms = time_ms,
	};
	uint32_t patch_offsets[4] = {};
	uint32_t is_64bit = 1;
	struct dma_buf_sync sync = { .flags = DMA_BUF_SYNC_START | DMA_BUF_SYNC_RW };

	if (command_size < 28 || command_size > length) {
		errno = EINVAL;
		return -1;
	}
	if (t->android) {
		struct dma_heap_allocation_data allocation = {
			.len = length, .fd_flags = O_RDWR | O_CLOEXEC,
		};
		heap_fd = open("/dev/dma_heap/qcom,qseecom", O_RDONLY | O_CLOEXEC);
		if (heap_fd < 0)
			goto out;
		if (ioctl(heap_fd, DMA_HEAP_IOCTL_ALLOC, &allocation) < 0)
			goto out;
		memory_fd = allocation.fd;
		memory_id = memory_fd;
	} else {
		struct tee_ioctl_shm_alloc_data allocation = { .size = length };
		memory_fd = ioctl(t->fd, TEE_IOC_SHM_ALLOC, &allocation);
		if (memory_fd < 0)
			goto out;
		memory_id = allocation.id;
	}
	payload = mmap(NULL, length, PROT_READ | PROT_WRITE, MAP_SHARED, memory_fd, 0);
	if (payload == MAP_FAILED)
		goto out;
	if (t->android && ioctl(memory_fd, DMA_BUF_IOCTL_SYNC, &sync) < 0)
		goto out;
	memset(payload, 0, length);
	memcpy(payload, command, command_size);
	if (t->android) {
		sync.flags = DMA_BUF_SYNC_END | DMA_BUF_SYNC_RW;
		if (ioctl(memory_fd, DMA_BUF_IOCTL_SYNC, &sync) < 0)
			goto out;
	}
	struct vfp_parameter p[10] = {
		{ .type = BUFFER_IN, .buffer = &envelope, .size = sizeof(envelope) },
		{ .type = BUFFER_IN, .buffer = &envelope, .size = sizeof(envelope) },
		{ .type = BUFFER_IN, .buffer = patch_offsets, .size = sizeof(patch_offsets) },
		{ .type = BUFFER_IN, .buffer = &is_64bit, .size = sizeof(is_64bit) },
		{ .type = BUFFER_OUT, .buffer = &envelope, .size = sizeof(envelope) },
		{ .type = BUFFER_OUT, .buffer = &envelope, .size = sizeof(envelope) },
		{ .type = OBJECT_IN, .object = memory_id, .object_flags = QTEE_OBJREF_FLAG_MEM },
		{ .type = OBJECT_IN, .object = UINT64_MAX },
		{ .type = OBJECT_IN, .object = UINT64_MAX },
		{ .type = OBJECT_IN, .object = UINT64_MAX },
	};
	/* IQSEEComCompatApp::sendRequest, as used by the stock QSEECom API. */
	ret = vfp_tee_invoke(t, app, 0, p, 10);
	if (ret)
		goto out;
	if (p[4].size != sizeof(envelope) || p[5].size != sizeof(envelope)) {
		errno = EPROTO;
		ret = -1;
		goto out;
	}
	if (envelope.status) { ret = envelope.status; goto out; }
	if (t->android) {
		sync.flags = DMA_BUF_SYNC_START | DMA_BUF_SYNC_RW;
		if (ioctl(memory_fd, DMA_BUF_IOCTL_SYNC, &sync) < 0) {
			ret = -1;
			goto out;
		}
	}
	memcpy(command, payload, command_size);
	int32_t ta_status;
	memcpy(&ta_status, payload + 12, sizeof(ta_status));
	ret = ta_status;
	if (t->android) {
		sync.flags = DMA_BUF_SYNC_END | DMA_BUF_SYNC_RW;
		if (ioctl(memory_fd, DMA_BUF_IOCTL_SYNC, &sync) < 0)
			ret = -1;
	}
out:
	saved_errno = errno;
	if (payload != MAP_FAILED) munmap(payload, length);
	if (memory_fd >= 0) close(memory_fd);
	if (heap_fd >= 0) close(heap_fd);
	errno = saved_errno;
	return ret;
}

void vfp_command_header(void *buffer, uint32_t module, uint32_t command)
{
	memcpy((uint8_t *)buffer + 4, &module, sizeof(module));
	memcpy((uint8_t *)buffer + 8, &command, sizeof(command));
}

