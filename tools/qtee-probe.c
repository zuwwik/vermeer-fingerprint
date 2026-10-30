// SPDX-License-Identifier: MIT
/* Inspect the stock QSEECOM compatibility service without loading a TA. */
#define _POSIX_C_SOURCE 200809L
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>

#include <linux/tee.h>
#include <linux/dma-buf.h>
#include <linux/dma-heap.h>

enum param_type { BUFFER_IN, BUFFER_OUT, OBJECT_IN, OBJECT_OUT };
struct parameter {
	enum param_type type;
	void *buffer;
	size_t size;
	uint64_t object;
	uint64_t object_flags;
};

struct transport {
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

_Static_assert(sizeof(struct smcinvoke_request) == 24, "SMCINVOKE request ABI");
_Static_assert(sizeof(union smcinvoke_arg) == 16, "SMCINVOKE argument ABI");

static int invoke(struct transport *t, uint64_t object, uint32_t op,
		  struct parameter *params, unsigned int count)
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

static void release_object(struct transport *t, uint64_t object)
{
	if (object == UINT64_MAX)
		return;
	if (t->android)
		close((int)object);
	else
		(void)invoke(t, object, 0xffff, NULL, 0);
}

/* Encode the two integer credentials used by Qualcomm's public client. */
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

static size_t credentials(uint8_t *out, uint32_t uid, uint64_t time_ms)
{
	size_t len = 0;
	out[len++] = 0xa2;
	out[len++] = 1;
	len += cbor_uint(out + len, uid);
	out[len++] = 6;
	len += cbor_uint(out + len, time_ms);
	return len;
}

static int report(const char *operation, int ret)
{
	if (ret == -1)
		fprintf(stderr, "%s: %s\n", operation, strerror(errno));
	else
		fprintf(stderr, "%s: TEE result %d\n", operation, ret);
	return 1;
}

struct command_envelope {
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
_Static_assert(sizeof(struct command_envelope) == 48, "Goodix envelope ABI");

/* The only TA operation implemented here is SZProductTest::getVersion(). */
static int read_version(struct transport *t, uint64_t app, uint64_t time_ms)
{
	const size_t length = 4096;
	int memory_fd = -1, heap_fd = -1, ret, status = 1;
	uint64_t memory_id;
	uint8_t *payload = MAP_FAILED;
	struct command_envelope envelope = {
		.payload_size = 664, .sequence = 1, .time_ms = time_ms,
	};
	uint32_t patch_offsets[4] = {};
	uint32_t is_64bit = 1;
	struct dma_buf_sync sync = { .flags = DMA_BUF_SYNC_START | DMA_BUF_SYNC_RW };

	if (t->android) {
		struct dma_heap_allocation_data allocation = {
			.len = length, .fd_flags = O_RDWR | O_CLOEXEC,
		};
		heap_fd = open("/dev/dma_heap/qcom,qseecom", O_RDONLY | O_CLOEXEC);
		if (heap_fd < 0) { report("open QSEE heap", -1); goto out; }
		if (ioctl(heap_fd, DMA_HEAP_IOCTL_ALLOC, &allocation) < 0) {
			report("allocate QSEE buffer", -1); goto out;
		}
		memory_fd = allocation.fd;
		memory_id = memory_fd;
	} else {
		struct tee_ioctl_shm_alloc_data allocation = { .size = length };
		memory_fd = ioctl(t->fd, TEE_IOC_SHM_ALLOC, &allocation);
		if (memory_fd < 0) { report("allocate TEE buffer", -1); goto out; }
		memory_id = allocation.id;
	}
	payload = mmap(NULL, length, PROT_READ | PROT_WRITE, MAP_SHARED, memory_fd, 0);
	if (payload == MAP_FAILED) { report("map shared buffer", -1); goto out; }
	if (t->android && ioctl(memory_fd, DMA_BUF_IOCTL_SYNC, &sync) < 0) {
		report("begin buffer access", -1); goto out;
	}
	memset(payload, 0, length);
	uint32_t module = 1003, command = 7;
	memcpy(payload + 4, &module, sizeof(module));
	memcpy(payload + 8, &command, sizeof(command));
	if (t->android) {
		sync.flags = DMA_BUF_SYNC_END | DMA_BUF_SYNC_RW;
		if (ioctl(memory_fd, DMA_BUF_IOCTL_SYNC, &sync) < 0) {
			report("end buffer access", -1); goto out;
		}
	}
	struct parameter p[10] = {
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
	ret = invoke(t, app, 0, p, 10);
	if (ret) { report("get version transport", ret); goto out; }
	if (envelope.status) { report("get version envelope", envelope.status); goto out; }
	if (t->android) {
		sync.flags = DMA_BUF_SYNC_START | DMA_BUF_SYNC_RW;
		if (ioctl(memory_fd, DMA_BUF_IOCTL_SYNC, &sync) < 0) {
			report("begin result access", -1); goto out;
		}
	}
	int32_t ta_status;
	memcpy(&ta_status, payload + 12, sizeof(ta_status));
	if (ta_status) { report("get version TA", ta_status); goto sync_out; }
	/* Print only bounded printable metadata, never dump image/template buffers. */
	for (size_t i = 28; i < 664;) {
		size_t first = i;
		while (i < 664 && payload[i] >= 32 && payload[i] <= 126) i++;
		if (i - first >= 4)
			printf("version[%zu]=%.*s\n", first, (int)(i - first), payload + first);
		i++;
	}
	status = 0;
sync_out:
	if (t->android) {
		sync.flags = DMA_BUF_SYNC_END | DMA_BUF_SYNC_RW;
		if (ioctl(memory_fd, DMA_BUF_IOCTL_SYNC, &sync) < 0) {
			report("end result access", -1); status = 1;
		}
	}
out:
	if (payload != MAP_FAILED) munmap(payload, length);
	if (memory_fd >= 0) close(memory_fd);
	if (heap_fd >= 0) close(heap_fd);
	return status;
}

int main(int argc, char **argv)
{
	struct transport t = { .fd = -1 };
	uint64_t env = UINT64_MAX, loader = UINT64_MAX, app = UINT64_MAX;
	const char *device;
	uint32_t uid = COMPAT_APPLOADER_UID, arch = 0;
	uint8_t creds[32];
	struct timespec now;
	int ret, status = 1;

	if (argc != 3 || (strcmp(argv[1], "--inspect") && strcmp(argv[1], "--read-version"))) {
		fprintf(stderr, "Usage: %s --inspect|--read-version /dev/tee0|/dev/smcinvoke\n", argv[0]);
		return 2;
	}
	device = argv[2];
	if (strcmp(device, "/dev/tee0") && strcmp(device, "/dev/smcinvoke")) {
		fprintf(stderr, "Unsupported transport path\n");
		return 2;
	}
	t.android = !strcmp(device, "/dev/smcinvoke");
	t.fd = open(device, O_RDWR | O_CLOEXEC);
	if (t.fd < 0)
		return report("open transport", -1);
	if (!t.android) {
		struct tee_ioctl_version_data version = {};
		ret = ioctl(t.fd, TEE_IOC_VERSION, &version);
		if (ret < 0) { report("TEE_IOC_VERSION", -1); goto out; }
		if (version.impl_id != TEE_IMPL_ID_QTEE ||
		    !(version.gen_caps & TEE_GEN_CAP_OBJREF)) {
			fprintf(stderr, "Device is not a QTEE object transport\n");
			goto out;
		}
	}
	if (clock_gettime(CLOCK_REALTIME, &now)) {
		report("clock_gettime", -1);
		goto out;
	}
	size_t len = credentials(creds, getuid(),
				(uint64_t)now.tv_sec * 1000 + now.tv_nsec / 1000000);
	struct parameter registration[] = {
		{ .type = BUFFER_IN, .buffer = creds, .size = len },
		{ .type = OBJECT_OUT },
	};
	/* IClientEnv::registerLegacy, the vendor's documented CBOR fallback. */
	ret = invoke(&t, t.android ? (uint64_t)t.fd : UINT64_MAX, 1,
		     registration, 2);
	if (ret) { report("register client", ret); goto out; }
	env = registration[1].object;
	struct parameter service[] = {
		{ .type = BUFFER_IN, .buffer = &uid, .size = sizeof(uid) },
		{ .type = OBJECT_OUT },
	};
	ret = invoke(&t, env, 0, service, 2);
	if (ret) { report("open compatibility loader", ret); goto out; }
	loader = service[1].object;
	char name[] = "gfvermeer";
	struct parameter connection[] = {
		{ .type = BUFFER_IN, .buffer = name, .size = sizeof(name) - 1 },
		{ .type = BUFFER_OUT, .buffer = &arch, .size = sizeof(arch) },
		{ .type = OBJECT_OUT },
	};
	/* Connect to an ALREADY loaded TA. Never load, unload or send a TA command. */
	ret = invoke(&t, loader, 2, connection, 3);
	if (ret) { report("connect gfvermeer", ret); goto out; }
	app = connection[2].object;
	if (connection[1].size != sizeof(arch) || app == UINT64_MAX) {
		fprintf(stderr, "Malformed compatibility loader response\n");
		goto out;
	}
	printf("transport=%s service=%u app=gfvermeer architecture=%u connected\n",
	       t.android ? "smcinvoke" : "qcomtee", uid, arch);
	status = !strcmp(argv[1], "--read-version") ?
		read_version(&t, app, (uint64_t)now.tv_sec * 1000 + now.tv_nsec / 1000000) : 0;
out:
	release_object(&t, app);
	release_object(&t, loader);
	release_object(&t, env);
	close(t.fd);
	return status;
}
