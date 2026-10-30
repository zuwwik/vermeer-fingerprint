// SPDX-License-Identifier: MIT
#define _POSIX_C_SOURCE 200809L
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <unistd.h>

#include <linux/tee.h>

static int check_buffer(int tee, size_t requested)
{
	struct tee_ioctl_shm_alloc_data allocation = { .size = requested };
	int fd = ioctl(tee, TEE_IOC_SHM_ALLOC, &allocation);
	if (fd < 0) {
		fprintf(stderr, "allocate %zu: %s\n", requested, strerror(errno));
		return -1;
	}
	if (allocation.size < requested || allocation.size > requested + 4095) {
		fprintf(stderr, "invalid allocation size: %" PRIu64 "\n", (uint64_t)allocation.size);
		close(fd);
		return -1;
	}
	size_t size = allocation.size;
	volatile uint8_t *mapping = mmap(NULL, size, PROT_READ | PROT_WRITE,
					MAP_SHARED, fd, 0);
	if (mapping == MAP_FAILED) {
		fprintf(stderr, "mmap: %s\n", strerror(errno));
		close(fd);
		return -1;
	}
	int result = -1;
	for (size_t i = 0; i < size; i += 4096) {
		if (mapping[i] || mapping[i + 4095]) {
			fprintf(stderr, "nonzero new shared memory at %zu\n", i);
			goto out;
		}
		mapping[i] = (i / 4096) ^ 0x5a;
	}
	/* A mapping must retain the allocation even after its fd is closed. */
	close(fd);
	fd = -1;
	for (size_t i = 0; i < size; i += 4096) {
		if (mapping[i] != (uint8_t)((i / 4096) ^ 0x5a)) {
			fprintf(stderr, "mapping lifetime/data mismatch at %zu\n", i);
			goto out;
		}
	}
	printf("shared buffer %zu -> %zu bytes: zeroing, page access, fd lifetime OK\n",
	       requested, size);
	result = 0;
out:
	munmap((void *)mapping, size);
	if (fd >= 0)
		close(fd);
	return result;
}

int main(int argc, char **argv)
{
	if (argc != 2 || strcmp(argv[1], "/dev/tee0")) {
		fprintf(stderr, "Usage: %s /dev/tee0\n", argv[0]);
		return 2;
	}
	int fd = open(argv[1], O_RDWR | O_CLOEXEC);
	if (fd < 0) { perror("open"); return 1; }
	struct tee_ioctl_version_data version = {};
	if (ioctl(fd, TEE_IOC_VERSION, &version) < 0 || version.impl_id != TEE_IMPL_ID_QTEE) {
		fprintf(stderr, "QTEE implementation required\n");
		close(fd);
		return 1;
	}
	const size_t sizes[] = { 4096, 4UL << 20, (4UL << 20) + 1, 15372376, 16UL << 20 };
	for (unsigned int i = 0; i < sizeof(sizes) / sizeof(sizes[0]); i++) {
		if (check_buffer(fd, sizes[i])) { close(fd); return 1; }
	}
	close(fd);
	return 0;
}
