// SPDX-License-Identifier: MIT
#include "../include/vermeer-fingerprint.h"
#include <errno.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
int main(int argc, char **argv)
{
	struct vfp_device *device = NULL;
	bool deleting = argc == 3 && !strcmp(argv[1], "--remove-linux-one");
	bool linux_store = deleting || (argc == 3 && !strcmp(argv[1], "--list-linux"));
	bool listing = linux_store || (argc == 3 && !strcmp(argv[1], "--list"));
	bool initialize = listing || (argc == 3 && !strcmp(argv[1], "--initialize"));
	bool verify = argc == 4 && !strcmp(argv[1], "--verify-linux-test") && !strcmp(argv[2], "/dev/tee0");
	if (!initialize && !verify) return 2;
	int ret = vfp_open(&device, argv[initialize ? 2 : 3],
	                  "/sys/bus/mipi-dsi/devices/ae94000.dsi.0/fingerprint_hbm", false);
	printf("native-initialization=%d\n", ret);
	if (!ret && (verify || listing)) ret = vfp_select_group(device, linux_store ? 0x564d0002 : 0x564d0001,
	                                                                  linux_store ? "/vermeer-linux/" : "/vermeer-linux-test/");
	if (!ret && verify) ret = vfp_begin_authentication(device);
	if (!ret && verify) {
		struct pollfd input = { .fd = STDIN_FILENO, .events = POLLIN };
		char c;
		puts("capture-ready"); fflush(stdout);
		if (poll(&input,1,30000) <= 0 || read(STDIN_FILENO,&c,1) != 1 || c != 'c') ret = -ECANCELED;
		else {
			struct vfp_sample sample;
			ret = vfp_sample(device, &sample, NULL, NULL);
			printf("native-verification-status=%d\n", ret);
			printf("native-verification=%s\n", !ret && sample.finger_id ? "matched" : "not-matched");
		}
	}
	if (!ret && listing) {
		struct vfp_finger fingers[VFP_MAX_FINGERS]; size_t count;
		ret = vfp_list(device, fingers, &count);
		printf("native-list-status=%d count=%zu\n", ret, ret ? 0 : count);
		if (!ret && deleting) {
			ret = count == 1 ? vfp_remove(device, fingers[0].finger_id) : -EINVAL;
			printf("native-remove-status=%d\n", ret);
			if (!ret) {
				ret = vfp_list(device, fingers, &count);
				printf("native-list-after-remove=%d count=%zu\n", ret, ret ? 0 : count);
				if (!ret && count) ret = -EPROTO;
			}
		}
	}
	int closed = vfp_close(device);
	printf("native-close=%d\n", closed);
	return ret || closed ? 1 : 0;
}
