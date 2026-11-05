// SPDX-License-Identifier: MIT
#include "../include/vermeer-fingerprint.h"
#include <stdio.h>
#include <string.h>
int main(int argc, char **argv)
{
	struct vfp_device *device = NULL;
	if (argc != 3 || strcmp(argv[1], "--initialize")) return 2;
	int ret = vfp_open(&device, argv[2],
	                  "/sys/bus/mipi-dsi/devices/ae94000.dsi.0/fingerprint_hbm", false);
	printf("native-initialization=%d\n", ret);
	int closed = vfp_close(device);
	printf("native-close=%d\n", closed);
	return ret || closed ? 1 : 0;
}
