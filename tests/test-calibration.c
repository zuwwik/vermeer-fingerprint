// SPDX-License-Identifier: MIT
#define _GNU_SOURCE
#include <assert.h>
#include <stdlib.h>
#include "../tools/calibration-files.h"

static uint8_t buffer[GPFS_BUFFER_SIZE];
static void command(uint32_t op) { memset(buffer, 0, sizeof(buffer)); put_word(buffer, op); }
static void serve(struct calibration_files *files, unsigned id)
{
    assert(calibration_dispatch(files, id, buffer, sizeof(buffer)) == 0);
}
int main(void)
{
    char directory[] = "/tmp/vermeer-calibration-XXXXXX";
    assert(mkdtemp(directory));
    struct calibration_files files = { .directory = open(directory, O_RDONLY | O_DIRECTORY) };
    for (unsigned i = 0; i < CALIBRATION_HANDLES; i++) files.handles[i] = -1;
    int fixture = openat(files.directory, "cali_data.so", O_RDWR | O_CREAT | O_EXCL, 0600);
    const char text[] = "read-only factory fixture";
    assert(fixture >= 0 && write(fixture, text, sizeof(text)) == sizeof(text));
    const char *name;
    assert(calibration_name("cali_data.so", 13, &name));
    assert(calibration_name("/persist/gfvermeer/cali_data.so", 256, &name));
    assert(!calibration_name("../cali_data.so", 256, &name));
    assert(!calibration_name("a/../../cali_data.so", 256, &name));
    assert(!calibration_name("cali_data.so/", 256, &name));
    assert(!calibration_name("fingerprint_template.so", 256, &name));
    assert(!calibration_name("cali_data.so", 5, &name));
    assert(symlinkat("cali_data.so", files.directory, "cali_data.so.bak") == 0);
    errno = 0;
    assert(calibration_open(&files, "cali_data.so.bak", 256) == -1 && errno == ELOOP);
    assert(mkfifoat(files.directory, "midbase.so", 0600) == 0);
    assert(calibration_open(&files, "midbase.so", 256) == -1);
    command(0x202); strcpy((char *)buffer + 4, "cali_data.so"); serve(&files, 10);
    uint32_t handle = get_word(buffer + 4); assert(handle == 100);
    command(0x207); put_word(buffer + 4, handle); put_word(buffer + 8, sizeof(text)); serve(&files, 10);
    assert(get_word(buffer + 20004) == sizeof(text) && !memcmp(buffer + 4, text, sizeof(text)));
    command(0x207); put_word(buffer + 4, handle); put_word(buffer + 8, 1); serve(&files, 10);
    assert(get_word(buffer + 20004) == 0); /* EOF must not spin forever. */
    command(0x20a); put_word(buffer + 4, handle); put_word(buffer + 8, 0); put_word(buffer + 12, SEEK_END); serve(&files, 10);
    assert(get_word(buffer + 4) == sizeof(text));
    command(0x20e); put_word(buffer + 4, handle); serve(&files, 10);
    assert(get_word(buffer + 100) == 0 && get_word(buffer + 48) == sizeof(text));
    command(0x208); put_word(buffer + 4, handle); serve(&files, 10); assert((int32_t)get_word(buffer + 4) == -1);
    command(0x21c); serve(&files, 10); assert(get_word(buffer + 4) == EROFS);
    command(0x209); put_word(buffer + 4, handle); serve(&files, 10); assert(get_word(buffer + 4) == 0);
    command(0x207); put_word(buffer + 4, 0); put_word(buffer + 8, 20); serve(&files, 10);
    assert((int32_t)get_word(buffer + 20004) == -1 && files.last_error == EBADF);
    command(0x202); strcpy((char *)buffer + 4, "cali_data.so"); put_word(buffer + 260, O_RDWR | O_TRUNC); serve(&files, 10);
    assert((int32_t)get_word(buffer + 4) == -1);
    command(0x202); memset(buffer + 4, 'a', 256); serve(&files, 10); assert((int32_t)get_word(buffer + 4) == -1);
    command(8); strcpy((char *)buffer + 4, "cali_data.so"); put_word(buffer + 264, 512); serve(&files, 0x7000);
    assert(get_word(buffer + 4) == 0 && get_word(buffer + 8) == sizeof(text));
    assert(!memcmp(buffer + 12, text, sizeof(text)));
    command(0); strcpy((char *)buffer + 4, "cali_data.so"); put_word(buffer + 264, GPFS_BUFFER_SIZE - 12); serve(&files, 0x7000);
    assert(get_word(buffer + 4) == 0 && get_word(buffer + 8) == sizeof(text));
    assert(!memcmp(buffer + 12, text, sizeof(text)));
    command(0); strcpy((char *)buffer + 4, "cali_data.so"); put_word(buffer + 264, GPFS_BUFFER_SIZE - 11); serve(&files, 0x7000);
    assert(get_word(buffer + 4) == EINVAL);
    command(8); strcpy((char *)buffer + 4, "cali_data.so"); put_word(buffer + 260, UINT32_MAX); put_word(buffer + 264, 1); serve(&files, 0x7000);
    assert(get_word(buffer + 4) == EINVAL);
    command(8); strcpy((char *)buffer + 4, "cali_data.so"); put_word(buffer + 264, GPFS_DATA_SIZE + 1); serve(&files, 0x7000);
    assert(get_word(buffer + 4) == EINVAL);
    command(4); strcpy((char *)buffer + 4, "cali_data.so"); serve(&files, 0x7000); assert(get_word(buffer + 4) == EROFS);
    command(9); strcpy((char *)buffer + 4, "cali_data.so"); serve(&files, 0x7000); assert(get_word(buffer + 4) == EROFS);
    command(12); serve(&files, 0x7000); assert(get_word(buffer + 4) == 2 && get_word(buffer + 8) == 0);
    assert(calibration_dispatch(&files, 10, buffer, FS_BUFFER_SIZE - 1) == -1);
    char actual[sizeof(text)]; assert(pread(fixture, actual, sizeof(actual), 0) == sizeof(actual));
    assert(!memcmp(actual, text, sizeof(text)));
    calibration_close_all(&files);
    close(fixture);
    unlinkat(files.directory, "cali_data.so", 0); unlinkat(files.directory, "cali_data.so.bak", 0); unlinkat(files.directory, "midbase.so", 0);
    close(files.directory); assert(!rmdir(directory));
    puts("calibration allowlist, ABI, symlinks, handles, EOF, bounds and write-denial tests passed");
}
