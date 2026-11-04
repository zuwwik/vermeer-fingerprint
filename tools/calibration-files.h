/* SPDX-License-Identifier: MIT */
/* Read-only subset of Qualcomm's public FS (10) and GPFS (0x7000) ABIs.
 * ABI reference: qualcomm/minkipc, listeners/libfsservice FS/GPFS message headers.
 * This implementation exposes only factory calibration copies, never templates.
 */
#ifndef VERMEER_CALIBRATION_FILES_H
#define VERMEER_CALIBRATION_FILES_H
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define CALIBRATION_HANDLES 16
#define FS_BUFFER_SIZE (20U * 1024)
#define GPFS_BUFFER_SIZE (504U * 1024)
#define FS_DATA_SIZE 20000U
#define GPFS_DATA_SIZE (500U * 1024)

struct calibration_files {
    int directory;
    int handles[CALIBRATION_HANDLES];
    int last_error;
    unsigned requests, reads, denied;
};
static uint32_t get_word(const void *p) { uint32_t v; memcpy(&v, p, 4); return v; }
static void put_word(void *p, uint32_t v) { memcpy(p, &v, 4); }
static void put_wide(void *p, uint64_t v) { memcpy(p, &v, 8); }

static bool calibration_name(const char *path, size_t capacity, const char **name)
{
    static const char *const allowed[] = {
        "cali_data.so", "cali_data.so.bak", "extra_cali_data.so", "extra_cali_data.so.bak",
        "halfflesh.so", "halfflesh.so.bak", "highflesh.so", "highflesh.so.bak",
        "midbase.so", "midbase.so.bak", "chartbase.so", "caliParamsInfo.so", "oemInfo.so",
        "BMatrix.so", "ExtraBMatrix.so", "HLBMatrix.so",
    };
    size_t length = strnlen(path, capacity);
    if (!length || length == capacity) return false;
    const char *base = path;
    for (const char *p = path; *p; p++) {
        if ((unsigned char)*p < 32 || *p == '\\') return false;
        if (*p == '/' && p[1]) base = p + 1;
        if (*p == '.' && p[1] == '.' && (p == path || p[-1] == '/') && (!p[2] || p[2] == '/'))
            return false;
    }
    for (size_t i = 0; i < sizeof(allowed) / sizeof(*allowed); i++) {
        if (!strcmp(base, allowed[i])) { *name = base; return true; }
    }
    return false;
}
static int calibration_open(struct calibration_files *files, const char *path, size_t size)
{
    const char *name;
    struct stat st;
    if (!calibration_name(path, size, &name)) { files->denied++; errno = EACCES; return -1; }
    int fd = openat(files->directory, name, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) return -1;
    if (fstat(fd, &st) || !S_ISREG(st.st_mode) || st.st_size < 0 || st.st_size > 8 * 1024 * 1024) {
        close(fd); errno = EINVAL; return -1;
    }
    return fd;
}
static int calibration_handle(struct calibration_files *files, uint32_t number)
{
    if (number < 100 || number >= 100 + CALIBRATION_HANDLES || files->handles[number - 100] < 0) {
        errno = EBADF; return -1;
    }
    return files->handles[number - 100];
}
static void calibration_close_all(struct calibration_files *files)
{
    for (unsigned i = 0; i < CALIBRATION_HANDLES; i++) {
        if (files->handles[i] >= 0) close(files->handles[i]);
        files->handles[i] = -1;
    }
}
static int calibration_dispatch(struct calibration_files *files, unsigned listener, void *memory, size_t size)
{
    uint8_t *b = memory, request[272];
    if (size < (listener == 10 ? FS_BUFFER_SIZE : GPFS_BUFFER_SIZE)) return -1;
    memcpy(request, b, sizeof(request));
    uint32_t command = get_word(request);
    memset(b, 0, size);
    put_word(b, command);
    files->requests++;
    int result = -1;
    errno = EROFS;
    if (listener == 0x7000) {
        int error = EROFS;
        uint32_t count = 0;
        if (command == 12) { put_word(b + 4, 2); put_word(b + 8, 0); return 0; }
        /* Vermeer QSEE 5.2 uses opcode 0 for the same factory-read layout. */
        if (command == 8 || command == 0) {
            int32_t offset = (int32_t)get_word(request + 260);
            uint32_t wanted = get_word(request + 264);
            /* This firmware's opcode 0 uses the entire 504 KiB region after
             * its 12-byte reply header; the published opcode 8 caps at 500 KiB.
             */
            size_t limit = command == 0 ? GPFS_BUFFER_SIZE - 12 : GPFS_DATA_SIZE;
            if (offset < 0 || wanted > limit) error = EINVAL;
            else {
                int fd = calibration_open(files, (char *)request + 4, 256);
                if (fd < 0) error = errno;
                else {
                    ssize_t n;
                    do { n = pread(fd, b + 12, wanted, offset); } while (n < 0 && errno == EINTR);
                    error = n < 0 ? errno : 0; count = n < 0 ? 0 : (uint32_t)n;
                    close(fd); files->reads++;
                }
            }
        } else files->denied++;
        put_word(b + 4, error); put_word(b + 8, count);
        return 0;
    }
    if (listener != 10) return -1;
    switch (command) {
    case 0x202: { /* open: never create or open a file for writing. */
        uint32_t flags = get_word(request + 260);
        if ((flags & O_ACCMODE) != O_RDONLY || (flags & (O_CREAT | O_TRUNC | O_APPEND))) {
            files->denied++; break;
        }
        int fd = calibration_open(files, (char *)request + 4, 256);
        if (fd < 0) break;
        errno = EMFILE;
        for (unsigned i = 0; i < CALIBRATION_HANDLES; i++) {
            if (files->handles[i] < 0) { files->handles[i] = fd; result = 100 + i; break; }
        }
        if (result < 0) close(fd);
        break;
    }
    case 0x207: { /* read */
        uint32_t wanted = get_word(request + 8);
        int fd = calibration_handle(files, get_word(request + 4));
        if (fd >= 0 && wanted <= FS_DATA_SIZE) {
            do { result = read(fd, b + 4, wanted); } while (result < 0 && errno == EINTR);
            files->reads++;
        } else if (fd >= 0) errno = EINVAL;
        if (result < 0) files->last_error = errno;
        put_word(b + 4 + FS_DATA_SIZE, result);
        return 0;
    }
    case 0x209: { /* close */
        uint32_t number = get_word(request + 4);
        int fd = calibration_handle(files, number);
        if (fd >= 0) { result = close(fd); files->handles[number - 100] = -1; }
        break;
    }
    case 0x20a: { /* lseek */
        int fd = calibration_handle(files, get_word(request + 4));
        int32_t offset = (int32_t)get_word(request + 8), whence = (int32_t)get_word(request + 12);
        if (fd >= 0) {
            off_t position = lseek(fd, offset, whence);
            if (position > INT32_MAX) { errno = EOVERFLOW; result = -1; }
            else result = position;
        }
        break;
    }
    case 0x20e: { /* packed 96-byte tz_stat, followed by a 32-bit result */
        struct stat st;
        int fd = calibration_handle(files, get_word(request + 4));
        if (fd >= 0 && !fstat(fd, &st)) {
            put_word(b + 4 + 16, st.st_mode); put_word(b + 4 + 20, 1);
            put_wide(b + 4 + 44, st.st_size); put_word(b + 4 + 52, st.st_blksize);
            put_wide(b + 4 + 56, st.st_blocks); result = 0;
        }
        if (result < 0) files->last_error = errno;
        put_word(b + 4 + 96, result);
        return 0;
    }
    case 0x21c: result = files->last_error; break;
    default: files->denied++; break;
    }
    if (result < 0) files->last_error = errno;
    put_word(b + 4, result);
    return 0;
}
#endif
