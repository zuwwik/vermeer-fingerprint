// SPDX-License-Identifier: MIT
/* Temporary read-only calibration listeners using upstream libqcomtee. */
#define _GNU_SOURCE
#include <signal.h>
#include <stdarg.h>
#include <stdlib.h>
#include <sys/ioctl.h>
#include <sys/time.h>
#include <time.h>
#include <linux/tee.h>
#include <qcomtee_object_types.h>
#include "calibration-files.h"

static volatile sig_atomic_t stopping, remaining;
static struct calibration_files files;
struct listener {
    struct qcomtee_object object;
    struct qcomtee_object *registration, *memory;
    unsigned id;
    uint32_t offsets[4], is_64;
};
static void stop(int sig)
{
    if (sig != SIGALRM || --remaining <= 0) stopping = 1;
}
static int tee_call(int fd, unsigned long request, ...)
{
    va_list ap;
    va_start(ap, request); void *arg = va_arg(ap, void *); va_end(ap);
    int ret;
    do { ret = ioctl(fd, request, arg); }
    while (ret < 0 && errno == EINTR && request == TEE_IOC_SUPPL_RECV && !stopping);
    return ret;
}
static int invoke_object(struct qcomtee_object *object, unsigned op, struct qcomtee_param *params, int count)
{
    qcomtee_result_t result;
    if (qcomtee_object_invoke(object, op, params, count, &result)) return -1;
    if (result) { fprintf(stderr, "QTEE operation %u returned %d\n", op, result); errno = EPROTO; return -1; }
    return 0;
}
static qcomtee_result_t dispatch(struct qcomtee_object *object, qcomtee_op_t op,
                               struct qcomtee_param *params, int count)
{
    struct listener *listener = container_of(object, struct listener, object);
    if (op == 1) return count == 0 ? QCOMTEE_OK : QCOMTEE_ERROR_INVALID;
    if (op != 0 || count != 6 || params[0].attr != QCOMTEE_UBUF_OUTPUT ||
        params[1].attr != QCOMTEE_UBUF_OUTPUT || params[1].ubuf.size < 4)
        return QCOMTEE_ERROR_INVALID;
    for (int i = 2; i < 6; i++) {
        if (params[i].attr != QCOMTEE_OBJREF_OUTPUT) return QCOMTEE_ERROR_INVALID;
        params[i].object = QCOMTEE_OBJECT_NULL;
    }
    /* No embedded pointers: all returned bytes fit in the listener buffer. */
    params[0].ubuf.addr = listener->offsets;
    params[0].ubuf.size = 0;
    /* libqcomtee supplies sizes, but no storage, for output-only buffers. */
    listener->is_64 = 1;
    params[1].ubuf.addr = &listener->is_64;
    params[1].ubuf.size = sizeof(listener->is_64);
    uint8_t *buffer = qcomtee_memory_object_addr(listener->memory);
    uint32_t command = get_word(buffer);
    unsigned denied = files.denied;
    if (calibration_dispatch(&files, listener->id, buffer, qcomtee_memory_object_size(listener->memory)))
        return QCOMTEE_ERROR_INVALID;
    if (files.denied != denied)
        fprintf(stderr, "calibration request denied: listener=%u command=0x%x\n", listener->id, command);
    return QCOMTEE_OK;
}
static void release(struct qcomtee_object *object) { (void)object; }
static struct qcomtee_object_ops operations = { .dispatch = dispatch, .release = release };
static int register_listener(struct qcomtee_object *root, struct qcomtee_object *environment,
                             struct listener *listener, unsigned id)
{
    uint32_t uid = 87;
    struct qcomtee_param open_service[] = {
        { .attr = QCOMTEE_UBUF_INPUT, .ubuf = { &uid, sizeof(uid) } },
        { .attr = QCOMTEE_OBJREF_OUTPUT },
    };
    if (invoke_object(environment, 0, open_service, 2)) return -1;
    listener->registration = open_service[1].object;
    listener->id = id;
    if (qcomtee_memory_object_alloc(id == 10 ? FS_BUFFER_SIZE : GPFS_BUFFER_SIZE, root, &listener->memory)) return -1;
    if (qcomtee_object_cb_init(&listener->object, &operations, root)) return -1;
    /* Retain our local copy; the registration call transfers one copy to QTEE. */
    if (qcomtee_object_refs_inc(&listener->object)) return -1;
    struct qcomtee_param registration[] = {
        { .attr = QCOMTEE_UBUF_INPUT, .ubuf = { &id, sizeof(id) } },
        { .attr = QCOMTEE_OBJREF_INPUT, .object = &listener->object },
        { .attr = QCOMTEE_OBJREF_INPUT, .object = listener->memory },
    };
    if (invoke_object(listener->registration, 0, registration, 3)) return -1;
    printf("registered read-only calibration listener %u\n", id); fflush(stdout);
    return 0;
}
int main(int argc, char **argv)
{
    if (argc != 3 || getuid() != 0) {
        fprintf(stderr, "Usage (root): %s factory-calibration-directory duration-seconds\n", argv[0]); return 2;
    }
    char *end;
    long duration = strtol(argv[2], &end, 10);
    if (*end || duration < 1 || duration > 120) return 2;
    files.directory = open(argv[1], O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (files.directory < 0) { perror("open factory copies"); return 1; }
    for (unsigned i = 0; i < CALIBRATION_HANDLES; i++) files.handles[i] = -1;
    int check = open("/dev/tee0", O_RDWR | O_CLOEXEC);
    struct tee_ioctl_version_data version = {};
    if (check < 0 || ioctl(check, TEE_IOC_VERSION, &version) || version.impl_id != TEE_IMPL_ID_QTEE ||
        !(version.gen_caps & TEE_GEN_CAP_OBJREF)) { fprintf(stderr, "Native QTEE required\n"); return 1; }
    close(check);
    struct qcomtee_object *root = qcomtee_object_root_init("/dev/tee0", tee_call, NULL, NULL);
    if (!root) { perror("create QTEE namespace"); return 1; }
    struct timespec now;
    clock_gettime(CLOCK_REALTIME, &now);
    uint64_t timestamp = (uint64_t)now.tv_sec * 1000 + now.tv_nsec / 1000000;
    uint8_t credential[] = { 0xa2, 1, 0, 6, 0x1b, 0,0,0,0,0,0,0,0 };
    for (unsigned i = 0; i < 8; i++) credential[5+i] = timestamp >> (56 - 8*i);
    struct qcomtee_param registration[] = {
        { .attr = QCOMTEE_UBUF_INPUT, .ubuf = { credential, sizeof(credential) } },
        { .attr = QCOMTEE_OBJREF_OUTPUT },
    };
    if (invoke_object(root, 1, registration, 2)) return 1;
    struct qcomtee_object *environment = registration[1].object;
    struct listener listeners[2] = {};
    if (register_listener(root, environment, &listeners[0], 10) ||
        register_listener(root, environment, &listeners[1], 0x7000)) return 1;
    struct sigaction action = { .sa_handler = stop };
    sigemptyset(&action.sa_mask);
    sigaction(SIGINT, &action, NULL); sigaction(SIGTERM, &action, NULL); sigaction(SIGALRM, &action, NULL);
    remaining = duration;
    struct itimerval timer = { .it_interval = { 1, 0 }, .it_value = { 1, 0 } };
    setitimer(ITIMER_REAL, &timer, NULL);
    puts("CALIBRATION_LISTENERS_READY"); fflush(stdout);
    int status = 0;
    while (!stopping) {
        if (qcomtee_object_process_one(root) && !(errno == EINTR && stopping)) {
            perror("receive QTEE callback"); status = 1; break;
        }
    }
    for (unsigned i = 0; i < 2; i++) {
        qcomtee_object_refs_dec(listeners[i].registration);
    }
    /* Serve deferred releases before dropping local callback and memory refs. */
    remaining = 1; stopping = 0;
    setitimer(ITIMER_REAL, &timer, NULL);
    while (!stopping) {
        if (qcomtee_object_process_one(root) && errno != EINTR) break;
    }
    timer.it_interval.tv_sec = timer.it_value.tv_sec = 0;
    setitimer(ITIMER_REAL, &timer, NULL);
    calibration_close_all(&files);
    for (unsigned i = 0; i < 2; i++) {
        qcomtee_memory_object_release(listeners[i].memory);
        qcomtee_object_refs_dec(&listeners[i].object);
    }
    qcomtee_object_refs_dec(environment);
    qcomtee_object_refs_dec(root);
    close(files.directory);
    printf("calibration-fs finished requests=%u reads=%u denied=%u\n", files.requests, files.reads, files.denied);
    return status;
}
