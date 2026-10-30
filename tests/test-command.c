// SPDX-License-Identifier: MIT
#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <stdarg.h>
#include <sys/types.h>
static int mock_open(const char *, int, ...);
static int mock_close(int);
static int mock_ioctl(int, unsigned long, ...);
static void *mock_mmap(void *, size_t, int, int, int, off_t);
static int mock_munmap(void *, size_t);
#define open mock_open
#define close mock_close
#define ioctl mock_ioctl
#define mmap mock_mmap
#define munmap mock_munmap
#define main probe_main
#include "../tools/qtee-probe.c"
#undef main
#undef mmap
#undef munmap
#undef ioctl
#undef close
#undef open
static uint8_t shared[4096];
static bool android, fail_map, fail_invoke, bad_size, sensor_sequence, sensor_init, algorithm_init;
static int ta_status, envelope_status;
static unsigned closes, unmaps, syncs, invocations;
static int mock_open(const char *path, int flags, ...)
{
    assert(android && !strcmp(path, "/dev/dma_heap/qcom,qseecom"));
    assert(flags & O_CLOEXEC); return 11;
}
static int mock_close(int fd) { assert(fd == 11 || fd == 12); closes++; return 0; }
static void *mock_mmap(void *p, size_t size, int prot, int flags, int fd, off_t offset)
{
    assert(!p && size == sizeof(shared) && !offset && fd == 12);
    assert(prot == (PROT_READ | PROT_WRITE) && flags == MAP_SHARED);
    if (fail_map) { errno = ENOMEM; return MAP_FAILED; }
    return shared;
}
static int mock_munmap(void *p, size_t size)
{
    assert(p == shared && size == sizeof(shared)); unmaps++; return 0;
}
static void check_command(struct command_envelope *e)
{
    bool waking = sensor_sequence && invocations == 1;
    bool preparing = sensor_sequence && invocations == 2;
    bool version = algorithm_init && invocations == 2;
    unsigned size = algorithm_init ? (version ? 664 : 180) : sensor_init ? 776 : waking ? 32 : preparing ? 40 : 44;
    unsigned sequence = algorithm_init ? (version ? 1 : 5) : sensor_init ? 4 : sensor_sequence ? invocations : 2;
    assert(e->payload_address == 0 && e->payload_size == size);
    assert(e->sequence == sequence && e->time_ms == 123456);
    assert(e->extra_data == 0 && e->carveout_address == 0 && e->carveout_size == 0);
    uint32_t module, cmd;
    memcpy(&module, shared + 4, 4); memcpy(&cmd, shared + 8, 4);
    assert(module == (algorithm_init ? (version ? 1003U : 1001U) : 1002U));
    assert(cmd == (algorithm_init ? (version ? 7U : 0U) : sensor_init ? 2U : waking ? 9U : preparing ? 0U : 1U));
    if (algorithm_init && !version) { uint32_t sensors; memcpy(&sensors, shared + 36, 4); assert(sensors == 1); }
    if (sensor_init) assert(shared[772] == 0);
    if (waking) assert(shared[29] == 0xff && shared[30] == 0);
    if (preparing) { uint64_t seconds; memcpy(&seconds, shared + 32, 8); assert(seconds == 123); }
    memcpy(shared + 12, &ta_status, 4);
    uint32_t result = 0x1234; memcpy(shared + 28, &result, 4);
    e->status = envelope_status;
}
static int mock_ioctl(int fd, unsigned long request, ...)
{
    va_list ap; va_start(ap, request); void *arg = va_arg(ap, void *); va_end(ap);
    if (request == TEE_IOC_SHM_ALLOC) {
        struct tee_ioctl_shm_alloc_data *a = arg;
        assert(!android && fd == 9 && a->size == sizeof(shared)); a->id = 0; return 12;
    }
    if (request == DMA_HEAP_IOCTL_ALLOC) {
        struct dma_heap_allocation_data *a = arg;
        assert(android && fd == 11 && a->len == sizeof(shared)); a->fd = 12; return 0;
    }
    if (request == DMA_BUF_IOCTL_SYNC) {
        struct dma_buf_sync *s = arg; assert(android && fd == 12);
        assert(s->flags == (DMA_BUF_SYNC_RW | (syncs % 2 ? DMA_BUF_SYNC_END : DMA_BUF_SYNC_START)));
        syncs++; return 0;
    }
    invocations++;
    if (fail_invoke) { errno = EIO; return -1; }
    if (android) {
        assert(request == SMCINVOKE_INVOKE && fd == 7);
        struct smcinvoke_request *r = arg;
        union smcinvoke_arg *p = (void *)(uintptr_t)r->args;
        assert(r->op == 0 && r->counts == 0x424 && r->argsize == 16);
        assert(p[6].object.fd == 12 && p[7].object.fd == -1);
        assert(p[2].buffer.size == 16 && p[3].buffer.size == 4);
        check_command((void *)(uintptr_t)p[0].buffer.address);
        if (bad_size) p[4].buffer.size = 0;
    } else {
        assert(request == TEE_IOC_OBJECT_INVOKE && fd == 9);
        struct tee_ioctl_buf_data *b = arg;
        struct tee_ioctl_object_invoke_arg *r = (void *)(uintptr_t)b->buf_ptr;
        assert(r->id == 7 && r->op == 0 && r->num_params == 10);
        assert(r->params[6].a == 0 && r->params[6].b == QTEE_OBJREF_FLAG_MEM);
        for (unsigned i = 7; i < 10; i++) assert(r->params[i].a == UINT64_MAX);
        check_command((void *)(uintptr_t)r->params[0].a);
        if (bad_size) r->params[4].b = 0;
    }
    return 0;
}
static int run(void)
{
    uint8_t command[44] = {};
    struct transport t = { .fd = 9, .android = android };
    command_header(command, 1002, 1);
    int ret = goodix_command(&t, 7, command, sizeof(command), 2, 123456);
    if (!ret) { uint32_t value; memcpy(&value, command + 28, 4); assert(value == 0x1234); }
    assert(closes == (android ? 2U : 1U));
    assert(unmaps == (fail_map ? 0U : 1U));
    assert(invocations == (fail_map ? 0U : 1U));
    return ret;
}
static void reset(bool use_android)
{
    android = use_android; fail_map = fail_invoke = bad_size = sensor_sequence = false;
    sensor_init = algorithm_init = false;
    ta_status = envelope_status = 0; closes = unmaps = syncs = invocations = 0;
}
int main(void)
{
    for (unsigned i = 0; i < 2; i++) {
        reset(i); assert(run() == 0); assert(syncs == (i ? 4U : 0U));
        reset(i); ta_status = 1006; assert(run() == 1006);
        reset(i); envelope_status = 19; assert(run() == 19);
        reset(i); bad_size = true; assert(run() == -1 && errno == EPROTO);
        reset(i); fail_map = true; assert(run() == -1 && errno == ENOMEM);
        reset(i); fail_invoke = true; assert(run() == -1 && errno == EIO);
    }
    struct transport t = { .fd = 9 };
    reset(false); sensor_sequence = true;
    assert(probe_sensor(&t, 7, 123456) == 0);
    assert(invocations == 3 && closes == 3 && unmaps == 3);
    reset(false); sensor_sequence = true; ta_status = 1006;
    assert(probe_sensor(&t, 7, 123456) == 1);
    assert(invocations == 1 && closes == 1 && unmaps == 1);
    reset(false); algorithm_init = true;
    assert(initialize_algorithm(&t, 7, 123456) == 0);
    assert(invocations == 2 && closes == 2 && unmaps == 2);
    reset(false); sensor_init = true;
    assert(initialize_sensor(&t, 7, 123456) == 0);
    assert(invocations == 1 && closes == 1 && unmaps == 1);
    puts("Goodix envelope, memory object zero, Android synchronization and failure cleanup tests passed");
    return 0;
}
