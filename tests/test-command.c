// SPDX-License-Identifier: MIT
#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <stdarg.h>
#include <sys/types.h>
#include <poll.h>
static int mock_open(const char *, int, ...);
static int mock_close(int);
static int mock_ioctl(int, unsigned long, ...);
static void *mock_mmap(void *, size_t, int, int, int, off_t);
static int mock_munmap(void *, size_t);
static ssize_t mock_write(int, const void *, size_t);
static off_t mock_lseek(int, off_t, int);
static int mock_poll(struct pollfd *, nfds_t, int);
static ssize_t mock_read(int, void *, size_t);
#define open mock_open
#define close mock_close
#define ioctl mock_ioctl
#define mmap mock_mmap
#define munmap mock_munmap
#define write mock_write
#define lseek mock_lseek
#define poll mock_poll
#define read mock_read
#define main probe_main
#include "../src/qtee-wire.c"
#include "../tools/qtee-probe.c"
#undef main
#undef mmap
#undef munmap
#undef ioctl
#undef close
#undef open
#undef write
#undef lseek
#undef poll
#undef read
static uint8_t shared[4096];
static bool android, fail_map, fail_invoke, bad_size, sensor_sequence, sensor_init, algorithm_init;
static int ta_status, envelope_status;
static unsigned closes, unmaps, syncs, invocations;
static bool capture_sequence, interrupt_on_enable;
static bool enroll_frame;
static bool display_configuration;
static bool completing_init;
static bool linux_session;
static bool enrollment_sequence, enrollment_policy, zero_challenge;
static unsigned panel_writes, fail_panel_write, fail_command;
static unsigned cleanup_fail_command;
static int command_failure = 1004;
static unsigned expected_commands[7], expected_count;
static int trigger_result = 1;
static short trigger_events = POLLIN;
static ssize_t trigger_length = 1;
static char trigger_character = 'c';
static int mock_poll(struct pollfd *p, nfds_t count, int timeout)
{
    assert(count == 1 && p->fd == STDIN_FILENO && p->events == POLLIN && timeout == 30000);
    p->revents = trigger_events;
    if (trigger_result < 0) errno = EINTR;
    return trigger_result;
}
static ssize_t mock_read(int fd, void *data, size_t size)
{
    assert(fd == STDIN_FILENO && size == 1);
    *(char *)data = trigger_character;
    if (trigger_length < 0) errno = EIO;
    return trigger_length;
}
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
static off_t mock_lseek(int fd, off_t offset, int whence)
{
    assert(fd == 13 && offset == 0 && whence == SEEK_SET);
    return 0;
}
static ssize_t mock_write(int fd, const void *data, size_t size)
{
    assert(fd == 13 && size == 2);
    assert(!memcmp(data, panel_writes ? "0\n" : "1\n", 2));
    panel_writes++;
    if (panel_writes == fail_panel_write) { errno = EIO; return -1; }
    if (interrupt_on_enable && panel_writes == 1) interrupted = SIGINT;
    return 2;
}
static void check_command(struct vfp_command_envelope *e)
{
    if (linux_session || enrollment_sequence) {
        assert(invocations <= expected_count);
        const unsigned command = expected_commands[invocations - 1];
        uint32_t module, actual, id;
        memcpy(&module, shared + 4, 4); memcpy(&actual, shared + 8, 4);
        assert(module == 1000 && actual == command);
        assert(e->payload_size == (command == 0 ? 288U : command == 1 ? 48U : command == 2 ? 40U : command == 3 ? 108U : command == 9 ? 36U : 28U));
        assert(e->sequence == (command == 0 ? 8U : command == 1 ? 9U : command == 2 ? 11U : command == 3 ? 12U : command == 4 ? 13U : command == 9 ? 15U : 10U));
        if (command == 0 || command == 1 || command == 3 || command == 9) {
            memcpy(&id, shared + 28, 4); assert(id == 0x564d0001);
            if (command == 0) assert(!strcmp((char *)shared + 32, "/vermeer-linux-test/"));
            if (command == 1) for (unsigned i = 32; i < 48; i++) assert(shared[i] == 0);
        }
        if (command == 9) { uint32_t fid; memcpy(&fid, shared + 32, 4); assert(fid == 0x12345678); }
        const uint64_t challenge = UINT64_C(0x1122334455667788);
        if (command == 2 && !zero_challenge) memcpy(shared + 32, &challenge, sizeof(challenge));
        if (command == 3) {
            uint64_t value;
            assert(shared[32] == 0 && shared[33] == 0);
            memcpy(&value, shared + 34, 8); assert(value == challenge);
            memcpy(&value, shared + 42, 8); assert(value == UINT64_C(0x564d000100000001));
            for (unsigned i = 50; i < 108; i++) assert(shared[i] == 0);
        }
        int32_t result = invocations == fail_command ? command_failure : invocations == cleanup_fail_command ? 1004 : 0;
        memcpy(shared + 12, &result, 4);
        return;
    }
    if (completing_init) {
        uint32_t header[2]; memcpy(header, shared + 4, sizeof(header));
        assert(e->payload_size == 28 && e->sequence == 7);
        assert(header[0] == 1000 && header[1] == 13);
        return;
    }
    if (display_configuration) {
        uint32_t value;
        assert(e->payload_size == 512 && e->sequence == 5);
        memcpy(&value, shared + 4, 4); assert(value == 1002);
        memcpy(&value, shared + 8, 4); assert(value == 6);
        memcpy(&value, shared + 32 + 192, 4); assert(value == 1);
        memcpy(&value, shared + 32 + 388, 4); assert(value == 5);
        if (enrollment_policy) { memcpy(&value, shared + 32 + 28, 4); assert(value == 0); }
        assert(!memcmp(shared + 32 + 420, (uint8_t[]){1,1,6,1,7}, 5));
        for (unsigned i = 0; i < 480; i++) {
            if ((i >= 192 && i < 196) || (i >= 388 && i < 392) || (i >= 420 && i < 425)) continue;
            if (enrollment_policy && i >= 28 && i < 32) continue;
            assert(shared[32 + i] == (uint8_t)i);
        }
        return;
    }
    if (capture_sequence) {
        uint32_t module, command, mode, retry;
        assert(invocations <= expected_count);
        memcpy(&module, shared + 4, 4); memcpy(&command, shared + 8, 4);
        assert(module == (command == 1 || command == 2 || command == 4 ? 1001U : 1002U) && command == expected_commands[invocations - 1]);
        assert(e->payload_address == 0 && e->time_ms == 123456);
        assert(e->extra_data == 0 && e->carveout_address == 0 && e->carveout_size == 0);
        assert(e->payload_size == (command == 1 ? 48U : command == 4 ? 188U : command == 2 ? 160U : command == 3 ? 40U : command == 9 ? 32U : 28U));
        assert(e->sequence == (command == 9 ? 8U : command == 14 ? 9U : command == 3 ? 10U : command == 1 || command == 2 ? 11U : command == 4 ? 12U : command == 11 ? 13U : 14U));
        if (command == 2) {
            uint32_t one; memcpy(&one, shared + 36, sizeof(one));
            assert(panel_writes == 2 && shared[88] == 2 && one == 1);
        }
        if (command == 9) assert(shared[28] == 0 && shared[29] == 0);
        if (command == 14) assert(shared[16] == 0);
        if (command == 3) {
            memcpy(&retry, shared + 28, 4); memcpy(&mode, shared + 32, 4);
            assert(mode == (enroll_frame ? 1U : 2U) && retry == 0 && panel_writes == 1);
        }
        if (command == 1) {
            assert(enroll_frame && panel_writes == 2);
            for (unsigned i = 28; i < 48; i++) assert(shared[i] == 0);
            uint32_t fid = 0x12345678; memcpy(shared + 32, &fid, sizeof(fid));
            uint16_t remaining = 14; memcpy(shared + 40, &remaining, sizeof(remaining));
        }
        int32_t result = invocations == fail_command ? command_failure : invocations == cleanup_fail_command ? 1004 : 0;
        memcpy(shared + 12, &result, 4);
        return;
    }
    bool waking = sensor_sequence && invocations == 1;
    bool preparing = sensor_sequence && invocations == 2;
    bool version = algorithm_init && invocations == 2;
    unsigned size = algorithm_init ? (version ? 664 : 180) : sensor_init ? 776 : waking ? 32 : preparing ? 40 : 44;
    unsigned sequence = algorithm_init ? (version ? 1 : 6) : sensor_init ? 4 : sensor_sequence ? invocations : 2;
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
    struct vfp_transport t = { .fd = 9, .android = android };
    vfp_command_header(command, 1002, 1);
    int ret = vfp_ta_command(&t, 7, command, sizeof(command), 2, 123456);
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
    capture_sequence = interrupt_on_enable = display_configuration = enroll_frame = false;
    completing_init = linux_session = false;
    enrollment_sequence = enrollment_policy = zero_challenge = false;
    panel_writes = fail_panel_write = fail_command = expected_count = 0;
    cleanup_fail_command = 0; command_failure = 1004;
    interrupted = 0;
    ta_status = envelope_status = 0; closes = unmaps = syncs = invocations = 0;
}
static void test_capture(void)
{
    const unsigned normal[] = {9, 14, 3, 11, 8};
    struct vfp_transport t = { .fd = 9 };
    reset(false); capture_sequence = true;
    memcpy(expected_commands, normal, sizeof(normal)); expected_count = 5;
    assert(capture_sensor(&t, 7, 123456, 13, false, NULL) == 0);
    assert(invocations == 5 && closes == 5 && unmaps == 5 && panel_writes == 2);
    for (unsigned fail = 1; fail <= 5; fail++) {
        reset(false); capture_sequence = true; fail_command = fail;
        unsigned prefix = fail < 3 ? fail : 3;
        memcpy(expected_commands, normal, prefix * sizeof(unsigned));
        expected_commands[prefix] = 11; expected_commands[prefix + 1] = 8; expected_count = prefix + 2;
        assert(capture_sensor(&t, 7, 123456, 13, false, NULL) == 1);
        assert(invocations == expected_count && closes == expected_count && unmaps == expected_count);
        assert(panel_writes == (fail >= 3 ? 2U : 0U));
    }
    for (unsigned fail = 1; fail <= 2; fail++) {
        reset(false); capture_sequence = true; fail_panel_write = fail;
        memcpy(expected_commands, normal, sizeof(normal)); expected_count = 5;
        if (fail == 1) { expected_commands[2] = 11; expected_commands[3] = 8; expected_count = 4; }
        assert(capture_sensor(&t, 7, 123456, 13, false, NULL) == 1);
        assert(invocations == expected_count && panel_writes == 2);
    }
    reset(false); capture_sequence = interrupt_on_enable = true;
    memcpy(expected_commands, (unsigned[]){9, 14, 11, 8}, 4 * sizeof(unsigned)); expected_count = 4;
    assert(capture_sensor(&t, 7, 123456, 13, false, NULL) == 1);
    assert(invocations == 4 && panel_writes == 2);
    for (unsigned fail = 0; fail <= 2; fail++) {
        reset(false); capture_sequence = true; fail_command = fail ? fail + 3 : 0;
        memcpy(expected_commands, (unsigned[]){9, 14, 3, 2, 4, 11, 8}, 7 * sizeof(unsigned)); expected_count = 7;
        assert(capture_sensor(&t, 7, 123456, 13, true, NULL) == (fail != 0));
        assert(invocations == 7 && panel_writes == 2 && closes == 7 && unmaps == 7);
    }
    for (unsigned fail = 0; fail <= 1; fail++) {
        reset(false); capture_sequence = enroll_frame = true; fail_command = fail ? 4 : 0;
        memcpy(expected_commands, (unsigned[]){9, 14, 3, 1, 4, 11, 8}, 7 * sizeof(unsigned)); expected_count = 7;
        assert(capture_sensor(&t, 7, 123456, 13, ENROLL_IMAGE, NULL) == (int)fail);
        assert(invocations == 7 && panel_writes == 2 && closes == 7 && unmaps == 7);
    }
    reset(false); capture_sequence = enroll_frame = true;
    memcpy(expected_commands, (unsigned[]){9, 14, 3, 1, 4, 11, 8}, 7 * sizeof(unsigned)); expected_count = 7;
    struct frame_result enrolled;
    assert(capture_sensor(&t, 7, 123456, 13, ENROLL_IMAGE, &enrolled) == 0);
    assert(enrolled.remaining == 14 && enrolled.finger_id == 0x12345678 && !enrolled.retryable);
    for (unsigned retry_status = 0; retry_status < 2; retry_status++)
    for (unsigned cleanup = 0; cleanup <= 7; cleanup++) {
        if (cleanup && cleanup < 5) continue;
        reset(false); capture_sequence = enroll_frame = true;
        fail_command = 4; command_failure = retry_status ? 1047 : 1011; cleanup_fail_command = cleanup;
        memcpy(expected_commands, (unsigned[]){9, 14, 3, 1, 4, 11, 8}, 7 * sizeof(unsigned)); expected_count = 7;
        struct frame_result result;
        assert(capture_sensor(&t, 7, 123456, 13, ENROLL_IMAGE, &result) == 1);
        assert(result.retryable == (cleanup == 0));
        assert(invocations == 7 && panel_writes == 2 && closes == 7 && unmaps == 7);
    }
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
    struct vfp_transport t = { .fd = 9 };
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
    assert(initialize_sensor(&t, 7, 123456, NULL) == 0);
    assert(invocations == 1 && closes == 1 && unmaps == 1);
    struct sensor_configuration configuration;
    for (unsigned i = 0; i < sizeof(configuration.data); i++) configuration.data[i] = i;
    for (unsigned policy = 0; policy < 2; policy++) {
        reset(false); display_configuration = true; enrollment_policy = policy;
        assert(configure_sensor(&t, 7, 123456, &configuration, policy) == 0);
        assert(invocations == 1 && closes == 1 && unmaps == 1);
    }
    reset(false); completing_init = true;
    assert(finish_initialization(&t, 7, 123456) == 0);
    assert(invocations == 1 && closes == 1 && unmaps == 1);
    test_capture();
    for (unsigned fail = 0; fail <= 3; fail++) {
        reset(false); linux_session = true; fail_command = fail;
        expected_commands[0] = 0; expected_commands[1] = 1; expected_commands[2] = 8; expected_count = 3;
        if (fail == 1) { expected_commands[1] = 8; expected_count = 2; }
        assert(probe_linux_session(&t, 7, 123456) == (fail != 0));
        assert(invocations == expected_count && closes == expected_count && unmaps == expected_count);
    }
    for (unsigned fail = 0; fail <= 5; fail++) {
        reset(false); enrollment_sequence = true; fail_command = fail;
        memcpy(expected_commands, (unsigned[]){0, 2, 3, 8, 4}, 5 * sizeof(unsigned)); expected_count = 5;
        if (fail == 1) { expected_commands[1] = 8; expected_commands[2] = 4; expected_count = 3; }
        if (fail == 2) { expected_commands[2] = 8; expected_commands[3] = 4; expected_count = 4; }
        assert(probe_linux_enrollment(&t, 7, 123456) == (fail != 0));
        assert(invocations == expected_count && closes == expected_count && unmaps == expected_count);
    }
    reset(false); enrollment_sequence = zero_challenge = true;
    memcpy(expected_commands, (unsigned[]){0, 2, 8, 4}, 4 * sizeof(unsigned)); expected_count = 4;
    assert(probe_linux_enrollment(&t, 7, 123456) == 1);
    assert(invocations == 4 && closes == 4 && unmaps == 4);
    reset(false); linux_session = true;
    assert(save_linux_template(&t, 7, 123456, 0) == 1 && invocations == 0);
    for (unsigned fail = 0; fail <= 1; fail++) {
        reset(false); linux_session = true; fail_command = fail;
        expected_commands[0] = 9; expected_count = 1;
        assert(save_linux_template(&t, 7, 123456, 0x12345678) == (int)fail);
        assert(invocations == 1 && closes == 1 && unmaps == 1);
    }
    assert(await_capture_trigger() == 0);
    trigger_result = 0; assert(await_capture_trigger() == -1 && errno == ETIMEDOUT);
    trigger_result = -1; assert(await_capture_trigger() == -1 && errno == EINTR);
    trigger_result = 1; trigger_events = POLLERR;
    assert(await_capture_trigger() == -1 && errno == EIO);
    trigger_events = POLLHUP; trigger_length = 0;
    assert(await_capture_trigger() == -1 && errno == ECANCELED);
    trigger_length = -1; assert(await_capture_trigger() == -1 && errno == EIO);
    trigger_events = POLLIN; trigger_length = 1; trigger_character = 'x';
    assert(await_capture_trigger() == -1 && errno == EINVAL);
    interrupted = SIGTERM; assert(await_capture_trigger() == -1 && errno == ECANCELED);
    puts("Goodix envelope, memory object zero, Android synchronization and failure cleanup tests passed");
    return 0;
}
