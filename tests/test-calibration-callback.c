// SPDX-License-Identifier: MIT
#define qcomtee_memory_object_addr mock_memory_addr
#define qcomtee_memory_object_size mock_memory_size
#define main calibration_service_main
#include "../tools/calibration-service.c"
#undef main
#undef qcomtee_memory_object_addr
#undef qcomtee_memory_object_size
#include <assert.h>
static uint8_t shared[FS_BUFFER_SIZE];
void *mock_memory_addr(struct qcomtee_object *object) { assert(object == (void *)1); return shared; }
size_t mock_memory_size(struct qcomtee_object *object) { assert(object == (void *)1); return sizeof(shared); }
int main(void)
{
    struct listener listener = { .id = 10, .memory = (void *)1 };
    struct qcomtee_param params[6] = {
        { .attr = QCOMTEE_UBUF_OUTPUT, .ubuf = { NULL, 16 } },
        { .attr = QCOMTEE_UBUF_OUTPUT, .ubuf = { NULL, 4 } },
    };
    for (unsigned i = 2; i < 6; i++) { params[i].attr = QCOMTEE_OBJREF_OUTPUT; params[i].object = (void *)1; }
    files.last_error = EROFS;
    put_word(shared, 0x21c);
    assert(dispatch(&listener.object, 0, params, 6) == QCOMTEE_OK);
    assert(params[0].ubuf.addr && params[0].ubuf.size == 0);
    assert(params[1].ubuf.addr == &listener.is_64 && params[1].ubuf.size == 4);
    assert(get_word(params[1].ubuf.addr) == 1 && get_word(shared + 4) == EROFS);
    for (unsigned i = 2; i < 6; i++) assert(params[i].object == QCOMTEE_OBJECT_NULL);
    assert(dispatch(&listener.object, 1, NULL, 0) == QCOMTEE_OK);
    assert(dispatch(&listener.object, 1, params, 6) == QCOMTEE_ERROR_INVALID);
    params[1].ubuf.size = 3;
    assert(dispatch(&listener.object, 0, params, 6) == QCOMTEE_ERROR_INVALID);
    puts("callback output storage, ABI validation and empty object results passed");
}
