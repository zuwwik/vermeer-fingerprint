// SPDX-License-Identifier: MIT
#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE
#include <assert.h>
#include <stdarg.h>
#include <sys/stat.h>
#include <sys/types.h>
static int mock_open(const char *, int, ...);
static int mock_fstat(int, struct stat *);
static int mock_close(int);
static int mock_ioctl(int, unsigned long, ...);
static void *mock_mmap(void *, size_t, int, int, int, off_t);
static int mock_munmap(void *, size_t);
#define open mock_open
#define fstat mock_fstat
#define close mock_close
#define ioctl mock_ioctl
#define mmap mock_mmap
#define munmap mock_munmap
#define main probe_main
#include "../src/qtee-wire.c"
#include "../tools/qtee-probe.c"
#undef main
#undef mmap
#undef munmap
#undef ioctl
#undef close
#undef fstat
#undef open
static _Alignas(Elf64_Ehdr) uint8_t image_data[512];
static uint8_t shared_data[4096];
static unsigned closed, mapped, unmapped, allocations, invocations;
static bool fail_allocate;
static int secure_result;
static off_t image_size;
static int mock_open(const char *path, int flags, ...)
{
    assert(!strcmp(path, "image.elf") && (flags & O_NOFOLLOW));
    return 10;
}
static int mock_fstat(int fd, struct stat *st)
{
    assert(fd == 10); memset(st, 0, sizeof(*st));
    st->st_mode = S_IFREG | 0600; st->st_size = image_size;
    return 0;
}
static int mock_close(int fd) { assert(fd == 10 || fd == 11); closed++; return 0; }
static void *mock_mmap(void *addr, size_t size, int prot, int flags, int fd, off_t offset)
{
    assert(!addr && !offset); mapped++;
    if (fd == 10) {
        assert(size == 512 && prot == PROT_READ && flags == MAP_PRIVATE);
        return image_data;
    }
    assert(fd == 11 && size == 4096 && prot == (PROT_READ | PROT_WRITE) && flags == MAP_SHARED);
    memset(shared_data, 0, sizeof(shared_data));
    return shared_data;
}
static int mock_munmap(void *addr, size_t size)
{
    assert((addr == image_data && size == 512) || (addr == shared_data && size == 4096));
    unmapped++; return 0;
}
static int mock_ioctl(int fd, unsigned long request, ...)
{
    va_list ap; va_start(ap, request); void *arg = va_arg(ap, void *); va_end(ap);
    assert(fd == 12);
    if (request == TEE_IOC_SHM_ALLOC) {
        struct tee_ioctl_shm_alloc_data *data = arg;
        assert(data->size == 512 && data->flags == 0); allocations++;
        if (fail_allocate) { errno = ENOMEM; return -1; }
        data->size = 4096; data->id = 7;
        return 11;
    }
    assert(request == TEE_IOC_OBJECT_INVOKE); invocations++;
    struct tee_ioctl_buf_data *buffer = arg;
    struct tee_ioctl_object_invoke_arg *r = (void *)(uintptr_t)buffer->buf_ptr;
    assert(r->id == 6 && r->op == 0 && r->num_params == 3);
    assert(r->params[0].attr == TEE_IOCTL_PARAM_ATTR_TYPE_UBUF_INPUT && r->params[0].b == 9);
    assert(!memcmp((void *)(uintptr_t)r->params[0].a, "gfvermeer", 9));
    assert(r->params[1].attr == TEE_IOCTL_PARAM_ATTR_TYPE_OBJREF_INPUT);
    assert(r->params[1].a == 7 && r->params[1].b == QTEE_OBJREF_FLAG_MEM);
    assert(r->params[2].attr == TEE_IOCTL_PARAM_ATTR_TYPE_OBJREF_OUTPUT);
    assert(!memcmp(image_data, shared_data, sizeof(image_data)));
    r->ret = secure_result; r->params[2].a = 8; r->params[2].b = QTEE_OBJREF_FLAG_TEE;
    return 0;
}
static void reset(void)
{
    closed = mapped = unmapped = allocations = invocations = 0;
    fail_allocate = false; secure_result = 0; image_size = sizeof(image_data);
    memset(image_data, 0, sizeof(image_data));
    Elf64_Ehdr *h = (void *)image_data;
    memcpy(h->e_ident, ELFMAG, SELFMAG);
    h->e_ident[EI_CLASS] = ELFCLASS64; h->e_ident[EI_DATA] = ELFDATA2LSB;
    h->e_machine = EM_AARCH64; h->e_type = ET_DYN; h->e_ehsize = sizeof(*h);
    h->e_phentsize = sizeof(Elf64_Phdr); h->e_phnum = 1; h->e_phoff = sizeof(*h);
    Elf64_Phdr *p = (void *)(image_data + sizeof(*h));
    p->p_type = PT_LOAD; p->p_offset = 256; p->p_filesz = 256;
}
static int load(uint64_t *app)
{
    struct vfp_transport t = { .fd = 12 };
    return vfp_ta_load(&t, 6, "image.elf", app);
}
int main(void)
{
    uint64_t app = UINT64_MAX;
    reset(); assert(load(&app) == 0 && app == 8);
    assert(closed == 2 && mapped == 2 && unmapped == 2 && allocations == 1 && invocations == 1);
    reset(); secure_result = 19; app = UINT64_MAX;
    assert(load(&app) == 19 && app == UINT64_MAX); assert(closed == 2 && mapped == unmapped);
    reset(); fail_allocate = true;
    assert(load(&app) == -1 && errno == ENOMEM); assert(closed == 1 && mapped == unmapped && !invocations);
    reset(); image_data[EI_MAG0] = 0;
    assert(load(&app) == -1 && errno == EINVAL); assert(!allocations && mapped == unmapped);
    reset(); ((Elf64_Ehdr *)(void *)image_data)->e_phoff = UINT64_MAX;
    assert(load(&app) == -1 && !allocations); assert(mapped == unmapped);
    reset(); ((Elf64_Ehdr *)(void *)image_data)->e_phnum = 128;
    assert(load(&app) == -1 && !allocations); assert(mapped == unmapped);
    reset(); ((Elf64_Phdr *)(void *)(image_data + sizeof(Elf64_Ehdr)))->p_offset = UINT64_MAX;
    assert(load(&app) == -1 && !allocations); assert(mapped == unmapped);
    reset(); image_size = (32L << 20) + 1;
    assert(load(&app) == -1 && !mapped && !allocations && closed == 1);
    puts("signed-image bounds, QTEE load UAPI and failure cleanup tests passed");
    return 0;
}
