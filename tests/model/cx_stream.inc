// Firebird model transport. Only the test driver's own mailbox is accessible.
#include <sys/socket.h>

static bool cx_stream_copy(int fd, void *p, size_t bytes, bool output) {
    auto b = static_cast<unsigned char *>(p);
    while (bytes) {
        ssize_t n = output ? send(fd, b, bytes, MSG_NOSIGNAL) : recv(fd, b, bytes, 0);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            return false;
        b += n;
        bytes -= size_t(n);
    }
    return true;
}

static bool cx_stream_exchange() {
    const char *value = getenv("PN_CX_STREAM_FD");
    if (!value)
        return false;
    const int fd = atoi(value);
    auto base = static_cast<uint32_t *>(phys_mem_ptr(0x13320000, 32 + 8192));
    if (fd < 3 || !base || base[2] > 4 ||
        !cx_stream_copy(fd, base, 32 + base[2] * 2048, true))
        return false;
    if (base[1] || base[5] == 5) // failed operation or completed shutdown
        return true;
    if (!cx_stream_copy(fd, base, 16, false) || base[3] > 4)
        return false;
    return base[1] != 2 || cx_stream_copy(fd, base + 8, base[3] * 2048, false);
}
