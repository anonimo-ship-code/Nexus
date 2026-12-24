/* SPDX-License-Identifier: CC0-1.0
 * Plataforma Lite: sockets TCP con prefijo de longitud, CSPRNG del
 * sistema i reloj. Sin hilos: una conexion por operacion, timeout 4 s,
 * como RelayClient.call. Windows XP+ (Winsock2 + CryptGenRandom),
 * Linux i686+ i macOS. Nada de TLS: el transporte es TCP plano con
 * cifrado E2E propio, igual k en Android. */
/* Con -std=c11 a secas glibc esconde lo POSIX: sin esto netdb.h no
 * declara struct addrinfo ni getaddrinfo/freeaddrinfo i Ubuntu no
 * compila (Windows pasaba por k Winsock no pide nada). Las macros de
 * caracteristicas van antes de cualquier include, tambien del nuestro.
 * En macOS _POSIX_C_SOURCE esconderia arc4random_buf, asi k se pide
 * tambien lo de Darwin. */
#if !defined(_WIN32)
#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE 1
#if defined(__APPLE__)
#define _DARWIN_C_SOURCE 1
#endif
#endif
#include "nexus_lite/relay.h"

#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <wincrypt.h>
typedef SOCKET nl_socket;
#define NL_BAD_SOCKET INVALID_SOCKET
#else
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/types.h>
#include <unistd.h>
typedef int nl_socket;
#define NL_BAD_SOCKET (-1)
#endif

static int send_all(nl_socket s, const uint8_t *data, size_t len)
{
    while (len > 0) {
#ifdef _WIN32
        int n = send(s, (const char *)data, (int)len, 0);
#else
        ssize_t n = send(s, data, len, 0);
#endif
        if (n <= 0) return -1;
        data += (size_t)n;
        len -= (size_t)n;
    }
    return 0;
}

static int recv_all(nl_socket s, uint8_t *data, size_t len)
{
    while (len > 0) {
#ifdef _WIN32
        int n = recv(s, (char *)data, (int)len, 0);
#else
        ssize_t n = recv(s, data, len, 0);
#endif
        if (n <= 0) return -1;
        data += (size_t)n;
        len -= (size_t)n;
    }
    return 0;
}

int nl_net_call(void *ctx, const nl_relay_addr *addr,
                const uint8_t *request, size_t request_len,
                uint8_t *reply, size_t reply_cap, size_t *reply_len)
{
    struct addrinfo hints;
    struct addrinfo *res = NULL;
    struct addrinfo *ai;
    char port_text[8];
    nl_socket s = NL_BAD_SOCKET;
    uint8_t header[4];
    uint32_t length;
    int rc = -1;

    (void)ctx;
    if (addr == NULL || request == NULL || reply == NULL || reply_len == NULL)
        return -1;
    if (request_len > NL_MAX_BLOB_BYTES + 4096u) return -1;
#ifdef _WIN32
    {
        WSADATA wsa;
        if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) return -1;
    }
#endif
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    {
        /* puerto a texto sin printf de familia para no arrastrar stdio */
        unsigned v = addr->port;
        char digits[8];
        size_t n = 0;
        size_t at = 0;
        while (v > 0) {
            digits[n++] = (char)('0' + (v % 10u));
            v /= 10u;
        }
        while (n > 0) port_text[at++] = digits[--n];
        port_text[at] = '\0';
    }
    if (getaddrinfo(addr->host, port_text, &hints, &res) != 0) goto done;
    for (ai = res; ai != NULL; ai = ai->ai_next) {
        s = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (s == NL_BAD_SOCKET) continue;
#ifdef _WIN32
        {
            DWORD timeout = 4000;
            setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char *)&timeout,
                       sizeof(timeout));
            setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, (const char *)&timeout,
                       sizeof(timeout));
        }
#else
        {
            struct timeval timeout;
            timeout.tv_sec = 4;
            timeout.tv_usec = 0;
            setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
            setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout));
        }
#endif
        if (connect(s, ai->ai_addr, (int)ai->ai_addrlen) == 0) break;
#ifdef _WIN32
        closesocket(s);
#else
        close(s);
#endif
        s = NL_BAD_SOCKET;
    }
    if (s == NL_BAD_SOCKET) goto done;

    header[0] = (uint8_t)(request_len >> 24);
    header[1] = (uint8_t)(request_len >> 16);
    header[2] = (uint8_t)(request_len >> 8);
    header[3] = (uint8_t)request_len;
    if (send_all(s, header, 4) != 0) goto done;
    if (send_all(s, request, request_len) != 0) goto done;
    if (recv_all(s, header, 4) != 0) goto done;
    length = ((uint32_t)header[0] << 24) | ((uint32_t)header[1] << 16) |
             ((uint32_t)header[2] << 8) | (uint32_t)header[3];
    if (length > reply_cap || length > NL_MAX_REPLY_BYTES) goto done;
    if (length > 0 && recv_all(s, reply, length) != 0) goto done;
    *reply_len = length;
    rc = 0;
done:
    if (s != NL_BAD_SOCKET) {
#ifdef _WIN32
        closesocket(s);
#else
        close(s);
#endif
    }
    if (res != NULL) freeaddrinfo(res);
#ifdef _WIN32
    WSACleanup();
#endif
    return rc;
}

int nl_random_bytes(uint8_t *out, size_t len)
{
    if (out == NULL && len > 0) return -1;
#ifdef _WIN32
    HCRYPTPROV prov;
    if (!CryptAcquireContextA(&prov, NULL, NULL, PROV_RSA_FULL,
                              CRYPT_VERIFYCONTEXT | CRYPT_SILENT))
        return -1;
    if (!CryptGenRandom(prov, (DWORD)len, out)) {
        CryptReleaseContext(prov, 0);
        return -1;
    }
    CryptReleaseContext(prov, 0);
    return 0;
#elif defined(__APPLE__)
    arc4random_buf(out, len);
    return 0;
#else
    int fd = open("/dev/urandom", O_RDONLY);
    size_t done = 0;
    if (fd < 0) return -1;
    while (done < len) {
        ssize_t n = read(fd, out + done, len - done);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) {
            close(fd);
            return -1;
        }
        done += (size_t)n;
    }
    close(fd);
    return 0;
#endif
}

int64_t nl_now_millis(void)
{
#ifdef _WIN32
    FILETIME ft;
    uint64_t ticks;
    GetSystemTimeAsFileTime(&ft);
    ticks = ((uint64_t)ft.dwHighDateTime << 32) | ft.dwLowDateTime;
    /* FILETIME: intervalos de 100 ns desde 1601. */
    return (int64_t)(ticks / 10000u) - 11644473600000LL;
#else
    struct timeval tv;
    gettimeofday(&tv, NULL);
    return (int64_t)tv.tv_sec * 1000 + tv.tv_usec / 1000;
#endif
}
