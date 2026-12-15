/*
 * For GnuTLS-backed FFmpeg 6/7 only. HLS does not copy tls_verify to
 * subsequent opens. Require verification on each individual TLS session,
 * before any application data. No certificate or private material is logged.
 * The runtime-only Ubuntu package supplies the public GnuTLS 3 ABI.
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdlib.h>
#include <unistd.h>
#include <string.h>

typedef struct gnutls_session_int *session;
typedef struct gnutls_certificate_credentials_st *credentials;
extern void gnutls_session_set_verify_cert(session, const char *, unsigned);
extern void gnutls_session_set_ptr(session, void *);
extern void *gnutls_session_get_ptr(session);
extern int gnutls_certificate_set_x509_trust_file(credentials, const char *, int);
extern int gnutls_credentials_get(session, unsigned, void **);
#define CERT_ERROR (-43)

/* The launcher checks both binaries before it passes them any remote input. */
__attribute__((constructor)) static void loaded(void)
{
    /* If the loader ignores this library the process retains only the
     * closed loopback endpoint set by the launcher, even for HTTP input. */
    const char *proxy = getenv("GLOBAL3U_TLS_PROXY");
    if (proxy && (setenv("http_proxy", proxy, 1) ||
                  setenv("https_proxy", proxy, 1)))
        _exit(78);
    static const char marker[] = "global3u-gnutls-policy-ready\n";
    if (write(2, marker, sizeof(marker) - 1) != sizeof(marker) - 1)
        _exit(78);
}

#ifdef __APPLE__
extern int gnutls_server_name_set(session, unsigned, const void *, size_t);
extern int gnutls_handshake(session);
#define REAL(name) name
#else
#define REAL(name) ((__typeof__(&name))dlsym(RTLD_NEXT, #name))
#endif

/* FFmpeg retains the NUL-terminated SNI hostname in its TLSContext until
 * deinit. It uses the separate transport pointer for its socket callbacks. */
#ifdef __APPLE__
static int policy_gnutls_server_name_set(session s, unsigned type, const void *dns, size_t n)
#else
int gnutls_server_name_set(session s, unsigned type, const void *dns, size_t n)
#endif
{
    if (type != 1 || !dns || !n || strlen(dns) != n)
        return CERT_ERROR;
    int (*set_name)(session, unsigned, const void *, size_t) = REAL(gnutls_server_name_set);
    if (!set_name)
        return CERT_ERROR;
    int rc = set_name(s, type, dns, n);
    if (rc == 0)
        gnutls_session_set_ptr(s, (void *)dns);
    return rc;
}

#ifdef __APPLE__
static int policy_gnutls_handshake(session s)
#else
int gnutls_handshake(session s)
#endif
{
    const char *name = gnutls_session_get_ptr(s);
    const char *ca = getenv("SSL_CERT_FILE");
    void *cred = NULL;
    if (!name)
        return CERT_ERROR;
    if (ca && (gnutls_credentials_get(s, 1, &cred) < 0 || !cred ||
               gnutls_certificate_set_x509_trust_file(cred, ca, 1) <= 0))
        return CERT_ERROR;
    gnutls_session_set_verify_cert(s, name, 0);
    int (*handshake)(session) = REAL(gnutls_handshake);
    return handshake ? handshake(s) : CERT_ERROR;
}

#ifdef __APPLE__
__attribute__((used, section("__DATA,__interpose")))
static const struct { const void *policy, *original; } tls_functions[] = {
    {policy_gnutls_server_name_set, gnutls_server_name_set},
    {policy_gnutls_handshake, gnutls_handshake}
};
#endif
