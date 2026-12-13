// Smoke the exported C ABI using throwaway credentials. No request or
// response crosses a log, a file or a process boundary.
#include "libpm.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

static char *call(char *request, const char *expected) {
    char *response = PMCall(request);
    assert(response && strstr(response, expected));
    return response;
}

// Only extract a base64url value from this test's own compact response.
static void value(char *json, const char *prefix, char *dst, size_t capacity) {
    char *p = strstr(json, prefix);
    assert(p);
    p += strlen(prefix);
    size_t n = strspn(p, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_");
    assert(n && n < capacity && p[n] == '"');
    memcpy(dst, p, n);
    dst[n] = '\0';
}

int main(void) {
    PMFree(NULL);
    PMFree(call(NULL, "\"error\""));
    PMFree(call("{", "\"error\""));
    char *init = call("{\"op\":\"init\"}", "\"local\"");
    char root[64], blob[4096], request[8192];
    value(init, "\"root\":\"", root, sizeof root);
    value(init, "\"blob\":\"", blob, sizeof blob);
    PMFree(init);

    const char *format =
        "{\"op\":\"create\",\"root\":\"%s\",\"blob\":\"%s\","
        "\"origin\":\"https://filekey.app\",\"options\":{"
        "\"rp\":{\"id\":\"filekey.app\"},\"user\":{\"name\":\"demo\",\"id\":\"AQID\"},"
        "\"challenge\":\"AQID\",\"pubKeyCredParams\":[{\"type\":\"public-key\",\"alg\":-7}],"
        "\"extensions\":{\"prf\":{}}}}";
    snprintf(request, sizeof request, format, root, blob);
    char *saved = call(request, "\"enabled\":true");
    value(saved, "\"blob\":\"", blob, sizeof blob);
    PMFree(saved);

    snprintf(request, sizeof request, "{\"op\":\"list\",\"root\":\"%s\",\"blob\":\"%s\"}", root, blob);
    PMFree(call(request, "\"userHandle\":\"AQID\""));

    snprintf(request, sizeof request,
        "{\"op\":\"get\",\"root\":\"%s\",\"blob\":\"%s\","
        "\"hash\":\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\","
        "\"origin\":\"https://filekey.app\",\"options\":{\"rpId\":\"filekey.app\","
        "\"challenge\":\"BAUG\",\"extensions\":{\"prf\":{\"eval\":{\"first\":\"YQ\"}}}}}", root, blob);
    char *assertion = call(request, "\"signature\"");
    char prf[64];
    value(assertion, "\"first\":\"", prf, sizeof prf);
    assert(strlen(prf) == 43);
    PMFree(assertion);
    puts("PASS  Native PMCall and PMFree, registration, listing, assertion and PRF");
    return 0;
}
