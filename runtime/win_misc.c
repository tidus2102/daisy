/* advapi32 (registry), ws2_32/wsock32 (sockets), user32/shell32/dbghelp/psapi pieces the server needs. */
#include "pe2.h"
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <strings.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <dirent.h>
#include <unistd.h>

/* ---------------- registry: flat store "KEY\tNAME\tTYPE\tDATA" persisted in $PE2_ROOT/registry.txt ---------------- */
typedef struct { char *key, *name; uint32_t type, len; uint8_t *data; } regval;
static regval g_rv[4096]; static uint32_t g_nrv; static char *g_keys[4096]; static uint32_t g_nkeys;
static pthread_mutex_t g_rl = PTHREAD_MUTEX_INITIALIZER; static int g_rloaded;
static char *lower_dup(const char *s) { char *d = strdup(s); for (char *p = d; *p; p++) if (*p >= 'A' && *p <= 'Z') *p += 32; return d; }
static void key_add(const char *k) { for (uint32_t i = 0; i < g_nkeys; i++) if (!strcmp(g_keys[i], k)) return; if (g_nkeys < 4096) g_keys[g_nkeys++] = strdup(k); }
/* ---- .reg files: a game that ships its settings as a .reg file (Mega Man X4's KHAN.reg: screen mode and the key
   bindings) has its installer import it on Windows. Without it the game read no key bindings, so no key did anything. */
static void reg_put(const char *key, const char *name, uint32_t type, const uint8_t *data, uint32_t len) {
    char *lk = lower_dup(key), *ln = lower_dup(name);
    for (char *q = lk; (q = strchr(q, '\\')); q++) { *q = 0; key_add(lk); *q = '\\'; }
    key_add(lk);
    regval *v = 0;
    for (uint32_t i = 0; i < g_nrv; i++) if (!strcmp(g_rv[i].key, lk) && !strcmp(g_rv[i].name, ln)) { v = &g_rv[i]; free(v->key); free(v->name); free(v->data); break; }
    if (!v) { if (g_nrv >= 4096) { free(lk); free(ln); return; } v = &g_rv[g_nrv++]; }
    v->key = lk; v->name = ln; v->type = type; v->len = len; v->data = malloc(len + 1); memcpy(v->data, data, len); v->data[len] = 0;
}
/* the file as UTF-8 text: UTF-16LE (REGEDIT5, with its byte order mark) or ANSI (REGEDIT4) */
static char *reg_text(const char *path) {
    FILE *f = fopen(path, "rb"); if (!f) return 0;
    fseek(f, 0, SEEK_END); long n = ftell(f); fseek(f, 0, SEEK_SET);
    if (n <= 0 || n > (1 << 22)) { fclose(f); return 0; }
    uint8_t *b = malloc((size_t)n + 2); size_t got = fread(b, 1, (size_t)n, f); fclose(f); b[got] = b[got + 1] = 0;
    char *t = malloc(got * 2 + 1), *o = t;
    if (got >= 2 && b[0] == 0xff && b[1] == 0xfe) {
        for (size_t i = 2; i + 1 < got; i += 2) { uint32_t c = b[i] | b[i + 1] << 8;   /* .reg files hold Latin text */
            if (c < 0x80) *o++ = (char)c; else if (c < 0x800) { *o++ = (char)(0xc0 | c >> 6); *o++ = (char)(0x80 | (c & 63)); } else *o++ = '?'; }
    } else { memcpy(t, b, got); o = t + got; }
    *o = 0; free(b); return t;
}
static const char *reg_root(const char *k, size_t *skip) {
    static const struct { const char *in, *out; } m[] = {{"HKEY_CURRENT_USER", "hkey_current_user"}, {"HKCU", "hkey_current_user"},
        {"HKEY_LOCAL_MACHINE", "hkey_local_machine"}, {"HKLM", "hkey_local_machine"}, {"HKEY_CLASSES_ROOT", "hkey_classes_root"},
        {"HKCR", "hkey_classes_root"}, {"HKEY_USERS", "hkey_users"}, {"HKU", "hkey_users"}};
    for (size_t i = 0; i < sizeof m / sizeof *m; i++) { size_t l = strlen(m[i].in);
        if (!strncasecmp(k, m[i].in, l) && (k[l] == '\\' || !k[l])) { *skip = l; return m[i].out; } }
    return 0;
}
static int hexv(int c) { return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1; }
static int reg_import(const char *path) {
    char *t = reg_text(path); if (!t) return 0;
    if (strncmp(t, "REGEDIT4", 8) && strncmp(t, "Windows Registry Editor", 23)) { free(t); return 0; }
    /* lines joined where one ends in a backslash outside a string (hex data runs on over several lines) */
    char key[1024] = ""; int nv = 0; char *line = t;
    size_t cap = 1 << 16; char *buf = malloc(cap); uint8_t *bin = malloc(cap);
    while (*line) {
        size_t bl = 0; char *e;
        for (;;) {
            e = line + strcspn(line, "\r\n"); size_t l = (size_t)(e - line);
            while (l && (line[l - 1] == ' ' || line[l - 1] == '\t')) l--;
            int cont = l && line[l - 1] == '\\';   /* only hex data runs on: strings end in a quote, keys in ] */
            if (bl + l + 1 > cap) break;
            memcpy(buf + bl, line, cont ? l - 1 : l); bl += cont ? l - 1 : l;
            line = e; while (*line == '\r' || *line == '\n') line++;
            if (!cont || !*line) break;
            while (*line == ' ' || *line == '\t') line++;
        }
        buf[bl] = 0; char *s = buf; while (*s == ' ' || *s == '\t') s++;
        if (*s == '[') {
            char *c = strrchr(s, ']'); if (c) *c = 0;
            size_t sk = 0; const char *r = s[1] == '-' ? 0 : reg_root(s + 1, &sk);   /* [-KEY] deletes: nothing to import */
            if (r) snprintf(key, sizeof key, "%s%s", r, s + 1 + sk); else key[0] = 0;
            if (key[0]) { char *lk = lower_dup(key); for (char *q = lk; (q = strchr(q, '\\')); q++) { *q = 0; key_add(lk); *q = '\\'; } key_add(lk); free(lk); }
            continue;
        }
        if (!key[0] || (*s != '"' && *s != '@')) continue;
        char name[512] = ""; size_t ni = 0;
        if (*s == '@') s++;
        else { s++; while (*s && *s != '"' && ni < sizeof name - 1) { if (*s == '\\' && s[1]) s++; name[ni++] = *s++; } name[ni] = 0; if (*s == '"') s++; }
        while (*s == ' ') s++; if (*s != '=') continue; s++; while (*s == ' ') s++;
        if (*s == '"') {                                  /* REG_SZ */
            s++; size_t n = 0; while (*s && *s != '"' && n < cap - 1) { if (*s == '\\' && s[1]) s++; bin[n++] = (uint8_t)*s++; }
            bin[n++] = 0; reg_put(key, name, 1, bin, (uint32_t)n); nv++;
        } else if (!strncasecmp(s, "dword:", 6)) {
            uint32_t x = (uint32_t)strtoul(s + 6, 0, 16); reg_put(key, name, 4, (uint8_t *)&x, 4); nv++;
        } else if (!strncasecmp(s, "hex", 3)) {
            uint32_t type = 3; s += 3;
            if (*s == '(') { type = (uint32_t)strtoul(s + 1, &s, 16); if (*s == ')') s++; }
            if (*s != ':') continue; s++;
            size_t n = 0;
            while (*s && n < cap) { while (*s == ',' || *s == ' ' || *s == '\t') s++; int h = hexv(s[0]), l = hexv(s[1]); if (h < 0 || l < 0) break; bin[n++] = (uint8_t)(h << 4 | l); s += 2; }
            if (type == 2 || type == 7) {                 /* UTF-16 strings in the file; the store keeps them as 8-bit text */
                size_t m = 0; for (size_t i = 0; i + 1 < n; i += 2) bin[m++] = bin[i + 1] ? '?' : bin[i];
                if (!m || bin[m - 1]) bin[m++] = 0;
                n = m;
            }
            if (type == 1 || type == 2 || type == 3 || type == 4 || type == 7 || type == 11) { reg_put(key, name, type, bin, (uint32_t)n); nv++; }
        }
    }
    free(buf); free(bin); free(t);
    return nv;
}
static void reg_save(void);
/* the first run (no registry.txt yet): every .reg file at the top of the program's folder, in name order */
static void reg_seed(void) {
    char d[1100]; snprintf(d, sizeof d, "%s/data", pe2_root);
    DIR *dir = opendir(d); if (!dir) return;
    char *names[64]; int nn = 0; struct dirent *de;
    while ((de = readdir(dir)) && nn < 64) { size_t l = strlen(de->d_name); if (l > 4 && !strcasecmp(de->d_name + l - 4, ".reg")) names[nn++] = strdup(de->d_name); }
    closedir(dir);
    for (int i = 0; i < nn; i++) for (int j = i + 1; j < nn; j++) if (strcasecmp(names[j], names[i]) < 0) { char *x = names[i]; names[i] = names[j]; names[j] = x; }
    int any = 0;
    for (int i = 0; i < nn; i++) {
        char p[1400]; snprintf(p, sizeof p, "%s/%s", d, names[i]);
        int n = reg_import(p); if (n) { any = 1; fprintf(stderr, "pe2: registry: imported %d values from %s\n", n, names[i]); }
        free(names[i]);
    }
    if (any) reg_save();
}
static void reg_load(void) {
    if (g_rloaded) return; g_rloaded = 1;
    char p[1024]; snprintf(p, sizeof p, "%s/registry.txt", pe2_root);
    FILE *f = fopen(p, "r"); if (!f) { reg_seed(); return; }
    char line[4096];
    while (fgets(line, sizeof line, f)) {
        char *k = strtok(line, "\t\n"), *n = strtok(0, "\t\n"), *t = strtok(0, "\t\n"), *d = strtok(0, "\n");
        if (!k) continue;
        char *lk = lower_dup(k); key_add(lk);
        if (!n || !t) { free(lk); continue; }
        /* every parent key exists too */
        for (char *q = lk; (q = strchr(q, '\\')); q++) { *q = 0; key_add(lk); *q = '\\'; }
        regval *v = &g_rv[g_nrv++]; v->key = lk; v->name = lower_dup(strcmp(n, "@") ? n : ""); v->type = atoi(t);
        if (!d) d = "";
        if (v->type == 4) { uint32_t x = strtoul(d, 0, 0); v->data = malloc(4); memcpy(v->data, &x, 4); v->len = 4; }
        else if (v->type == 3 || v->type == 7 || v->type == 11) {   /* binary, multi-string, 64-bit: hex bytes */
            size_t n = strlen(d) / 2; v->data = malloc(n + 1); v->len = (uint32_t)n;
            for (size_t i = 0; i < n; i++) { unsigned x = 0; sscanf(d + 2 * i, "%2x", &x); v->data[i] = (uint8_t)x; } v->data[n] = 0; }
        else { v->len = strlen(d) + 1; v->data = (uint8_t *)strdup(d); }
    }
    fclose(f);
}
static void reg_save(void) {
    char p[1024], t[1040]; snprintf(p, sizeof p, "%s/registry.txt", pe2_root); snprintf(t, sizeof t, "%s.tmp", p);
    FILE *f = fopen(t, "w"); if (!f) return;
    for (uint32_t i = 0; i < g_nkeys; i++) fprintf(f, "%s\n", g_keys[i]);
    for (uint32_t i = 0; i < g_nrv; i++) {
        regval *v = &g_rv[i];
        if (v->type == 4) fprintf(f, "%s\t%s\t4\t%u\n", v->key, *v->name ? v->name : "@", *(uint32_t *)v->data);
        else if (v->type == 1 || v->type == 2) fprintf(f, "%s\t%s\t%u\t%.*s\n", v->key, *v->name ? v->name : "@", v->type, (int)(v->len ? v->len - 1 : 0), v->data);
        else if (v->type == 3 || v->type == 7 || v->type == 11) { fprintf(f, "%s\t%s\t%u\t", v->key, *v->name ? v->name : "@", v->type); for (uint32_t k = 0; k < v->len; k++) fprintf(f, "%02x", v->data[k]); fputc('\n', f); }
    }
    fclose(f); rename(t, p);
}
static const char *root_name(uint32_t h) {
    switch (h) { case 0x80000000: return "hkey_classes_root"; case 0x80000001: return "hkey_current_user";
                 case 0x80000002: return "hkey_local_machine"; case 0x80000003: return "hkey_users"; default: return 0; }
}
static char *key_path(uint32_t h, const char *sub) {
    const char *base = root_name(h); if (!base) base = h_get(h, H_MAPPING);
    if (!base) return 0;
    char *r = malloc(strlen(base) + (sub ? strlen(sub) : 0) + 2);
    if (sub && *sub) sprintf(r, "%s\\%s", base, sub); else strcpy(r, base);
    char *l = lower_dup(r); free(r);
    size_t n = strlen(l); while (n && l[n - 1] == '\\') l[--n] = 0;
    return l;
}
/* The values Steam sets on Windows, given by the Steam bridge (steam32.c) when the game has one; weak: answer none */
__attribute__((weak)) int pe2_steam_regkey(const char *k) { return 0; }
__attribute__((weak)) int pe2_steam_regval(int key, const char *name, uint32_t *type, uint8_t *buf, uint32_t *len) { return 2; }
/* A key exists when it was created or imported, when a key below it was (its parents exist with it), and always for
   the roots' Software keys, which every Windows has: MFC's CWinApp opens HKEY_CURRENT_USER\Software before it creates
   the program's own key under it, and with that refused, Max Payne kept no settings and offered no game level. */
static int key_exists(const char *k) {
    static const char *always[] = {"hkey_current_user\\software", "hkey_local_machine\\software", "hkey_classes_root",
                                   "hkey_current_user", "hkey_local_machine", "hkey_users"};
    for (size_t i = 0; i < sizeof always / sizeof *always; i++) if (!strcmp(always[i], k)) return 1;
    size_t n = strlen(k);
    for (uint32_t i = 0; i < g_nkeys; i++) if (!strncmp(g_keys[i], k, n) && (!g_keys[i][n] || g_keys[i][n] == '\\')) return 1;
    return pe2_steam_regkey(k) != 0;
}
NATIVE(advapi32, RegOpenKeyExA, 5) {
    pthread_mutex_lock(&g_rl); reg_load();
    char *k = key_path(a[0], P(a[1])); int ok = k && key_exists(k);
    pthread_mutex_unlock(&g_rl);
    if (getenv("PE2_TRACE")) fprintf(stderr, "pe2: RegOpenKey %s -> %s\n", k ? k : "?", ok ? "ok" : "missing");
    if (!ok) { free(k); return 2; }
    *(uint32_t *)P(a[4]) = h_new(H_MAPPING, k); return 0;
}
NATIVE(advapi32, RegOpenKeyA, 3) { uint32_t b[5] = {a[0], a[1], 0, 0, a[2]}; return n_advapi32_RegOpenKeyExA(b); }
NATIVE(advapi32, RegCreateKeyExA, 9) {
    pthread_mutex_lock(&g_rl); reg_load();
    char *k = key_path(a[0], P(a[1])); if (!k) { pthread_mutex_unlock(&g_rl); return 6; }
    int existed = key_exists(k);
    for (char *q = k; (q = strchr(q, '\\')); q++) { *q = 0; key_add(k); *q = '\\'; }
    key_add(k); reg_save();
    pthread_mutex_unlock(&g_rl);
    *(uint32_t *)P(a[7]) = h_new(H_MAPPING, k); if (a[8]) *(uint32_t *)P(a[8]) = existed ? 2 : 1;
    return 0;
}
NATIVE(advapi32, RegCloseKey, 1) { if (!root_name(a[0])) { free(h_get(a[0], H_MAPPING)); h_close(a[0]); } return 0; }
static regval *val_find(const char *k, const char *name) {
    char *n = lower_dup(name ? name : "");
    for (uint32_t i = 0; i < g_nrv; i++) if (!strcmp(g_rv[i].key, k) && !strcmp(g_rv[i].name, n)) { free(n); return &g_rv[i]; }
    int sk = pe2_steam_regkey(k);
    if (sk) {   /* callers hold g_rl, so one slot is enough */
        static regval sv; static uint8_t sd[600]; uint32_t ty = 0, len = sizeof sd - 1;
        if (!pe2_steam_regval(sk, n, &ty, sd, &len)) { free(n); sv.type = ty; sv.len = len; sd[len] = 0; sv.data = (void *)sd; return &sv; }
    }
    free(n); return 0;
}
NATIVE(advapi32, RegQueryValueExA, 6) {
    pthread_mutex_lock(&g_rl); reg_load();
    char *k = key_path(a[0], 0); regval *v = k ? val_find(k, P(a[1])) : 0;
    if (getenv("PE2_TRACE")) fprintf(stderr, "pe2: RegQueryValue %s\\%s -> %s\n", k ? k : "?", a[1] ? (char *)P(a[1]) : "@", v ? "ok" : "missing");
    free(k);
    if (!v) { pthread_mutex_unlock(&g_rl); return 2; }
    if (a[3]) *(uint32_t *)P(a[3]) = v->type;
    uint32_t ret = 0;
    if (a[5]) {
        uint32_t cap = *(uint32_t *)P(a[5]);
        if (a[4] && cap < v->len) ret = 234; else if (a[4]) memcpy(P(a[4]), v->data, v->len);
        *(uint32_t *)P(a[5]) = v->len;
    }
    pthread_mutex_unlock(&g_rl); return ret;
}
NATIVE(advapi32, RegSetValueExA, 6) {
    pthread_mutex_lock(&g_rl); reg_load();
    char *k = key_path(a[0], 0); if (!k) { pthread_mutex_unlock(&g_rl); return 6; }
    regval *v = val_find(k, P(a[1]));
    if (!v && g_nrv < 4096) { v = &g_rv[g_nrv++]; v->key = k; v->name = lower_dup(a[1] ? (char *)P(a[1]) : ""); } else free(k);
    if (v) { free(v->data); v->type = a[3]; v->len = a[5]; v->data = malloc(a[5] + 1); memcpy(v->data, P(a[4]), a[5]); v->data[a[5]] = 0; reg_save(); }
    pthread_mutex_unlock(&g_rl); return 0;
}
/* RegSetValueA(key, subkey, REG_SZ, data, len): the default value of the subkey, which is made if missing */
NATIVE(advapi32, RegSetValueA, 5) {
    uint32_t *hk = lo_alloc(4, 1), h = a[0], r = 0;
    if (a[1] && *(char *)P(a[1])) { uint32_t b[9] = {a[0], a[1], 0, 0, 0, 0xf003f, 0, A32(hk), 0}; r = (uint32_t)n_advapi32_RegCreateKeyExA(b); h = *hk; }
    if (!r) { const char *d = a[3] ? (const char *)P(a[3]) : ""; char *e = lo_strdup(""); uint32_t b[6] = {h, A32(e), 0, 1, a[3], (uint32_t)strlen(d) + 1}; r = (uint32_t)n_advapi32_RegSetValueExA(b); lo_free(e); }
    if (h != a[0]) { uint32_t b[1] = {h}; n_advapi32_RegCloseKey(b); }
    lo_free(hk); return r;
}
static uint32_t val_delete(uint32_t h, const char *name) {
    pthread_mutex_lock(&g_rl); reg_load();
    char *k = key_path(h, 0); regval *v = k ? val_find(k, name) : 0; free(k);
    if (!v) { pthread_mutex_unlock(&g_rl); return 2; }
    free(v->key); free(v->name); free(v->data); *v = g_rv[--g_nrv]; reg_save();
    pthread_mutex_unlock(&g_rl); return 0;
}
NATIVE(advapi32, RegDeleteValueA, 2) { return val_delete(a[0], P(a[1])); }
NATIVE(advapi32, RegEnumKeyExA, 8) { return 259; }
NATIVE(advapi32, RegEnumValueA, 8) { return 259; }
/* The W functions keep strings as UTF-8 in the same store, so the A and W views agree. */
static char *wlow(uint32_t w) { if (!w) return 0; char *u = w2u(P(w)); char *l = lo_strdup(u); free(u); return l; }
NATIVE(advapi32, RegOpenKeyExW, 5) { char *s = wlow(a[1]); uint32_t b[5] = {a[0], A32(s), a[2], a[3], a[4]}; uint32_t r = (uint32_t)n_advapi32_RegOpenKeyExA(b); if (s) lo_free(s); return r; }
NATIVE(advapi32, RegOpenKeyW, 3) { char *s = wlow(a[1]); uint32_t b[5] = {a[0], A32(s), 0, 0, a[2]}; uint32_t r = (uint32_t)n_advapi32_RegOpenKeyExA(b); if (s) lo_free(s); return r; }
NATIVE(advapi32, RegCreateKeyExW, 9) { char *s = wlow(a[1]); uint32_t b[9]; memcpy(b, a, sizeof b); b[1] = A32(s); uint32_t r = (uint32_t)n_advapi32_RegCreateKeyExA(b); if (s) lo_free(s); return r; }
NATIVE(advapi32, RegCreateKeyW, 3) { char *s = wlow(a[1]); uint32_t b[9] = {a[0], A32(s), 0, 0, 0, 0xf003f, 0, a[2], 0}; uint32_t r = (uint32_t)n_advapi32_RegCreateKeyExA(b); if (s) lo_free(s); return r; }
NATIVE(advapi32, RegQueryValueExW, 6) {
    char *nm = a[1] ? w2u(P(a[1])) : 0;
    pthread_mutex_lock(&g_rl); reg_load();
    char *k = key_path(a[0], 0); regval *v = k ? val_find(k, nm) : 0; free(k); free(nm);
    if (!v) { pthread_mutex_unlock(&g_rl); return 2; }
    if (a[3]) *(uint32_t *)P(a[3]) = v->type;
    uint32_t ret = 0;
    if (v->type == 1 || v->type == 2) {   /* stored as UTF-8: handed out as UTF-16 */
        uint16_t *w = malloc(2 * (v->len + 1)); uint32_t n = u2w((const char *)v->data, w, v->len + 1), need = 2 * (n + 1);
        if (a[5]) { uint32_t cap = *(uint32_t *)P(a[5]); if (a[4] && cap < need) ret = 234; else if (a[4]) { memcpy(P(a[4]), w, 2 * n); ((uint16_t *)P(a[4]))[n] = 0; } *(uint32_t *)P(a[5]) = need; }
        free(w);
    } else if (a[5]) { uint32_t cap = *(uint32_t *)P(a[5]); if (a[4] && cap < v->len) ret = 234; else if (a[4]) memcpy(P(a[4]), v->data, v->len); *(uint32_t *)P(a[5]) = v->len; }
    pthread_mutex_unlock(&g_rl); return ret;
}
NATIVE(advapi32, RegSetValueExW, 6) {
    char *nm = wlow(a[1]); uint32_t ty = a[3], len = a[5]; uint8_t *data = P(a[4]); char *s = 0;
    if ((ty == 1 || ty == 2) && data) {
        uint16_t *w = malloc(len + 2); memcpy(w, data, len); w[len / 2] = 0; char *u = w2u(w); free(w);
        s = lo_strdup(u); free(u); data = (uint8_t *)s; len = (uint32_t)strlen(s) + 1;
    }
    uint32_t b[6] = {a[0], A32(nm), 0, ty, A32(data), len}; uint32_t r = (uint32_t)n_advapi32_RegSetValueExA(b);
    if (nm) lo_free(nm); if (s) lo_free(s); return r;
}
NATIVE(advapi32, RegDeleteValueW, 2) { char *n = a[1] ? w2u(P(a[1])) : 0; uint32_t r = val_delete(a[0], n); free(n); return r; }
NATIVE(advapi32, RegDeleteKeyW, 2) {
    char *sub = a[1] ? w2u(P(a[1])) : 0;
    pthread_mutex_lock(&g_rl); reg_load();
    char *k = key_path(a[0], sub); free(sub); uint32_t r = 2;
    if (k && key_exists(k)) {
        size_t kl = strlen(k); r = 0;
        for (uint32_t i = 0; i < g_nkeys; i++) if (!strncmp(g_keys[i], k, kl) && g_keys[i][kl] == '\\') { r = 5; break; }   /* Windows refuses a key that still has subkeys */
        if (!r) {
            for (uint32_t i = 0; i < g_nkeys; i++) if (!strcmp(g_keys[i], k)) { free(g_keys[i]); g_keys[i] = g_keys[--g_nkeys]; break; }
            for (uint32_t i = 0; i < g_nrv;) if (!strcmp(g_rv[i].key, k)) { free(g_rv[i].key); free(g_rv[i].name); free(g_rv[i].data); g_rv[i] = g_rv[--g_nrv]; } else i++;
            reg_save();
        }
    }
    free(k); pthread_mutex_unlock(&g_rl); return r;
}
/* the direct subkeys of a key, in the store's order */
static const char *subkey(const char *k, uint32_t idx, uint32_t *count, uint32_t *maxlen) {
    size_t kl = strlen(k); uint32_t n = 0; const char *hit = 0; if (maxlen) *maxlen = 0;
    for (uint32_t i = 0; i < g_nkeys; i++) {
        const char *s = g_keys[i]; if (strncmp(s, k, kl) || s[kl] != '\\' || strchr(s + kl + 1, '\\')) continue;
        if (n == idx) hit = s + kl + 1; if (maxlen && strlen(s + kl + 1) > *maxlen) *maxlen = (uint32_t)strlen(s + kl + 1); n++;
    }
    if (count) *count = n; return hit;
}
NATIVE(advapi32, RegEnumKeyExW, 8) {
    pthread_mutex_lock(&g_rl); reg_load();
    char *k = key_path(a[0], 0); if (!k) { pthread_mutex_unlock(&g_rl); return 6; }
    const char *s = subkey(k, a[1], 0, 0); uint32_t r = 259;
    if (s) { uint32_t cap = *(uint32_t *)P(a[3]), n = (uint32_t)strlen(s); if (cap <= n) r = 234; else { u2w(s, P(a[2]), cap); *(uint32_t *)P(a[3]) = n; r = 0; } }
    if (!r && a[6]) *(uint32_t *)P(a[6]) = 0;
    if (!r && a[7]) memset(P(a[7]), 0, 8);
    free(k); pthread_mutex_unlock(&g_rl); return r;
}
NATIVE(advapi32, RegQueryInfoKeyW, 12) {
    pthread_mutex_lock(&g_rl); reg_load();
    char *k = key_path(a[0], 0); if (!k) { pthread_mutex_unlock(&g_rl); return 6; }
    uint32_t ns = 0, ml = 0, nv = 0, mvn = 0, mv = 0; subkey(k, 0xffffffffu, &ns, &ml);
    for (uint32_t i = 0; i < g_nrv; i++) if (!strcmp(g_rv[i].key, k)) { nv++; if (strlen(g_rv[i].name) > mvn) mvn = (uint32_t)strlen(g_rv[i].name); uint32_t l = g_rv[i].type == 1 || g_rv[i].type == 2 ? 2 * g_rv[i].len : g_rv[i].len; if (l > mv) mv = l; }
    free(k); pthread_mutex_unlock(&g_rl);
    if (a[2]) *(uint32_t *)P(a[2]) = 0; if (a[1] && a[2]) *(uint16_t *)P(a[1]) = 0;
    uint32_t out[8] = {ns, ml, 0, nv, mvn, mv, 0, 0};
    for (int i = 0; i < 6; i++) if (a[4 + i]) *(uint32_t *)P(a[4 + i]) = out[i];
    if (a[11]) memset(P(a[11]), 0, 8);
    return 0;
}
NATIVE(advapi32, RegFlushKey, 1) { pthread_mutex_lock(&g_rl); reg_load(); reg_save(); pthread_mutex_unlock(&g_rl); return 0; }
NATIVE(advapi32, GetUserNameA, 2) { if (!a[0] || *(uint32_t *)P(a[1]) < 7) { *(uint32_t *)P(a[1]) = 7; set_last_error(122); return 0; } strcpy(P(a[0]), "Player"); *(uint32_t *)P(a[1]) = 7; return 1; }   /* a size query first (PuTTY) */

/* ---------------- sockets ---------------- */
static void wsa_err(void) {
    uint32_t e;
    switch (errno) {
    case EWOULDBLOCK: e = 10035; break; case EINPROGRESS: e = 10036; break; case EALREADY: e = 10037; break;
    case ENOTSOCK: e = 10038; break; case EMSGSIZE: e = 10040; break; case EADDRINUSE: e = 10048; break;
    case EADDRNOTAVAIL: e = 10049; break; case ENETUNREACH: e = 10051; break; case ECONNABORTED: e = 10053; break;
    case ECONNRESET: e = 10054; break; case ENOBUFS: e = 10055; break; case EISCONN: e = 10056; break;
    case ENOTCONN: e = 10057; break; case ETIMEDOUT: e = 10060; break; case ECONNREFUSED: e = 10061; break;
    case EHOSTUNREACH: e = 10065; break; case EBADF: e = 10009; break; default: e = 10022;
    }
    set_last_error(e);
}
static void dump_pkt(const char *what, uint32_t fd, const uint8_t *b, int n);
/* Windows sockaddr starts with u16 family; BSD has u8 len, u8 family */
static socklen_t sa_in(uint32_t p, uint32_t len, struct sockaddr_storage *o) {
    memset(o, 0, sizeof *o); if (!p) return 0;
    if (len > sizeof *o) len = sizeof *o;
    memcpy(o, P(p), len); uint16_t fam; memcpy(&fam, P(p), 2);
    ((struct sockaddr *)o)->sa_family = fam; ((struct sockaddr *)o)->sa_len = len;
    if (getenv("PE2_TRACE_SOCK") && fam == AF_INET) {
        struct sockaddr_in *si = (struct sockaddr_in *)o;
        fprintf(stderr, "sock: addr %s:%u\n", inet_ntoa(si->sin_addr), ntohs(si->sin_port));
    }
    return len;
}
static void sa_out(struct sockaddr_storage *s, socklen_t n, uint32_t p, uint32_t plen) {
    if (!p) return;
    uint16_t fam = ((struct sockaddr *)s)->sa_family;
    uint32_t cap = plen ? *(uint32_t *)P(plen) : n;
    uint32_t k = n < cap ? n : cap;
    memcpy(P(p), s, k); if (k >= 2) memcpy(P(p), &fam, 2);
    if (plen) *(uint32_t *)P(plen) = n;
}
/* ws2_32 and wsock32 share ordinals except 10-12: ws2_32 10 ioctlsocket, 11 inet_addr, 12 inet_ntoa;
   wsock32 10 inet_addr, 11 inet_ntoa, 12 ioctlsocket */
#define BOTH2(ord_ws2, ord_wsock, nm, n, ...) \
    static uint64_t sk_##nm(uint32_t *a) __VA_ARGS__ \
    NATIVE_ORD(ws2_32, nm, ord_ws2, n) { return sk_##nm(a); } \
    NATIVE_ORD(wsock32, nm, ord_wsock, n) { return sk_##nm(a); }
#define BOTH(ord, nm, n, ...) BOTH2(ord, ord, nm, n, __VA_ARGS__)
BOTH(23, socket, 3, { int s = socket(a[0], a[1], a[2]); if (s < 0) { wsa_err(); return 0xffffffff; } int one = 1; setsockopt(s, SOL_SOCKET, SO_NOSIGPIPE, &one, 4); return s; })
BOTH(3, closesocket, 1, { return close(a[0]) ? (wsa_err(), 0xffffffff) : 0; })
BOTH(2, bind, 3, { struct sockaddr_storage s; socklen_t l = sa_in(a[1], a[2], &s); return bind(a[0], (struct sockaddr *)&s, l) ? (wsa_err(), 0xffffffff) : 0; })
BOTH(4, connect, 3, { struct sockaddr_storage s; socklen_t l = sa_in(a[1], a[2], &s); return connect(a[0], (struct sockaddr *)&s, l) ? (wsa_err(), 0xffffffff) : 0; })
BOTH(13, listen, 2, { return listen(a[0], a[1]) ? (wsa_err(), 0xffffffff) : 0; })
BOTH(1, accept, 3, { struct sockaddr_storage s; socklen_t l = sizeof s; int r = accept(a[0], (struct sockaddr *)&s, &l); if (r < 0) { wsa_err(); return 0xffffffff; } sa_out(&s, l, a[1], a[2]); return r; })
BOTH(5, getpeername, 3, { struct sockaddr_storage s; socklen_t l = sizeof s; if (getpeername(a[0], (struct sockaddr *)&s, &l)) { wsa_err(); return 0xffffffff; } sa_out(&s, l, a[1], a[2]); return 0; })
BOTH(6, getsockname, 3, { struct sockaddr_storage s; socklen_t l = sizeof s; if (getsockname(a[0], (struct sockaddr *)&s, &l)) { wsa_err(); return 0xffffffff; } sa_out(&s, l, a[1], a[2]); return 0; })
BOTH(16, recv, 4, { ssize_t r = recv(a[0], P(a[1]), a[2], a[3]); if (r < 0) { wsa_err(); return 0xffffffff; } return r; })
BOTH(19, send, 4, { ssize_t r = send(a[0], P(a[1]), a[2], a[3]); if (r < 0) { wsa_err(); return 0xffffffff; } return r; })
BOTH(17, recvfrom, 6, { struct sockaddr_storage s; socklen_t l = sizeof s; ssize_t r = recvfrom(a[0], P(a[1]), a[2], a[3], (struct sockaddr *)&s, &l);
    if (r >= 0) dump_pkt("recv", a[0], P(a[1]), (int)r);
    if (r < 0) {
        if (getenv("PE2_TRACE_SOCK")) {
            int pend = 0, e = errno; ioctl(a[0], FIONREAD, &pend); errno = e;
            struct sockaddr_in me; socklen_t ml = sizeof me; getsockname(a[0], (struct sockaddr *)&me, &ml);
            static uint32_t seen[64]; static int ns; int known = 0;
            for (int i = 0; i < ns; i++) if (seen[i] == (a[0] << 16 | ntohs(me.sin_port))) known = 1;
            if (!known && ns < 64) { seen[ns++] = a[0] << 16 | ntohs(me.sin_port); fprintf(stderr, "sock: reading fd %u port %u tid %u\n", a[0], ntohs(me.sin_port), *teb32(TEB_TID)); }
            static int n; if ((pend || e != EAGAIN) && n++ < 40) fprintf(stderr, "sock: recvfrom fd %u port %u errno %d pending %d tid %u buf %#x len %u\n", a[0], ntohs(me.sin_port), e, pend, *teb32(TEB_TID), a[1], a[2]);
        }
        wsa_err(); return 0xffffffff;
    } sa_out(&s, l, a[4], a[5]); return r; })
static void dump_pkt(const char *what, uint32_t fd, const uint8_t *b, int n) {
    if (!getenv("PE2_TRACE_SOCK") || n <= 0) return;
    static int cnt; if (cnt++ > 60) return;
    char hex[200], asc[70]; int k = n < 64 ? n : 64, o = 0;
    for (int i = 0; i < k && o < 190; i++) o += snprintf(hex + o, sizeof hex - o, "%02x", b[i]);
    for (int i = 0; i < k; i++) asc[i] = b[i] >= 32 && b[i] < 127 ? b[i] : '.'; asc[k] = 0;
    fprintf(stderr, "sock: %s fd %u %d bytes %s |%s|\n", what, fd, n, hex, asc);
}
BOTH(20, sendto, 6, { dump_pkt("send", a[0], P(a[1]), a[2]); struct sockaddr_storage s; socklen_t l = sa_in(a[4], a[5], &s); ssize_t r = sendto(a[0], P(a[1]), a[2], a[3], a[4] ? (struct sockaddr *)&s : 0, a[4] ? l : 0); if (r < 0) { wsa_err(); return 0xffffffff; } return r; })
BOTH(22, shutdown, 2, { return shutdown(a[0], a[1]) ? (wsa_err(), 0xffffffff) : 0; })
BOTH(21, setsockopt, 5, {
    int lvl = a[1], opt = a[2];
    if (lvl == 0xffff && opt == 0x80) { uint16_t *w = P(a[3]); struct linger lg = {w[0], w[1]}; setsockopt(a[0], SOL_SOCKET, SO_LINGER, &lg, sizeof lg); return 0; }
    if (lvl == 0xffff && opt == 0xfffffffb) return 0;    /* SO_DONTLINGER */
    if (setsockopt(a[0], lvl, opt, P(a[3]), a[4])) { if (errno == ENOPROTOOPT || errno == EINVAL) return 0; wsa_err(); return 0xffffffff; }
    return 0;
})
BOTH(7, getsockopt, 5, { socklen_t l = *(uint32_t *)P(a[4]); if (getsockopt(a[0], a[1], a[2], P(a[3]), &l)) { wsa_err(); return 0xffffffff; } *(uint32_t *)P(a[4]) = l; return 0; })
BOTH2(10, 12, ioctlsocket, 3, {
    if (a[1] == 0x8004667e) { int fl = fcntl(a[0], F_GETFL); fcntl(a[0], F_SETFL, *(uint32_t *)P(a[2]) ? fl | O_NONBLOCK : fl & ~O_NONBLOCK); return 0; }
    if (a[1] == 0x4004667f) { int n = 0; ioctl(a[0], FIONREAD, &n); *(uint32_t *)P(a[2]) = n; return 0; }
    set_last_error(10045); return 0xffffffff;
})
BOTH(18, select, 5, {
    uint32_t *sets[3] = {a[1] ? P(a[1]) : 0, a[2] ? P(a[2]) : 0, a[3] ? P(a[3]) : 0};
    struct pollfd pf[192]; int kind[192], n = 0; short ev[3] = {POLLIN, POLLOUT, POLLPRI};
    for (int k = 0; k < 3; k++) if (sets[k]) for (uint32_t i = 0; i < sets[k][0] && i < 64; i++) { pf[n].fd = sets[k][1 + i]; pf[n].events = ev[k]; kind[n++] = k; }
    int ms = -1; if (a[4]) { int32_t *tv = P(a[4]); ms = tv[0] * 1000 + tv[1] / 1000; }
    int r = poll(pf, n, ms); if (r < 0) { wsa_err(); return 0xffffffff; }
    for (int k = 0; k < 3; k++) if (sets[k]) sets[k][0] = 0;
    int total = 0;
    for (int i = 0; i < n; i++) {
        short want = ev[kind[i]] | (kind[i] == 0 ? POLLHUP | POLLERR : kind[i] == 2 ? POLLERR : 0);
        if (pf[i].revents & want) { uint32_t *s = sets[kind[i]]; s[1 + s[0]++] = pf[i].fd; total++; }
    }
    return total;
})
static uint64_t sk_fdisset(uint32_t *a) { uint32_t *s = P(a[1]); for (uint32_t i = 0; i < s[0]; i++) if (s[1 + i] == a[0]) return 1; return 0; }
NATIVE_ORD(ws2_32, __WSAFDIsSet, 151, 2) { return sk_fdisset(a); }
NATIVE_ORD(wsock32, __WSAFDIsSet, 151, 2) { return sk_fdisset(a); }
BOTH(8, htonl, 1, { return htonl(a[0]); })
BOTH(14, ntohl, 1, { return ntohl(a[0]); })
BOTH(9, htons, 1, { return htons((uint16_t)a[0]); })
BOTH(15, ntohs, 1, { return ntohs((uint16_t)a[0]); })
BOTH2(11, 10, inet_addr, 1, { struct in_addr x; return inet_aton(P(a[0]), &x) ? x.s_addr : 0xffffffff; })
static void local_name(char *o, size_t cap);
static __thread char *t_ntoa;
BOTH2(12, 11, inet_ntoa, 1, { if (!t_ntoa) t_ntoa = lo_alloc(32, 1); struct in_addr x = {a[0]}; strcpy(t_ntoa, inet_ntoa(x)); return A32(t_ntoa); })
BOTH(57, gethostname, 2, { char h[256]; local_name(h, sizeof h); snprintf(P(a[0]), a[1], "%s", h); return 0; })
static __thread uint32_t *t_hostent;
#include <ifaddrs.h>
#include <net/if.h>
/* the name gethostname reports, and whether `name` means this machine (Windows always resolves its own name) */
/* a program sees the same fixed name GetComputerName gives, never the Mac's own: games log it and send it to servers */
static void local_name(char *o, size_t cap) { snprintf(o, cap, "MAC"); }
static int is_local(const char *name) { char h[256]; gethostname(h, sizeof h); char *d = strchr(h, '.'); if (d) *d = 0; return !strcasecmp(name, "MAC") || !strcasecmp(name, h) || !strcasecmp(name, "localhost"); }
static int local_addrs(uint32_t *out, int cap) {
    struct ifaddrs *ifs, *i; int n = 0;
    if (getifaddrs(&ifs)) return 0;
    for (i = ifs; i && n < cap; i = i->ifa_next)       /* real interfaces first, loopback last */
        if (i->ifa_addr && i->ifa_addr->sa_family == AF_INET && (i->ifa_flags & IFF_UP) && !(i->ifa_flags & IFF_LOOPBACK))
            out[n++] = ((struct sockaddr_in *)i->ifa_addr)->sin_addr.s_addr;
    freeifaddrs(ifs);
    if (n < cap) out[n++] = htonl(INADDR_LOOPBACK);
    return n;
}
static uint64_t hostent_for(const char *name, uint32_t addr) {
    struct addrinfo hint = {0}, *res = 0; hint.ai_family = AF_INET;
    char tmp[64];
    if (!name) { struct in_addr x = {addr}; snprintf(tmp, sizeof tmp, "%s", inet_ntoa(x)); name = tmp; }
    uint32_t found[8]; int nf = 0;
    if (is_local(name)) nf = local_addrs(found, 8);
    else if (!getaddrinfo(name, 0, &hint, &res) && res) {
        for (struct addrinfo *r = res; r && nf < 8; r = r->ai_next) found[nf++] = ((struct sockaddr_in *)r->ai_addr)->sin_addr.s_addr;
        freeaddrinfo(res);
    }
    if (getenv("PE2_TRACE_SOCK")) fprintf(stderr, "sock: resolve %s -> %d address(es)\n", name, nf);
    if (!nf) { set_last_error(11001); return 0; }
    if (!t_hostent) t_hostent = lo_alloc(512, 1);
    uint32_t *h = t_hostent; memset(h, 0, 512);
    char *nm = (char *)(h + 40); snprintf(nm, 128, "%s", name);
    uint32_t *list = h + 8, *addrs = h + 24; int n = 0;
    for (; n < nf; n++) { addrs[n] = found[n]; list[n] = A32(&addrs[n]); }
    h[0] = A32(nm); h[1] = A32(h + 6); h[2] = 2 | (4 << 16); h[3] = A32(list);
    return A32(h);
}
BOTH(52, gethostbyname, 1, { return hostent_for(P(a[0]), 0); })
BOTH(51, gethostbyaddr, 3, { return hostent_for(0, *(uint32_t *)P(a[0])); })
BOTH(53, getprotobyname, 1, { set_last_error(11001); return 0; })
BOTH(55, getservbyname, 2, { set_last_error(11001); return 0; })
BOTH(56, getservbyport, 2, { set_last_error(11001); return 0; })
BOTH(111, WSAGetLastError, 0, { return *teb32(TEB_LASTERR); })
BOTH(112, WSASetLastError, 1, { set_last_error(a[0]); return 0; })
BOTH(115, WSAStartup, 2, { uint8_t *d = P(a[1]); memset(d, 0, 400); *(uint16_t *)d = a[0]; *(uint16_t *)(d + 2) = 0x202; strcpy((char *)d + 4, "WinSock 2.0"); *(uint16_t *)(d + 390) = 32767; return 0; })
BOTH(116, WSACleanup, 0, { return 0; })
NATIVE(ws2_32, WSAIoctl, 9) { set_last_error(10045); return 0xffffffff; }

/* ---- WinSock 2 events (VLC waits on its sockets this way) ----
   WSAEventSelect ties a socket to an event and a set of FD_ bits. One watcher thread polls every tied socket for the
   bits not yet reported, records the ones that fire and sets the event; WSAEnumNetworkEvents hands the record back and
   clears it, so a socket that is still readable fires again (Windows re-arms FD_READ after each recv the same way). */
static uint32_t wsk(const char *n, int c, const uint32_t *args) {
    pe2_fn f = pe2_native_fn("kernel32.dll", n); if (!f) { fprintf(stderr, "pe2: kernel32 %s missing\n", n); return 0; }
    uint32_t b[9] = {0}; memcpy(b + 1, args, 4 * c); return (uint32_t)f(b + 1);   /* b[0]: the caller slot a[-1] */
}
/* WinSock 2 only (wsock32 never had these), found by name */
#define WS2(nm, n, ...) static uint64_t sk_##nm(uint32_t *a) __VA_ARGS__ NATIVE(ws2_32, nm, n) { return sk_##nm(a); }
#define WK32(n, ...) wsk(n, sizeof((uint32_t[]){__VA_ARGS__}) / 4, (uint32_t[]){__VA_ARGS__})
enum { FD_READ_ = 1, FD_WRITE_ = 2, FD_OOB_ = 4, FD_ACCEPT_ = 8, FD_CONNECT_ = 16, FD_CLOSE_ = 32 };
typedef struct { int fd; uint32_t ev, mask, seen; } wsel;
static wsel g_wsel[256]; static int g_nwsel, g_wpipe[2] = {-1, -1};
static pthread_mutex_t g_wsl = PTHREAD_MUTEX_INITIALIZER;
static void *wsel_main(void *u) {
    (void)u;
    for (;;) {
        struct pollfd pf[257]; int idx[257], n = 0;
        pf[n].fd = g_wpipe[0]; pf[n].events = POLLIN; idx[n++] = -1;
        pthread_mutex_lock(&g_wsl);
        for (int i = 0; i < g_nwsel; i++) {
            wsel *w = &g_wsel[i]; uint32_t want = w->mask & ~w->seen; short e = 0;
            if (w->fd < 0 || !want) continue;
            if (want & (FD_READ_ | FD_ACCEPT_ | FD_CLOSE_)) e |= POLLIN;
            if (want & (FD_WRITE_ | FD_CONNECT_)) e |= POLLOUT;
            if (want & FD_OOB_) e |= POLLPRI;
            pf[n].fd = w->fd; pf[n].events = e; idx[n++] = i;
        }
        pthread_mutex_unlock(&g_wsl);
        if (poll(pf, n, 1000) <= 0) continue;
        if (pf[0].revents) { char c[64]; while (read(g_wpipe[0], c, sizeof c) == sizeof c) {} }
        pthread_mutex_lock(&g_wsl);
        for (int k = 1; k < n; k++) {
            wsel *w = &g_wsel[idx[k]]; short r = pf[k].revents; uint32_t got = 0;
            if (!r || w->fd != pf[k].fd) continue;
            if (r & (POLLIN | POLLHUP)) {
                char c; ssize_t m = recv(w->fd, &c, 1, MSG_PEEK | MSG_DONTWAIT);
                int listening = 0; socklen_t l = sizeof listening; getsockopt(w->fd, SOL_SOCKET, SO_ACCEPTCONN, &listening, &l);
                if (listening) got |= FD_ACCEPT_; else if (m == 0 || (r & POLLHUP)) got |= FD_CLOSE_ | FD_READ_; else got |= FD_READ_;
            }
            if (r & POLLOUT) got |= FD_WRITE_ | FD_CONNECT_;
            if (r & POLLPRI) got |= FD_OOB_;
            if (r & POLLERR) got |= FD_CLOSE_;
            got &= w->mask & ~w->seen;
            if (got) { w->seen |= got; uint32_t ev = w->ev; pthread_mutex_unlock(&g_wsl); WK32("SetEvent", ev); pthread_mutex_lock(&g_wsl); }
            if (w->seen & FD_CONNECT_) w->mask &= ~FD_CONNECT_;   /* connect completes once */
        }
        pthread_mutex_unlock(&g_wsl);
    }
    return 0;
}
static void wsel_kick(void) { if (g_wpipe[1] >= 0) { char c = 0; (void)!write(g_wpipe[1], &c, 1); } }
WS2(WSACreateEvent, 0, { return WK32("CreateEventW", 0, 1, 0, 0); })
WS2(WSACloseEvent, 1, { return WK32("CloseHandle", a[0]); })
WS2(WSASetEvent, 1, { return WK32("SetEvent", a[0]); })
WS2(WSAResetEvent, 1, { return WK32("ResetEvent", a[0]); })
WS2(WSAEventSelect, 3, {
    int fd = (int)a[0];
    pthread_mutex_lock(&g_wsl);
    if (g_wpipe[0] < 0) {
        if (pipe(g_wpipe)) { pthread_mutex_unlock(&g_wsl); set_last_error(10055); return 0xffffffff; }
        fcntl(g_wpipe[0], F_SETFL, O_NONBLOCK); fcntl(g_wpipe[1], F_SETFL, O_NONBLOCK);
        pthread_t t; pthread_create(&t, 0, wsel_main, 0); pthread_detach(t);
    }
    int i = 0; for (; i < g_nwsel; i++) if (g_wsel[i].fd == fd) break;
    if (i == g_nwsel) { for (i = 0; i < g_nwsel && g_wsel[i].fd >= 0; i++) {} if (i == g_nwsel) { if (g_nwsel == 256) { pthread_mutex_unlock(&g_wsl); set_last_error(10055); return 0xffffffff; } g_nwsel++; } }
    if (!a[2] || !a[1]) g_wsel[i].fd = -1;    /* no bits or no event: the socket is untied */
    else { g_wsel[i] = (wsel){fd, a[1], a[2], 0}; int fl = fcntl(fd, F_GETFL); fcntl(fd, F_SETFL, fl | O_NONBLOCK); }   /* Windows makes it nonblocking too */
    pthread_mutex_unlock(&g_wsl); wsel_kick(); return 0;
})
WS2(WSAEnumNetworkEvents, 3, {
    uint32_t *o = P(a[2]); memset(o, 0, 44);
    pthread_mutex_lock(&g_wsl);
    for (int i = 0; i < g_nwsel; i++) if (g_wsel[i].fd == (int)a[0]) { o[0] = g_wsel[i].seen; g_wsel[i].seen = 0; break; }
    pthread_mutex_unlock(&g_wsl);
    if (a[1]) WK32("ResetEvent", a[1]);
    wsel_kick(); return 0;
})
/* the wait is the kernel's: WSA_WAIT_EVENT_0 = WAIT_OBJECT_0, WSA_WAIT_TIMEOUT = WAIT_TIMEOUT, WSA_WAIT_IO_COMPLETION = WAIT_IO_COMPLETION */
WS2(WSAWaitForMultipleEvents, 5, { return WK32("WaitForMultipleObjectsEx", a[0], a[1], a[2], a[3], a[4]); })
/* scatter/gather sends and receives on WSABUF arrays ({len, buf} pairs). Overlapped calls complete at once: the result
   goes in the OVERLAPPED record and its event (offset 16) is set, as an operation that finished immediately does. */
static uint32_t wsa_io(uint32_t *a, int send_, int addr) {
    struct iovec v[16]; uint32_t nb = a[2] < 16 ? a[2] : 16; uint32_t *wb = P(a[1]);
    for (uint32_t i = 0; i < nb; i++) { v[i].iov_len = wb[2 * i]; v[i].iov_base = P(wb[2 * i + 1]); }
    struct sockaddr_storage ss; struct msghdr m = {0}; m.msg_iov = v; m.msg_iovlen = nb;
    uint32_t flags = send_ ? a[4] : (a[4] ? *(uint32_t *)P(a[4]) : 0);
    uint32_t ov = send_ ? (addr ? a[7] : a[5]) : (addr ? a[7] : a[5]);
    if (addr && send_ && a[5]) { m.msg_namelen = sa_in(a[5], a[6], &ss); m.msg_name = &ss; }
    if (addr && !send_ && a[5]) { m.msg_name = &ss; m.msg_namelen = sizeof ss; }
    ssize_t r = send_ ? sendmsg((int)a[0], &m, (int)flags) : recvmsg((int)a[0], &m, (int)flags);
    if (r < 0) { wsa_err(); return 0xffffffff; }
    if (addr && !send_ && a[5]) sa_out(&ss, m.msg_namelen, a[5], a[6]);
    if (!send_ && a[4]) *(uint32_t *)P(a[4]) = 0;
    if (a[3]) *(uint32_t *)P(a[3]) = (uint32_t)r;
    if (ov) { uint32_t *o = P(ov); o[0] = 0; o[1] = (uint32_t)r; if (o[4]) WK32("SetEvent", o[4]); }
    return 0;
}
WS2(WSARecv, 7, { return wsa_io(a, 0, 0); })
WS2(WSARecvFrom, 9, { return wsa_io(a, 0, 1); })
WS2(WSASend, 7, { return wsa_io(a, 1, 0); })
WS2(WSASendTo, 9, { return wsa_io(a, 1, 1); })

/* ---------------- user32 (server side), shell32, dbghelp, psapi ---------------- */
static const char *csidl_path(uint32_t c) {
    switch (c & 0xff) {
    case 0x05: return "C:\\Documents and Settings\\Player\\My Documents";
    case 0x1a: return "C:\\Documents and Settings\\Player\\Application Data";
    case 0x1c: return "C:\\Documents and Settings\\Player\\Local Settings\\Application Data";
    case 0x23: return "C:\\Documents and Settings\\All Users\\Application Data";
    case 0x26: return "C:\\Program Files";
    default: return "C:\\Documents and Settings\\Player";
    }
}
static void mkdirs_host(const char *win) {
    char *h = win2host(win);
    for (char *p = h + 1; *p; p++) if (*p == '/') { *p = 0; mkdir(h, 0755); *p = '/'; }
    mkdir(h, 0755); free(h);
}
NATIVE(shell32, SHGetFolderPathW, 5) { const char *p = csidl_path(a[1]); mkdirs_host(p); u2w(p, P(a[4]), 260); return 0; }
NATIVE(shell32, SHGetFolderPathA, 5) { const char *p = csidl_path(a[1]); mkdirs_host(p); snprintf(P(a[4]), 260, "%s", p); return 0; }
NATIVE(shell32, SHGetSpecialFolderPathW, 4) { const char *p = csidl_path(a[2]); mkdirs_host(p); u2w(p, P(a[1]), 260); return 1; }
/* No shell namespace objects: the caller gets a failure it checks (7-Zip's file manager falls back to plain paths)
   rather than a COM object whose methods would be called and do nothing. */
NATIVE(shell32, SHGetDesktopFolder, 1) { if (a[0]) *(uint32_t *)P(a[0]) = 0; return 0x80004001u; }
NATIVE(shell32, SHGetSpecialFolderPathA, 4) { const char *p = csidl_path(a[2]); mkdirs_host(p); snprintf(P(a[1]), 260, "%s", p); return 1; }
NATIVE(shell32, SHFileOperationW, 1) { return 0; }
NATIVE(shell32, ShellExecuteExA, 1) { set_last_error(2); return 0; }
NATIVE(shell32, ShellExecuteA, 6) { return 2; }
NATIVE(dbghelp, MiniDumpWriteDump, 7) { return 0; }
NATIVE(psapi, GetModuleInformation, 4) { uint32_t pe2_k32_modinfo(const uint32_t *); return pe2_k32_modinfo(a); }
NATIVE(psapi, GetProcessMemoryInfo, 3) { memset(P(a[1]), 0, a[2]); return 1; }
NATIVE(psapi, EnumProcessModules, 4) { uint32_t pe2_k32_enummods(const uint32_t *); return pe2_k32_enummods(a); }
/* PERFORMANCE_INFORMATION (14 dwords, counts in pages): reported like a 2 GB machine with 1.5 GB free, the shape
   a 2005 game expects; real numbers would overflow its 32-bit arithmetic. */
NATIVE(psapi, GetPerformanceInfo, 2) {
    uint32_t *p = P(a[0]); if (a[1] < 56) return 0;
    memset(p, 0, 56); p[0] = 56;
    p[1] = 0x40000; p[2] = 0xC0000; p[3] = 0x50000; p[4] = 0x80000; p[5] = 0x60000; p[6] = 0x10000;
    p[7] = 0x8000; p[8] = 0x4000; p[9] = 0x4000; p[10] = 4096; p[11] = 8000; p[12] = 60; p[13] = 600;
    return 1;
}
NATIVE(psapi, GetModuleBaseNameA, 4) { const char *n = pe2_module_name(a[1] ? a[1] : 0x400000); if (!n) n = pe2_program_exe; snprintf(P(a[2]), a[3], "%s", n); return strlen(P(a[2])); }
/* the system image list belongs to the full window layer (runtime/w32glue.m); a game built with the classic runtime
   has none, and without this default its link failed (Dungeon Crawl's console build: symbol not found) */
__attribute__((weak)) uint32_t pe2_sys_imagelist(int small) { (void)small; return 0; }
NATIVE(psapi, GetModuleFileNameExA, 4) { snprintf(P(a[2]), a[3], "%s\\%s", pe2_gamedir_win, pe2_program_exe); return strlen(P(a[2])); }
/* File info for the shell: no icons; the display name is the file's own name */
static uint32_t shfi(uint32_t path, uint32_t out, uint32_t cb, uint32_t fl, int wide) {
    if (!out) { if (fl & 0x4000) return pe2_sys_imagelist(fl & 1); return path ? 1 : 0; } memset(P(out), 0, cb);
    if (path && !(fl & 8)) {
        char n[260]; if (wide) { const uint16_t *s = P(path); int i = 0; for (; s[i] && i < 259; i++) n[i] = (char)s[i]; n[i] = 0; } else snprintf(n, sizeof n, "%s", (const char *)P(path));
        const char *b = n; for (const char *p = n; *p; p++) if (*p == '\\' || *p == '/') b = p + 1;
        if (wide) { uint16_t *d = (uint16_t *)((uint8_t *)P(out) + 12); for (int i = 0; b[i] && i < 259; i++) d[i] = (uint8_t)b[i]; }
        else snprintf((char *)P(out) + 12, 260, "%s", b);
    }
    if (fl & 0x4000) return pe2_sys_imagelist(fl & 1);   /* SHGFI_SYSICONINDEX: the list itself */
    return 1;
}
NATIVE(shell32, SHGetFileInfoW, 5) { return shfi(a[0], a[2], a[3], a[4], 1); }
NATIVE(shell32, SHGetFileInfoA, 5) { return shfi(a[0], a[2], a[3], a[4], 0); }

/* getaddrinfo / freeaddrinfo / getnameinfo (OpenArena, Teeworlds): the Mac's answers in Windows' 32-bit layouts.
   addrinfo = {flags, family, socktype, protocol, addrlen, canonname, addr, next}, 32 bytes; a Windows sockaddr has no
   length byte, and AF_INET6 is 23 there (30 here). One block per result holds the record and its address. */
static int af_w2m(int f) { return f == 23 ? AF_INET6 : f; }
static int af_m2w(int f) { return f == AF_INET6 ? 23 : f; }
NATIVE(ws2_32, getaddrinfo, 4) {
    const char *node = a[0] ? (const char *)P(a[0]) : 0, *serv = a[1] ? (const char *)P(a[1]) : 0;
    struct addrinfo hint = {0}, *res = 0;
    if (a[2]) { const uint32_t *h = P(a[2]); hint.ai_flags = (int)h[0] & (AI_PASSIVE | AI_CANONNAME | AI_NUMERICHOST); hint.ai_family = af_w2m((int)h[1]); hint.ai_socktype = (int)h[2]; hint.ai_protocol = (int)h[3]; }
    int e = getaddrinfo(node, serv, &hint, &res);
    if (e) { uint32_t w = e == EAI_NONAME ? 11001 : e == EAI_AGAIN ? 11002 : e == EAI_SERVICE ? 10109 : e == EAI_FAMILY ? 10047 : 11003; set_last_error(w); *(uint32_t *)P(a[3]) = 0; return w; }
    uint32_t first = 0, *prev = 0;
    for (struct addrinfo *r = res; r; r = r->ai_next) {
        if (r->ai_family != AF_INET && r->ai_family != AF_INET6) continue;
        uint32_t *o = lo_alloc(32 + 28 + 256, 1); if (!o) break;
        uint8_t *sa = (uint8_t *)(o + 8); uint16_t fam = (uint16_t)af_m2w(r->ai_family); memcpy(sa, &fam, 2);
        uint32_t len = r->ai_family == AF_INET ? 16 : 28; memcpy(sa + 2, (uint8_t *)r->ai_addr + 2, len - 2);
        o[0] = (uint32_t)r->ai_flags; o[1] = fam; o[2] = (uint32_t)r->ai_socktype; o[3] = (uint32_t)r->ai_protocol; o[4] = len; o[6] = A32(sa);
        if (r->ai_canonname) { char *c = (char *)(sa + 28); snprintf(c, 256, "%s", r->ai_canonname); o[5] = A32(c); }
        if (prev) prev[7] = A32(o); else first = A32(o); prev = o;
    }
    freeaddrinfo(res); *(uint32_t *)P(a[3]) = first;
    if (!first) { set_last_error(11001); return 11001; }
    return 0;
}
NATIVE(ws2_32, freeaddrinfo, 1) { for (uint32_t p = a[0]; p;) { uint32_t n = ((uint32_t *)P(p))[7]; lo_free(P(p)); p = n; } return 0; }
NATIVE(ws2_32, getnameinfo, 7) {   /* (sa, salen, host, hostlen, serv, servlen, flags) */
    const uint8_t *w = P(a[0]); uint16_t fam; memcpy(&fam, w, 2); struct sockaddr_storage ss = {0}; socklen_t l;
    if (fam == 2) { struct sockaddr_in *s = (void *)&ss; memcpy((uint8_t *)s + 2, w + 2, 14); s->sin_family = AF_INET; s->sin_len = l = sizeof *s; }
    else if (fam == 23) { struct sockaddr_in6 *s = (void *)&ss; memcpy((uint8_t *)s + 2, w + 2, 26); s->sin6_family = AF_INET6; s->sin6_len = l = sizeof *s; }
    else { set_last_error(10047); return 10047; }
    int fl = 0, wf = (int)a[6]; if (wf & 1) fl |= NI_NOFQDN; if (wf & 2) fl |= NI_NUMERICHOST; if (wf & 4) fl |= NI_NAMEREQD; if (wf & 8) fl |= NI_NUMERICSERV; if (wf & 16) fl |= NI_DGRAM;
    int e = getnameinfo((struct sockaddr *)&ss, l, a[2] ? P(a[2]) : 0, a[2] ? a[3] : 0, a[4] ? P(a[4]) : 0, a[4] ? a[5] : 0, fl);
    if (e) { set_last_error(11001); return 11001; }
    return 0;
}
