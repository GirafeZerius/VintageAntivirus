/* Online updates. The manifest is signed with a private key that never leaves the publisher's PC,
   so a tampered server or network cannot make Vintage Antivirus run anything. */
#include <wininet.h>
#include "version.h"   /* BUILD */
#include "config.h"    /* UPDATE_URL */
#include "pubkey.h"    /* PUBKEY: CryptoAPI PUBLICKEYBLOB */

#define WM_UPDATED (WM_APP + 4)
#define UP_FAILED 0
#define UP_CURRENT 1
#define UP_SIGS 2
#define UP_PROGRAM 3

static volatile LONG updating;

static DWORD Setting(const WCHAR *name)
{
    HKEY k; DWORD v = 0, len = 4;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, L"Software\\VintageAntivirus", 0, KEY_READ, &k)) return 0;
    if (RegQueryValueExW(k, name, NULL, NULL, (BYTE *)&v, &len)) v = 0;
    RegCloseKey(k);
    return v;
}

static void SetSetting(const WCHAR *name, DWORD v)
{
    HKEY k;
    if (RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\VintageAntivirus", 0, NULL, 0, KEY_SET_VALUE, NULL, &k, NULL)) return;
    RegSetValueExW(k, name, 0, REG_DWORD, (BYTE *)&v, 4);
    RegCloseKey(k);
}

/* Days are good enough: counted from the file-time epoch. */
static DWORD Today(void)
{
    FILETIME t;
    GetSystemTimeAsFileTime(&t);
    return t.dwHighDateTime / 201;   /* one high word is about 429 seconds */
}

static BOOL UpToDate(void)
{
    DWORD last = Setting(L"LastCheck");
    return last && Today() - last <= 7;
}

static BOOL Fetch(const WCHAR *name, const WCHAR *to)
{
    WCHAR url[256];
    wsprintfW(url, L"%s%s", UPDATE_URL, name);
    DeleteUrlCacheEntryW(url);
    return URLDownloadToFileW(NULL, url, to, 0, NULL) == S_OK;
}

static DWORD ReadSmall(const WCHAR *path, BYTE *buf, DWORD max)
{
    DWORD got = 0;
    HANDLE f = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (f == INVALID_HANDLE_VALUE) return 0;
    if (!ReadFile(f, buf, max, &got, NULL)) got = 0;
    CloseHandle(f);
    return got;
}

/* r = (r + x) mod n, with r and x already below n. 2048 bits, little-endian words. */
static void AddMod(DWORD *r, const DWORD *x, const DWORD *n)
{
    DWORD carry = 0, borrow = 0;
    int i;
    for (i = 0; i < 64; i++) {
        DWORD a = r[i], s = a + x[i], t = s + carry;
        carry = (s < a) | (t < s);
        r[i] = t;
    }
    if (!carry) {
        for (i = 63; i >= 0 && r[i] == n[i]; i--) ;
        if (i >= 0 && r[i] < n[i]) return;
    }
    for (i = 0; i < 64; i++) {
        DWORD a = r[i], d = a - n[i], e = d - borrow;
        borrow = (a < n[i]) | (d < borrow);
        r[i] = e;
    }
}

static void MulMod(DWORD *out, const DWORD *a, const DWORD *b, const DWORD *n)
{
    DWORD r[64], twice[64];
    int i;
    memset(r, 0, sizeof r);
    for (i = 2047; i >= 0; i--) {
        memcpy(twice, r, sizeof r);
        AddMod(r, twice, n);
        if (b[i / 32] >> (i % 32) & 1) AddMod(r, a, n);
    }
    memcpy(out, r, sizeof r);
}

/* RSA-2048, exponent 65537, PKCS#1 v1.5 with SHA-256. sig is little-endian. */
static BOOL Signed(const BYTE *data, DWORD len, const BYTE *sig, DWORD siglen)
{
    static const BYTE der[19] = { 0x30,0x31,0x30,0x0d,0x06,0x09,0x60,0x86,0x48,0x01,0x65,0x03,0x04,0x02,0x01,0x05,0x00,0x04,0x20 };
    DWORD n[64], s[64], x[64];
    BYTE want[256], hash[32];
    SHA256 sha;
    int i;
    if (siglen != 256) return FALSE;
    memcpy(n, PUBKEY + 20, 256);   /* modulus follows the blob headers */
    memcpy(s, sig, 256);
    for (i = 63; i >= 0 && s[i] == n[i]; i--) ;
    if (i < 0 || s[i] > n[i]) return FALSE;
    memcpy(x, s, sizeof x);
    for (i = 0; i < 16; i++) MulMod(x, x, x, n);
    MulMod(x, x, s, n);
    ShaStart(&sha); ShaAdd(&sha, data, len); ShaEnd(&sha, hash);
    memset(want, 0xFF, sizeof want);
    want[0] = 0; want[1] = 1; want[256 - 52] = 0;
    memcpy(want + 256 - 51, der, 19);
    memcpy(want + 256 - 32, hash, 32);
    for (i = 0; i < 256; i++)
        if (((const BYTE *)x)[i] != want[255 - i]) return FALSE;
    return TRUE;
}

/* The manifest is "serial build exehash sigshash" separated by single spaces. */
static const char *Number(const char *p, DWORD *out)
{
    *out = 0;
    while (*p >= '0' && *p <= '9') *out = *out * 10 + (*p++ - '0');
    return *p == ' ' ? p + 1 : p;
}

static BOOL HashIs(const WCHAR *path, const char *hex)
{
    static const char digit[] = "0123456789abcdef";
    BYTE h[32]; int i;
    if (!HashFile(path, CALG_SHA_256, h, 32)) return FALSE;
    for (i = 0; i < 32; i++)
        if (hex[i * 2] != digit[h[i] >> 4] || hex[i * 2 + 1] != digit[h[i] & 15]) return FALSE;
    return TRUE;
}

/* Downloads name next to the program as name.new and keeps it only if the hash matches. */
static BOOL FetchChecked(const WCHAR *name, const WCHAR *fresh, const char *hex)
{
    if (Fetch(name, fresh) && HashIs(fresh, hex)) return TRUE;
    DeleteFileW(fresh);
    return FALSE;
}

static int DoUpdate(void)
{
    WCHAR dir[PATHLEN], temp[MAX_PATH], man[PATHLEN], sig[PATHLEN], cur[PATHLEN], fresh[PATHLEN], old[PATHLEN], *slash;
    BYTE text[256], signature[256];
    char *p; const char *exehash, *sigshash;
    DWORD len, siglen, serial, build;
    int result = UP_CURRENT;

    GetTempPathW(MAX_PATH, temp);
    Join(man, temp, L"vintage-manifest.txt");
    Join(sig, temp, L"vintage-manifest.sig");
    if (!Fetch(L"manifest.txt", man) || !Fetch(L"manifest.sig", sig)) return UP_FAILED;
    len = ReadSmall(man, text, sizeof text - 1);
    siglen = ReadSmall(sig, signature, sizeof signature);
    DeleteFileW(man); DeleteFileW(sig);
    if (!len || !Signed(text, len, signature, siglen)) return UP_FAILED;
    text[len] = 0;
    p = (char *)Number(Number((char *)text, &serial), &build);
    if (lstrlenA(p) < 129) return UP_FAILED;
    exehash = p; sigshash = p + 65;
    /* An older signed manifest must not roll anything back. */
    if (serial < Setting(L"Serial")) return UP_FAILED;

    GetModuleFileNameW(NULL, dir, PATHLEN);
    for (slash = dir + lstrlenW(dir); slash > dir && *slash != L'\\'; slash--) ;
    *slash = 0;

    Join(cur, dir, L"signatures.txt");
    if (!HashIs(cur, sigshash)) {
        Join(fresh, dir, L"signatures.new");
        if (!FetchChecked(L"signatures.txt", fresh, sigshash) || !MoveFileExW(fresh, cur, MOVEFILE_REPLACE_EXISTING))
            return UP_FAILED;
        result = UP_SIGS;
    }
    if (build > BUILD) {
        GetModuleFileNameW(NULL, cur, PATHLEN);
        Join(fresh, dir, L"vintage.new");
        Join(old, dir, L"vintage.old");
        if (!FetchChecked(L"vintage.exe", fresh, exehash)) return UP_FAILED;
        /* A running program can be renamed, just not overwritten. */
        if (!MoveFileExW(cur, old, MOVEFILE_REPLACE_EXISTING)) return UP_FAILED;
        if (!MoveFileW(fresh, cur)) { MoveFileW(old, cur); return UP_FAILED; }
        result = UP_PROGRAM;
    }
    SetSetting(L"Serial", serial);
    SetSetting(L"LastCheck", Today());
    return result;
}

static DWORD WINAPI UpdateThread(LPVOID target)
{
    int r = DoUpdate();
    updating = 0;
    PostMessageW((HWND)target, WM_UPDATED, r, 0);
    return 0;
}

static void CheckForUpdate(HWND h)
{
    if (!UPDATE_URL[0]) return;   /* no update server configured */
    if (InterlockedExchange(&updating, 1)) return;
    CloseHandle(CreateThread(NULL, 0, UpdateThread, h, 0, NULL));
}
