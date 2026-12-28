/* Shared helpers. No C runtime, so the EXEs run on a plain Windows XP. */
#define UNICODE
#define _UNICODE
#define _WIN32_WINNT 0x0501
#define _WIN32_IE 0x0600
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <commctrl.h>
#include <shellapi.h>
#include <shlobj.h>
#include <wincrypt.h>

#ifndef CALG_SHA_256
#define CALG_SHA_256 0x0000800c
#endif

#pragma function(memset, memcpy)
void *memset(void *d, int c, size_t n) { BYTE *p = d; while (n--) *p++ = (BYTE)c; return d; }
void *memcpy(void *d, const void *s, size_t n) { BYTE *p = d; const BYTE *q = s; while (n--) *p++ = *q++; return d; }

#define PATHLEN 1024

/* Join dir\name; returns FALSE if it would not fit. */
static BOOL Join(WCHAR *out, const WCHAR *dir, const WCHAR *name)
{
    int n = lstrlenW(dir);
    if (n + lstrlenW(name) + 2 > PATHLEN) return FALSE;
    if (out != dir) lstrcpyW(out, dir);
    if (n && out[n - 1] != L'\\') out[n++] = L'\\';
    lstrcpyW(out + n, name);
    return TRUE;
}

#include "sha256.h"

/* Hash a whole file. alg is CALG_SHA1 or CALG_SHA_256. */
static BOOL HashFile(const WCHAR *path, ALG_ID alg, BYTE *out, DWORD len)
{
    HCRYPTPROV prov = 0; HCRYPTHASH hash = 0; SHA256 sha; BOOL ok = FALSE, own = alg == CALG_SHA_256;
    BYTE buf[4096]; DWORD got;
    HANDLE f = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (f == INVALID_HANDLE_VALUE) return FALSE;
    ShaStart(&sha);
    if (own || (CryptAcquireContextW(&prov, NULL, NULL, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT) &&
                CryptCreateHash(prov, alg, 0, 0, &hash))) {
        for (;;) {
            if (!ReadFile(f, buf, sizeof buf, &got, NULL)) break;
            if (!got) {
                if (own) { ShaEnd(&sha, out); ok = TRUE; }
                else ok = CryptGetHashParam(hash, HP_HASHVAL, out, &len, 0);
                break;
            }
            if (own) ShaAdd(&sha, buf, got);
            else if (!CryptHashData(hash, buf, got, 0)) break;
        }
    }
    if (hash) CryptDestroyHash(hash);
    if (prov) CryptReleaseContext(prov, 0);
    CloseHandle(f);
    return ok;
}

static void DrawBanner(HDC dc, int w, int h, const WCHAR *title, const WCHAR *sub)
{
    TRIVERTEX v[2] = { {0, 0, 0x0000, 0x5300, 0xE500, 0}, {0, 0, 0x3D00, 0x9500, 0xFF00, 0} };
    GRADIENT_RECT g = { 0, 1 };
    HFONT big = CreateFontW(-24, 0, 0, 0, FW_BOLD, TRUE, 0, 0, DEFAULT_CHARSET, 0, 0, 0, 0, L"Trebuchet MS");
    HFONT thin = CreateFontW(-12, 0, 0, 0, FW_NORMAL, 0, 0, 0, DEFAULT_CHARSET, 0, 0, 0, 0, L"Tahoma");
    HGDIOBJ old;
    RECT line;
    v[1].x = w; v[1].y = h;
    GradientFill(dc, v, 2, &g, 1, GRADIENT_FILL_RECT_H);
    SetRect(&line, 0, h - 3, w, h);
    { HBRUSH orange = CreateSolidBrush(RGB(255, 153, 51)); FillRect(dc, &line, orange); DeleteObject(orange); }
    SetBkMode(dc, TRANSPARENT);
    SetTextColor(dc, RGB(255, 255, 255));
    old = SelectObject(dc, big);
    TextOutW(dc, 16, 8, title, lstrlenW(title));
    SelectObject(dc, thin);
    TextOutW(dc, 18, 38, sub, lstrlenW(sub));
    SelectObject(dc, old);
    DeleteObject(big); DeleteObject(thin);
}

static HWND Child(HWND parent, const WCHAR *cls, const WCHAR *text, DWORD style, int x, int y, int w, int h, int id)
{
    HWND c = CreateWindowExW(0, cls, text, WS_CHILD | WS_VISIBLE | style, x, y, w, h,
                             parent, (HMENU)(INT_PTR)id, GetModuleHandleW(NULL), NULL);
    SendMessageW(c, WM_SETFONT, (WPARAM)GetStockObject(DEFAULT_GUI_FONT), TRUE);
    return c;
}
