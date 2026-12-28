/* Vintage Antivirus Lite for Windows 95 and 98: offline, on-demand only. ANSI APIs, no C runtime. */
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0400
#define _WIN32_WINDOWS 0x0400
#include <windows.h>
#include <shellapi.h>
#include <shlobj.h>
#include "sha256.h"

#pragma function(memset, memcpy)
void *memset(void *d, int c, size_t n) { BYTE *p = d; while (n--) *p++ = (BYTE)c; return d; }
void *memcpy(void *d, const void *s, size_t n) { BYTE *p = d; const BYTE *q = s; while (n--) *p++ = *q++; return d; }

#define MAXSIG 20000
#define MAXHIT 500
#define ID_SCAN 101
#define ID_STARTUP 102
#define ID_QUAR 103
#define ID_RESTORE 104
#define ID_STOP 105
#define WM_DONE (WM_APP + 1)

static HWND win, list, status;
static volatile LONG stop, busy;
static BYTE sigs[MAXSIG][32];
static int nsigs, nhit, scanned, view; /* view: 0 = scan results, 1 = other */
static char hits[MAXHIT][MAX_PATH], root[MAX_PATH], home[MAX_PATH], qdir[MAX_PATH];

static void Line(const char *s) { SendMessageA(list, LB_ADDSTRING, 0, (LPARAM)s); }
static void Status(const char *s) { SetWindowTextA(status, s); }
static void Clear(int v) { view = v; nhit = 0; SendMessageA(list, LB_RESETCONTENT, 0, 0); }

static BOOL Join(char *out, const char *dir, const char *name)
{
    int n = lstrlenA(dir);
    if (n + lstrlenA(name) + 2 > MAX_PATH) return FALSE;
    if (out != dir) lstrcpyA(out, dir);
    if (n && out[n - 1] != '\\') out[n++] = '\\';
    lstrcpyA(out + n, name);
    return TRUE;
}

static int Hex(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    c |= 32;
    return (c >= 'a' && c <= 'f') ? c - 'a' + 10 : -1;
}

static void LoadSigs(void)
{
    char path[MAX_PATH], line[65];
    DWORD got; char c; int n = 0, k;
    HANDLE f;
    if (!Join(path, home, "signatures.txt")) return;
    f = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (f == INVALID_HANDLE_VALUE) return;
    for (;;) {
        BOOL more = ReadFile(f, &c, 1, &got, NULL) && got;
        if (more && c != '\n') { if (n < 64) line[n++] = c; continue; }
        if (n == 64 && nsigs < MAXSIG) {
            for (k = 0; k < 32; k++) {
                int a = Hex(line[k * 2]), b = Hex(line[k * 2 + 1]);
                if (a < 0 || b < 0) break;
                sigs[nsigs][k] = (BYTE)(a * 16 + b);
            }
            if (k == 32) nsigs++;
        }
        n = 0;
        if (!more) break;
    }
    CloseHandle(f);
}

static const char *Classify(const char *path, const char *name)
{
    static const char a[] = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR", b[] = "-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
    BYTE buf[4096], h[32]; DWORD got, total = 0; SHA256 sha; int i, k, eicar = 0;
    HANDLE f = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (f != INVALID_HANDLE_VALUE) {
        ShaStart(&sha);
        while (ReadFile(f, buf, sizeof buf, &got, NULL) && got) {
            if (!total && got >= 68 && got <= 128) {
                for (i = 0; i < sizeof a - 1 && buf[i] == (BYTE)a[i]; i++) ;
                for (k = 0; k < sizeof b - 1 && buf[sizeof a - 1 + k] == (BYTE)b[k]; k++) ;
                eicar = i == sizeof a - 1 && k == sizeof b - 1;
            }
            total += got;
            ShaAdd(&sha, buf, got);
        }
        CloseHandle(f);
        if (eicar) return "EICAR test file";
        ShaEnd(&sha, h);
        for (i = 0; i < nsigs; i++) {
            for (k = 0; k < 32 && sigs[i][k] == h[k]; k++) ;
            if (k == 32) return "Known malware";
        }
    }
    return lstrcmpiA(name, "autorun.inf") ? NULL : "Suspicious autorun.inf";
}

static void Walk(const char *dir, int depth)
{
    WIN32_FIND_DATAA fd; HANDLE h; char path[MAX_PATH], row[MAX_PATH + 40];
    if (depth > 32 || !Join(path, dir, "*.*")) return;
    h = FindFirstFileA(path, &fd);
    if (h == INVALID_HANDLE_VALUE) return;
    do {
        if (!lstrcmpA(fd.cFileName, ".") || !lstrcmpA(fd.cFileName, "..") || !Join(path, dir, fd.cFileName)) continue;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            if (lstrcmpiA(path, qdir)) Walk(path, depth + 1);
        } else {
            const char *what = Classify(path, fd.cFileName);
            if (!(++scanned % 20)) Status(path);
            if (what && nhit < MAXHIT) {
                lstrcpyA(hits[nhit++], path);
                wsprintfA(row, "%s:  %s", what, path);
                Line(row);
            }
        }
    } while (!stop && FindNextFileA(h, &fd));
    FindClose(h);
}

static DWORD WINAPI ScanThread(LPVOID unused)
{
    Walk(root, 0);
    PostMessageA(win, WM_DONE, 0, 0);
    return 0;
}

static void Scan(void)
{
    BROWSEINFOA bi = {0}; LPITEMIDLIST pidl; DWORD tid;
    bi.hwndOwner = win; bi.lpszTitle = "Choose a folder or drive to scan"; bi.ulFlags = BIF_RETURNONLYFSDIRS;
    pidl = SHBrowseForFolderA(&bi);
    if (!pidl) return;
    if (SHGetPathFromIDListA(pidl, root)) {
        Clear(0); scanned = 0; stop = 0; busy = 1;
        CloseHandle(CreateThread(NULL, 0, ScanThread, NULL, 0, &tid)); /* 9x needs the thread id argument */
    }
    CoTaskMemFree(pidl);
}

static void RunKey(HKEY top, const char *sub, const char *label)
{
    HKEY k; DWORD i, nlen, dlen, type; char name[128], data[512], row[800];
    if (RegOpenKeyExA(top, sub, 0, KEY_READ, &k)) return;
    for (i = 0; ; i++) {
        LONG r;
        nlen = sizeof name; dlen = sizeof data - 1;
        r = RegEnumValueA(k, i, name, &nlen, NULL, &type, (BYTE *)data, &dlen);
        if (r == ERROR_NO_MORE_ITEMS) break;
        if (r || (type != REG_SZ && type != REG_EXPAND_SZ)) continue;
        data[dlen] = 0;
        wsprintfA(row, "%s: %s = %s", label, name, data);
        Line(row);
    }
    RegCloseKey(k);
}

static void Startup(void)
{
    Clear(1);
    RunKey(HKEY_LOCAL_MACHINE, "Software\\Microsoft\\Windows\\CurrentVersion\\Run", "Run");
    RunKey(HKEY_LOCAL_MACHINE, "Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce", "RunOnce");
    RunKey(HKEY_LOCAL_MACHINE, "Software\\Microsoft\\Windows\\CurrentVersion\\RunServices", "RunServices");
    RunKey(HKEY_CURRENT_USER, "Software\\Microsoft\\Windows\\CurrentVersion\\Run", "Your Run");
    Status("Startup entries. Also look in Start > Programs > StartUp and in WIN.INI (run=, load=).");
}

/* Every byte XORed so the file cannot run. Never overwrites. */
static BOOL XorCopy(const char *from, const char *to)
{
    BYTE buf[4096]; DWORD got, put, i; BOOL ok = FALSE;
    HANDLE in = CreateFileA(from, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL), out;
    if (in == INVALID_HANDLE_VALUE) return FALSE;
    out = CreateFileA(to, GENERIC_WRITE, 0, NULL, CREATE_NEW, 0, NULL);
    if (out != INVALID_HANDLE_VALUE) {
        for (;;) {
            if (!ReadFile(in, buf, sizeof buf, &got, NULL)) break;
            if (!got) { ok = TRUE; break; }
            for (i = 0; i < got; i++) buf[i] ^= 0x5A;
            if (!WriteFile(out, buf, got, &put, NULL) || put != got) break;
        }
        CloseHandle(out);
        if (!ok) DeleteFileA(to);
    }
    CloseHandle(in);
    return ok;
}

/* Each quarantined file is N.qtn, with its original path in N.txt. */
static void Quarantine(void)
{
    char data[MAX_PATH], note[MAX_PATH], name[32];
    int sel = (int)SendMessageA(list, LB_GETCURSEL, 0, 0), n;
    DWORD put; HANDLE f;
    if (view != 0 || sel < 0 || sel >= nhit || !hits[sel][0]) { Status("Scan, then click a result first."); return; }
    CreateDirectoryA(qdir, NULL);
    for (n = 1; n < 10000; n++) {
        wsprintfA(name, "%d.txt", n);
        Join(note, qdir, name);
        if (GetFileAttributesA(note) == 0xFFFFFFFF) break;
    }
    wsprintfA(name, "%d.qtn", n);
    Join(data, qdir, name);
    f = CreateFileA(note, GENERIC_WRITE, 0, NULL, CREATE_NEW, 0, NULL);
    if (f == INVALID_HANDLE_VALUE) { Status("Cannot write to the quarantine folder."); return; }
    WriteFile(f, hits[sel], lstrlenA(hits[sel]), &put, NULL);
    CloseHandle(f);
    if (XorCopy(hits[sel], data) && DeleteFileA(hits[sel])) { hits[sel][0] = 0; Status("Moved to quarantine."); }
    else { DeleteFileA(data); DeleteFileA(note); Status("Could not move it (in use or read-only)."); }
}

static void Restore(void)
{
    char pattern[MAX_PATH], note[MAX_PATH], data[MAX_PATH], orig[MAX_PATH];
    WIN32_FIND_DATAA fd; HANDLE h, f; DWORD got; int done = 0, failed = 0;
    if (MessageBoxA(win, "Put every quarantined file back where it was?", "Vintage Antivirus Lite", MB_YESNO | MB_ICONWARNING) != IDYES) return;
    Join(pattern, qdir, "*.txt");
    h = FindFirstFileA(pattern, &fd);
    if (h != INVALID_HANDLE_VALUE) {
        do {
            Join(note, qdir, fd.cFileName);
            f = CreateFileA(note, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
            if (f == INVALID_HANDLE_VALUE) continue;
            got = 0;
            ReadFile(f, orig, sizeof orig - 1, &got, NULL);
            orig[got] = 0;
            CloseHandle(f);
            lstrcpyA(data, note);
            lstrcpyA(data + lstrlenA(data) - 4, ".qtn");
            if (XorCopy(data, orig)) { DeleteFileA(data); DeleteFileA(note); done++; }
            else failed++;
        } while (FindNextFileA(h, &fd));
        FindClose(h);
    }
    wsprintfA(orig, "Restored %d file(s), %d failed.", done, failed);
    Status(orig);
}

static HWND Child(const char *cls, const char *text, DWORD style, int x, int y, int w, int h, int id)
{
    HWND c = CreateWindowExA(0, cls, text, WS_CHILD | WS_VISIBLE | style, x, y, w, h, win,
                             (HMENU)(INT_PTR)id, GetModuleHandleA(NULL), NULL);
    SendMessageA(c, WM_SETFONT, (WPARAM)GetStockObject(DEFAULT_GUI_FONT), TRUE);
    return c;
}

static LRESULT CALLBACK Proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    static const char *labels[] = { "Scan folder...", "Check startup", "Quarantine", "Restore all", "Stop" };
    int i;
    switch (m) {
    case WM_CREATE:
        win = h;
        for (i = 0; i < 5; i++) Child("BUTTON", labels[i], BS_PUSHBUTTON, 8 + i * 118, 8, 112, 26, ID_SCAN + i);
        list = Child("LISTBOX", "", WS_BORDER | WS_VSCROLL | WS_HSCROLL | LBS_NOINTEGRALHEIGHT, 8, 42, 584, 310, 1);
        SendMessageA(list, LB_SETHORIZONTALEXTENT, 1600, 0);
        status = Child("STATIC", "Ready. Offline scanner.", SS_NOPREFIX, 8, 358, 584, 18, 2);
        return 0;
    case WM_COMMAND:
        if (LOWORD(w) == ID_STOP) stop = 1;
        else if (busy) return 0;
        else if (LOWORD(w) == ID_SCAN) Scan();
        else if (LOWORD(w) == ID_STARTUP) Startup();
        else if (LOWORD(w) == ID_QUAR) Quarantine();
        else if (LOWORD(w) == ID_RESTORE) Restore();
        return 0;
    case WM_DONE: {
        char s[128];
        busy = 0;
        wsprintfA(s, "%s: %d files checked, %d flagged, %d signatures.", stop ? "Stopped" : "Done", scanned, nhit, nsigs);
        Status(s);
        return 0; }
    case WM_DESTROY: PostQuitMessage(0); return 0;
    }
    return DefWindowProcA(h, m, w, l);
}

void Entry(void)
{
    WNDCLASSA wc = {0}; MSG msg; HWND h; char *p;
    RECT r = { 0, 0, 600, 382 };
    GetModuleFileNameA(NULL, home, MAX_PATH);
    for (p = home + lstrlenA(home); p > home && *p != '\\'; p--) ;
    *p = 0;
    Join(qdir, home, "Quarantine");
    LoadSigs();
    wc.lpfnWndProc = Proc; wc.hInstance = GetModuleHandleA(NULL); wc.lpszClassName = "VintageLite";
    wc.hbrBackground = (HBRUSH)(COLOR_BTNFACE + 1); wc.hCursor = LoadCursorA(NULL, IDC_ARROW);
    wc.hIcon = LoadIconA(wc.hInstance, MAKEINTRESOURCEA(1));
    RegisterClassA(&wc);
    AdjustWindowRect(&r, WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX, FALSE);
    h = CreateWindowExA(0, "VintageLite", "Vintage Antivirus Lite (Windows 95/98)", WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX,
                        CW_USEDEFAULT, CW_USEDEFAULT, r.right - r.left, r.bottom - r.top, NULL, NULL, wc.hInstance, NULL);
    ShowWindow(h, SW_SHOWNORMAL);
    while (GetMessageA(&msg, NULL, 0, 0) > 0)
        if (!IsDialogMessageA(h, &msg)) { TranslateMessage(&msg); DispatchMessageA(&msg); }
    ExitProcess(0);
}
