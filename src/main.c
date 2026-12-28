/* Vintage Antivirus: main window. The other modules are included below. */
#include "common.h"
#include <dbt.h>
#include <urlmon.h>
#include "system.h"
#include "update.h"

#define ID_QUICK 101
#define ID_FOLDER 102
#define ID_STARTUP 103
#define ID_QUAR 104
#define ID_SHOWQ 105
#define ID_RESTORE 106
#define ID_STOP 107
#define WM_DONE (WM_APP + 1)
#define WM_THREAT (WM_APP + 2)
#define WM_TRAY (WM_APP + 3)
#define ID_DASH 108
#define ID_RT 109
#define ID_HARDEN 110
#define ID_UNDO 111
#define ID_COMODO 112
#define ID_OPEN 113
#define ID_EXIT 114
#define ID_UPDATE 115
#define MAXSIG 20000
#define XORKEY 0x5A

static HWND win, list, status;
static volatile LONG stop, busy;
static int view; /* 0 = scan results, 1 = startup, 2 = quarantine, 3 = dashboard */
static volatile LONG realtime;
static DWORD blocked;
static NOTIFYICONDATAW tray;
static DWORD scanned, found, skipped;
static BYTE (*sigs)[32];
static int nsigs;
static WCHAR roots[2][PATHLEN];
static int nroots;

#include "scanner.h"
#include "startup.h"
#include "quarantine.h"
#include "monitor.h"
#include "dashboard.h"

/* ---- window ---- */

static void Column(int i, const WCHAR *title, int width)
{
    LVCOLUMNW c = {0};
    c.mask = LVCF_TEXT | LVCF_WIDTH; c.pszText = (WCHAR *)title; c.cx = width;
    SendMessageW(list, LVM_INSERTCOLUMNW, i, (LPARAM)&c);
}

static void Command(int id)
{
    if (id == ID_STOP) { stop = 1; return; }
    if (id == ID_EXIT) { DestroyWindow(win); return; }
    if (id == ID_OPEN) { ShowWindow(win, SW_SHOWNORMAL); SetForegroundWindow(win); return; }
    if (busy) { Status(L"A scan is running. Press Stop first."); return; }
    if (id == ID_QUICK) {
        /* Your profile (which includes Temp): where most junk lands. */
        nroots = SHGetFolderPathW(NULL, CSIDL_PROFILE, NULL, 0, roots[0]) == S_OK;
        StartScan();
    } else if (id == ID_FOLDER) {
        BROWSEINFOW bi = {0}; LPITEMIDLIST pidl;
        bi.hwndOwner = win; bi.lpszTitle = L"Choose a folder or drive to scan";
        bi.ulFlags = BIF_RETURNONLYFSDIRS;
        pidl = SHBrowseForFolderW(&bi);
        if (!pidl) return;
        if (SHGetPathFromIDListW(pidl, roots[0])) { nroots = 1; StartScan(); }
        CoTaskMemFree(pidl);
    } else if (id == ID_STARTUP) Startup();
    else if (id == ID_QUAR) Quarantine();
    else if (id == ID_SHOWQ) ShowQuarantine();
    else if (id == ID_RESTORE) Restore();
    else if (id == ID_DASH) { ShowList(3); Status(L"Ready."); }
    else if (id == ID_RT) SetRealtime(!realtime);
    else if (id == ID_UPDATE) { Status(L"Checking for updates..."); CheckForUpdate(win); }
    else if (id == ID_COMODO) { if (!OpenComodo(win)) Status(L"Comodo's program was not found."); }
    else if (id == ID_HARDEN) {
        if (MessageBoxW(win, L"This will:\n- turn off AutoRun on all drives\n- turn off Remote Desktop and Remote Assistance\n"
                L"- limit anonymous network access\n- disable Remote Registry, Messenger, UPnP and Telnet\n\n"
                L"You can reverse it with Undo. Continue?", L"Vintage Antivirus", MB_YESNO | MB_ICONQUESTION) != IDYES) return;
        Status(Harden() ? L"Some changes failed. Run Vintage Antivirus as an administrator." : L"Protections applied. Restart to finish.");
        InvalidateRect(win, NULL, TRUE);
    } else if (id == ID_UNDO) {
        Unharden();
        Status(L"Previous settings restored. Restart to finish.");
        InvalidateRect(win, NULL, TRUE);
    }
}

static LRESULT CALLBACK Proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    static const struct { int id; const WCHAR *text; } buttons[] = {
        { ID_QUICK, L"Quick scan" }, { ID_FOLDER, L"Scan folder..." }, { ID_STARTUP, L"Check startup" },
        { ID_QUAR, L"Quarantine selected" }, { ID_SHOWQ, L"View quarantine" }, { ID_RESTORE, L"Restore selected" },
        { ID_STOP, L"Stop scan" }, { ID_DASH, L"Dashboard" } };
    int i;
    switch (m) {
    case WM_CREATE:
        win = h;
        Child(h, L"BUTTON", buttons[7].text, BS_PUSHBUTTON, 12, 76, 140, 27, buttons[7].id);
        for (i = 0; i < 7; i++) Child(h, L"BUTTON", buttons[i].text, BS_PUSHBUTTON, 12, 110 + i * 34, 140, 27, buttons[i].id);
        Child(h, L"BUTTON", L"Turn off", BS_PUSHBUTTON, 622, 98, 120, 27, ID_RT);
        Child(h, L"BUTTON", L"Protect", BS_PUSHBUTTON, 622, 166, 120, 27, ID_HARDEN);
        Child(h, L"BUTTON", L"Undo", BS_PUSHBUTTON, 622, 196, 120, 27, ID_UNDO);
        Child(h, L"BUTTON", L"Open Comodo", BS_PUSHBUTTON, 622, 262, 120, 27, ID_COMODO);
        Child(h, L"BUTTON", L"Update now", BS_PUSHBUTTON, 622, 344, 120, 27, ID_UPDATE);
        list = Child(h, WC_LISTVIEWW, L"", LVS_REPORT | LVS_SHOWSELALWAYS | WS_BORDER, 166, 72, 600, 370, 1);
        ListView_SetExtendedListViewStyle(list, LVS_EX_FULLROWSELECT | LVS_EX_GRIDLINES);
        Column(0, L"Item", 210); Column(1, L"Location", 520);
        status = Child(h, STATUSCLASSNAMEW, L"Ready.", 0, 0, 0, 0, 0, 2);
        return 0;
    case WM_PAINT: {
        PAINTSTRUCT ps; HDC dc = BeginPaint(h, &ps); RECT r; HBRUSH side = CreateSolidBrush(RGB(117, 150, 224));
        GetClientRect(h, &r);
        DrawBanner(dc, r.right, 62, L"Vintage Antivirus", L"Scan, check startup, quarantine");
        r.top = 62; r.right = 164;
        FillRect(dc, &r, side);
        DeleteObject(side);
        if (view == 3) Dashboard(dc);
        EndPaint(h, &ps);
        return 0; }
    case WM_THREAT: {
        /* Signature and EICAR hits are quarantined at once. They can be restored later. */
        const WCHAR *src = (const WCHAR *)l;
        WCHAR dir[PATHLEN], msg[PATHLEN + 80];
        BOOL ok;
        if (GetFileAttributesW(src) == INVALID_FILE_ATTRIBUTES) return 0;
        ok = QuarDir(dir) && MoveToQuarantine(src, dir, blocked);
        blocked++;
        wsprintfW(msg, L"%s %s: %.180s", ok ? L"Quarantined" : L"Found but could not move", (const WCHAR *)w, src);
        Status(msg);
        Balloon(msg);
        if (view == 3) InvalidateRect(h, NULL, TRUE);
        return 0; }
    case WM_TIMER: CheckForUpdate(h); return 0;
    case WM_UPDATED:
        if (w == UP_FAILED) Status(L"Update check failed. It will be tried again later.");
        else {
            LoadSigs();
            SecurityCenter(realtime, UpToDate(), FALSE);
            Status(w == UP_CURRENT ? L"Vintage Antivirus is up to date." : L"Update installed.");
            if (view == 3) InvalidateRect(h, NULL, TRUE);
        }
        if (w == UP_PROGRAM && !busy) {
            /* Restart into the new program. */
            WCHAR exe[PATHLEN], cmd[PATHLEN + 16]; STARTUPINFOW si = { sizeof si }; PROCESS_INFORMATION pi;
            GetModuleFileNameW(NULL, exe, PATHLEN);
            wsprintfW(cmd, L"\"%s\"%s", exe, IsWindowVisible(h) ? L"" : L" /tray");
            DestroyWindow(h);
            if (CreateProcessW(exe, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) { CloseHandle(pi.hThread); CloseHandle(pi.hProcess); }
        }
        return 0;
    case WM_DEVICECHANGE:
        /* A USB stick or disc arrived: warn if it carries autorun.inf. */
        if (w == DBT_DEVICEARRIVAL && ((DEV_BROADCAST_HDR *)l)->dbch_devicetype == DBT_DEVTYP_VOLUME) {
            DWORD mask = ((DEV_BROADCAST_VOLUME *)l)->dbcv_unitmask; int d;
            WCHAR inf[] = L"A:\\autorun.inf";
            for (d = 0; d < 26; d++) {
                inf[0] = (WCHAR)(L'A' + d);
                if ((mask >> d & 1) && GetFileAttributesW(inf) != INVALID_FILE_ATTRIBUTES)
                    Balloon(L"The new drive has an autorun.inf. Scan it before opening anything.");
            }
        }
        return TRUE;
    case WM_TRAY:
        if (l == WM_LBUTTONDBLCLK) Command(ID_OPEN);
        else if (l == WM_RBUTTONUP) {
            HMENU menu = CreatePopupMenu(); POINT p;
            AppendMenuW(menu, MF_STRING, ID_OPEN, L"Open Vintage Antivirus");
            AppendMenuW(menu, MF_STRING, ID_EXIT, L"Exit (turns protection off)");
            GetCursorPos(&p); SetForegroundWindow(h);
            TrackPopupMenu(menu, 0, p.x, p.y, 0, h, NULL);
            DestroyMenu(menu);
        }
        return 0;
    case WM_CLOSE: ShowWindow(h, SW_HIDE); return 0; /* stays in the tray */
    case WM_COMMAND: Command(LOWORD(w)); return 0;
    case WM_DONE: {
        WCHAR s[256];
        busy = 0;
        wsprintfW(s, L"%s. %u files checked, %u flagged, %u skipped. %d signatures loaded.",
                  stop ? L"Stopped" : L"Scan complete", scanned, found, skipped, nsigs);
        Status(s);
        return 0; }
    case WM_DESTROY:
        stop = 1; realtime = 0;
        SecurityCenter(FALSE, UpToDate(), FALSE);
        Shell_NotifyIconW(NIM_DELETE, &tray);
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(h, m, w, l);
}

void Entry(void)
{
    WNDCLASSW wc = {0}; MSG msg; HWND h;
    RECT r = { 0, 0, 778, 472 };
    INITCOMMONCONTROLSEX ic = { sizeof ic, ICC_LISTVIEW_CLASSES | ICC_BAR_CLASSES };
    InitCommonControlsEx(&ic);
    CoInitialize(NULL);
    CoInitializeSecurity(NULL, -1, NULL, NULL, RPC_C_AUTHN_LEVEL_DEFAULT, RPC_C_IMP_LEVEL_IMPERSONATE, NULL, EOAC_NONE, NULL);
    if (Contains(GetCommandLineW(), L" /uninstall")) {
        HKEY k;
        Unharden();
        SecurityCenter(FALSE, FALSE, TRUE);
        if (!RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"Software\\Microsoft\\Windows\\CurrentVersion\\Run", 0, KEY_SET_VALUE, &k)) {
            RegDeleteValueW(k, L"VintageAntivirus");
            RegCloseKey(k);
        }
        MessageBoxW(NULL, L"Protection, startup entry and Security Center registration removed. You can now delete the Vintage Antivirus folder.", L"Vintage Antivirus", MB_OK);
        ExitProcess(0);
    }
    if (FindWindowW(L"VintageAV", NULL)) { ShowWindow(FindWindowW(L"VintageAV", NULL), SW_SHOWNORMAL); ExitProcess(0); }
    LoadSigs();
    wc.lpfnWndProc = Proc; wc.hInstance = GetModuleHandleW(NULL); wc.lpszClassName = L"VintageAV";
    wc.hbrBackground = (HBRUSH)(COLOR_BTNFACE + 1); wc.hCursor = LoadCursorW(NULL, IDC_ARROW);
    wc.hIcon = LoadIconW(wc.hInstance, MAKEINTRESOURCEW(1));
    RegisterClassW(&wc);
    AdjustWindowRect(&r, WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX, FALSE);
    h = CreateWindowW(L"VintageAV", L"Vintage Antivirus", WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX | WS_CLIPCHILDREN,
                      CW_USEDEFAULT, CW_USEDEFAULT, r.right - r.left, r.bottom - r.top, NULL, NULL, wc.hInstance, NULL);
    tray.cbSize = NOTIFYICONDATAW_V2_SIZE; tray.hWnd = h; tray.uID = 1;
    tray.uFlags = NIF_ICON | NIF_MESSAGE | NIF_TIP; tray.uCallbackMessage = WM_TRAY;
    tray.hIcon = wc.hIcon; lstrcpyW(tray.szTip, L"Vintage Antivirus");
    Shell_NotifyIconW(NIM_ADD, &tray);
    ShowList(3);
    SetRealtime(TRUE);
    CheckForUpdate(h);
    SetTimer(h, 1, 4 * 60 * 60 * 1000, NULL);
    if (!Contains(GetCommandLineW(), L" /tray")) ShowWindow(h, SW_SHOWNORMAL);
    while (GetMessageW(&msg, NULL, 0, 0) > 0)
        if (!IsDialogMessageW(h, &msg)) { TranslateMessage(&msg); DispatchMessageW(&msg); }
    ExitProcess(0);
}
