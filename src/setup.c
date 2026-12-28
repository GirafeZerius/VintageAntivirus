/* Vintage Antivirus setup, with an optional download of the BonziBuddy-style voice. */
#include "common.h"
#include <urlmon.h>
#include <prsht.h>
#include "wizard.h"

#define WM_DONE (WM_APP + 1)

static HWND page, status;
static int wantVoice, wantStartup = 1, result, installing;
static WCHAR dir[PATHLEN];

/* Microsoft's own installers, as archived from activex.microsoft.com in 2001.
   The SHA-1 values are the ones the Internet Archive recorded for those captures. */
static const struct { const WCHAR *file, *url, *sha1; } voice[] = {
    { L"spchapi.exe",
      L"https://web.archive.org/web/20010815095509id_/http://activex.microsoft.com/activex/controls/sapi/spchapi.exe",
      L"PFJBEVVKWH6F2ANGMHWQZX7ULKEKWKWO" },
    { L"tv_enua.exe",
      L"https://web.archive.org/web/20010604002813id_/http://activex.microsoft.com/activex/controls/agent2/tv_enua.exe",
      L"EIWMJEQBVIDDCPKNGWTCYXKJJL2J2GSW" },
};

static void Status(const WCHAR *s) { SetWindowTextW(status, s); }

static BOOL Matches(const WCHAR *path, const WCHAR *want)
{
    static const WCHAR abc[] = L"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    BYTE h[20]; DWORD acc = 0; int bits = 0, i, o = 0; WCHAR text[33];
    if (!HashFile(path, CALG_SHA1, h, 20)) return FALSE;
    for (i = 0; i < 20; i++) {
        acc = (acc << 8) | h[i]; bits += 8;
        while (bits >= 5) { bits -= 5; text[o++] = abc[(acc >> bits) & 31]; }
    }
    text[o] = 0;
    return lstrcmpW(text, want) == 0;
}

/* Use a copy next to the setup if there is one, otherwise download it. Run only if the hash matches. */
static BOOL InstallVoice(int i)
{
    WCHAR here[PATHLEN], path[PATHLEN], temp[MAX_PATH], msg[256], cmd[PATHLEN + 4], *slash;
    STARTUPINFOW si = { sizeof si }; PROCESS_INFORMATION pi; DWORD code = 1;
    GetModuleFileNameW(NULL, here, PATHLEN);
    for (slash = here + lstrlenW(here); slash > here && *slash != L'\\'; slash--) ;
    slash[1] = 0;
    Join(path, here, voice[i].file);
    if (GetFileAttributesW(path) == INVALID_FILE_ATTRIBUTES) {
        GetTempPathW(MAX_PATH, temp);
        Join(path, temp, voice[i].file);
        wsprintfW(msg, L"Downloading %s...", voice[i].file);
        Status(msg);
        if (URLDownloadToFileW(NULL, voice[i].url, path, 0, NULL) != S_OK) return FALSE;
    }
    if (!Matches(path, voice[i].sha1)) return FALSE;
    wsprintfW(msg, L"Installing %s...", voice[i].file);
    Status(msg);
    wsprintfW(cmd, L"\"%s\"", path);
    if (!CreateProcessW(path, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) return FALSE;
    WaitForSingleObject(pi.hProcess, INFINITE);
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    return code == 0;
}

static BOOL Extract(int id, const WCHAR *path)
{
    HRSRC r = FindResourceW(NULL, MAKEINTRESOURCEW(id), RT_RCDATA);
    DWORD size, put = 0; void *data; HANDLE f;
    if (!r) return FALSE;
    size = SizeofResource(NULL, r);
    data = LockResource(LoadResource(NULL, r));
    f = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    if (f == INVALID_HANDLE_VALUE) return FALSE;
    WriteFile(f, data, size, &put, NULL);
    CloseHandle(f);
    return put == size;
}

static void Shortcut(const WCHAR *target)
{
    IShellLinkW *link; IPersistFile *file; WCHAR dir[MAX_PATH], lnk[PATHLEN];
    if (SHGetFolderPathW(NULL, CSIDL_COMMON_PROGRAMS, NULL, 0, dir) != S_OK) return;
    Join(lnk, dir, L"Vintage Antivirus.lnk");
    if (CoCreateInstance(&CLSID_ShellLink, NULL, CLSCTX_INPROC_SERVER, &IID_IShellLinkW, (void **)&link) != S_OK) return;
    link->lpVtbl->SetPath(link, target);
    if (link->lpVtbl->QueryInterface(link, &IID_IPersistFile, (void **)&file) == S_OK) {
        file->lpVtbl->Save(file, lnk, TRUE);
        file->lpVtbl->Release(file);
    }
    link->lpVtbl->Release(link);
}

#define UNINSTALL L"Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\VintageAntivirus"
#define RUNKEY L"Software\\Microsoft\\Windows\\CurrentVersion\\Run"

static void SetString(const WCHAR *key, const WCHAR *name, const WCHAR *value)
{
    HKEY k;
    if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, key, 0, NULL, 0, KEY_SET_VALUE, NULL, &k, NULL)) return;
    RegSetValueExW(k, name, 0, REG_SZ, (BYTE *)value, (lstrlenW(value) + 1) * sizeof(WCHAR));
    RegCloseKey(k);
}

static void Step(int percent, const WCHAR *text)
{
    SendDlgItemMessageW(page, IDC_BAR, PBM_SETPOS, percent, 0);
    Status(text);
}

static int repair;

/* Closing Vintage Antivirus's window only hides it in the tray, so end the process. */
static void StopRunning(void)
{
    HWND w; int tries;
    for (tries = 0; tries < 3 && (w = FindWindowW(L"VintageAV", NULL)) != NULL; tries++) {
        DWORD pid = 0; HANDLE p;
        GetWindowThreadProcessId(w, &pid);
        p = OpenProcess(PROCESS_TERMINATE | SYNCHRONIZE, FALSE, pid);
        if (!p) return;
        TerminateProcess(p, 0);
        WaitForSingleObject(p, 5000);
        CloseHandle(p);
    }
}

/* Moves the old program aside (allowed even if it is still running) and clears update leftovers. */
static void ClearOld(const WCHAR *exe)
{
    WCHAR other[PATHLEN];
    if (Join(other, dir, L"vintage.new")) DeleteFileW(other);
    if (Join(other, dir, L"signatures.new")) DeleteFileW(other);
    if (Join(other, dir, L"vintage.old")) {
        SetFileAttributesW(exe, FILE_ATTRIBUTE_NORMAL);
        MoveFileExW(exe, other, MOVEFILE_REPLACE_EXISTING);
    }
}

/* An earlier install is found through its uninstall entry: "folder\vintage.exe" /uninstall */
static void FindInstalled(void)
{
    HKEY k; WCHAR cmd[PATHLEN], *end; DWORD len = sizeof cmd - sizeof(WCHAR), type;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, UNINSTALL, 0, KEY_READ, &k)) return;
    if (!RegQueryValueExW(k, L"UninstallString", NULL, &type, (BYTE *)cmd, &len) && type == REG_SZ) {
        cmd[len / sizeof(WCHAR)] = 0;
        for (end = cmd + 1; cmd[0] == L'"' && *end && *end != L'"'; end++) ;
        if (cmd[0] == L'"' && *end == L'"') {
            while (end > cmd + 1 && *end != L'\\') end--;
            *end = 0;
            if (lstrlenW(cmd + 1) > 3) { lstrcpynW(dir, cmd + 1, PATHLEN - 32); repair = 1; }
        }
    }
    RegCloseKey(k);
}

static DWORD WINAPI Install(LPVOID unused)
{
    WCHAR exe[PATHLEN], sig[PATHLEN], cmd[PATHLEN + 16];
    CoInitialize(NULL);
    result = 0; /* 0 failed, 1 ok, 2 ok but voice failed */
    Step(10, L"Copying Vintage Antivirus...");
    StopRunning();
    CreateDirectoryW(dir, NULL);
    if (Join(exe, dir, L"vintage.exe")) ClearOld(exe);
    if (Join(exe, dir, L"vintage.exe") && Join(sig, dir, L"signatures.txt") && Extract(1, exe)) {
        /* Keep a signature list the user has already added to. */
        if (GetFileAttributesW(sig) == INVALID_FILE_ATTRIBUTES) Extract(2, sig);
        Step(40, L"Creating shortcuts...");
        Shortcut(exe);
        if (wantStartup) {
            wsprintfW(cmd, L"\"%s\" /tray", exe);
            SetString(RUNKEY, L"VintageAntivirus", cmd);
        }
        SetString(UNINSTALL, L"DisplayName", L"Vintage Antivirus");
        SetString(UNINSTALL, L"DisplayVersion", L"1.0");
        SetString(UNINSTALL, L"Publisher", L"Vintage Antivirus");
        wsprintfW(cmd, L"\"%s\" /uninstall", exe);
        SetString(UNINSTALL, L"UninstallString", cmd);
        result = 1;
    }
    Step(60, L"Finishing...");
    if (result && wantVoice && !(InstallVoice(0) && InstallVoice(1))) result = 2;
    Step(100, L"Done.");
    CoUninitialize();
    PostMessageW(page, WM_DONE, 0, 0);
    return 0;
}

static void SidePanel(HWND h)
{
    PAINTSTRUCT ps; HDC dc = BeginPaint(h, &ps);
    TRIVERTEX v[2] = { {0, 0, 0x0000, 0x5300, 0xE500, 0}, {0, 0, 0x7500, 0x9600, 0xE000, 0} };
    GRADIENT_RECT g = { 0, 1 };
    RECT r, side = { 0, 0, 105, 0 };
    GetClientRect(h, &r);
    MapDialogRect(h, &side);
    v[1].x = side.right; v[1].y = r.bottom;
    GradientFill(dc, v, 2, &g, 1, GRADIENT_FILL_RECT_V);
    SetBkMode(dc, TRANSPARENT);
    SetTextColor(dc, RGB(255, 255, 255));
    SelectObject(dc, GetStockObject(DEFAULT_GUI_FONT));
    TextOutW(dc, 16, 16, L"Vintage Antivirus", lstrlenW(L"Vintage Antivirus"));
    EndPaint(h, &ps);
}

static void Browse(HWND h)
{
    BROWSEINFOW bi = {0}; LPITEMIDLIST pidl; WCHAR chosen[MAX_PATH];
    bi.hwndOwner = h; bi.lpszTitle = L"Choose where to install. A \"Vintage Antivirus\" folder is created there.";
    bi.ulFlags = BIF_RETURNONLYFSDIRS;
    pidl = SHBrowseForFolderW(&bi);
    if (!pidl) return;
    if (SHGetPathFromIDListW(pidl, chosen) && Join(dir, chosen, L"Vintage Antivirus")) SetDlgItemTextW(h, IDC_PATH, dir);
    CoTaskMemFree(pidl);
}

static INT_PTR CALLBACK Page(HWND h, UINT m, WPARAM w, LPARAM l)
{
    int id = (int)GetWindowLongPtrW(h, GWLP_USERDATA);
    HWND sheet = GetParent(h);
    switch (m) {
    case WM_INITDIALOG:
        id = (int)((PROPSHEETPAGEW *)l)->lParam;
        SetWindowLongPtrW(h, GWLP_USERDATA, id);
        if (id == IDD_WELCOME || id == IDD_FINISH) {
            static HFONT title;
            if (!title) title = CreateFontW(-16, 0, 0, 0, FW_BOLD, 0, 0, 0, DEFAULT_CHARSET, 0, 0, 0, 0, L"Tahoma");
            SendDlgItemMessageW(h, IDC_TITLE, WM_SETFONT, (WPARAM)title, TRUE);
        }
        if (id == IDD_LICENSE)
            SetDlgItemTextW(h, IDC_TEXT, L"Vintage Antivirus is provided as is, without any warranty.\r\n\r\n"
                L"It cannot detect every threat and does not replace security updates or a firewall. "
                L"Real-time protection checks files after they are written.\r\n\r\n"
                L"Vintage Antivirus can move files into quarantine. You can restore them from the quarantine view.\r\n\r\n"
                L"The optional voice files are Microsoft's and are covered by Microsoft's own licence.");
        if (id == IDD_WELCOME && repair) {
            SetDlgItemTextW(h, IDC_TITLE, L"Repair Vintage Antivirus");
            SetDlgItemTextW(h, IDC_TEXT, L"Vintage Antivirus is already installed. Setup will close it and install it again.\n\n"
                L"Your signature list and quarantined files are kept.\n\nClick Next to repair, or Cancel to leave Setup.");
        }
        if (id == IDD_FOLDER) SetDlgItemTextW(h, IDC_PATH, dir);
        if (id == IDD_PARTS) CheckDlgButton(h, IDC_STARTUP, BST_CHECKED);
        return TRUE;
    case WM_PAINT:
        if (id != IDD_WELCOME && id != IDD_FINISH) return FALSE;
        SidePanel(h);
        return TRUE;
    case WM_COMMAND:
        if (LOWORD(w) == IDC_ACCEPT)
            PropSheet_SetWizButtons(sheet, PSWIZB_BACK | (IsDlgButtonChecked(h, IDC_ACCEPT) ? PSWIZB_NEXT : 0));
        if (LOWORD(w) == IDC_BROWSE) Browse(h);
        return TRUE;
    case WM_DONE:
        installing = 0;
        PropSheet_SetWizButtons(sheet, PSWIZB_NEXT);
        PropSheet_PressButton(sheet, PSBTN_NEXT);
        return TRUE;
    case WM_NOTIFY:
        switch (((NMHDR *)l)->code) {
        case PSN_SETACTIVE: {
            DWORD buttons = PSWIZB_BACK | PSWIZB_NEXT;
            if (id == IDD_WELCOME) buttons = PSWIZB_NEXT;
            if (id == IDD_LICENSE && !IsDlgButtonChecked(h, IDC_ACCEPT)) buttons = PSWIZB_BACK;
            if (id == IDD_PROGRESS) {
                buttons = 0;
                page = h; status = GetDlgItem(h, IDC_STATUS); installing = 1;
                EnableWindow(GetDlgItem(sheet, IDCANCEL), FALSE);
                CloseHandle(CreateThread(NULL, 0, Install, NULL, 0, NULL));
            }
            if (id == IDD_FINISH) {
                buttons = PSWIZB_FINISH;
                SetDlgItemTextW(h, IDC_TITLE, result ? L"Vintage Antivirus is installed" : L"Vintage Antivirus was not installed");
                SetDlgItemTextW(h, IDC_TEXT,
                    result == 1 ? L"Setup finished successfully." :
                    result == 2 ? L"The voice could not be installed. Put spchapi.exe and tv_enua.exe next to Setup and run it again." :
                                  L"Files could not be copied. Run Setup as an administrator and exit Vintage Antivirus if it is running.");
                ShowWindow(GetDlgItem(h, IDC_RUN), result ? SW_SHOW : SW_HIDE);
                if (result) CheckDlgButton(h, IDC_RUN, BST_CHECKED);
            }
            PropSheet_SetWizButtons(sheet, buttons);
            return TRUE; }
        case PSN_WIZNEXT:
            if (id == IDD_FOLDER) {
                GetDlgItemTextW(h, IDC_PATH, dir, PATHLEN - 32);
                if (lstrlenW(dir) < 4 || dir[1] != L':' || dir[2] != L'\\') {
                    MessageBoxW(h, L"Enter a full folder path, such as C:\\Program Files\\Vintage Antivirus.", L"Setup", MB_ICONWARNING);
                    SetWindowLongPtrW(h, DWLP_MSGRESULT, -1);
                }
            }
            if (id == IDD_PARTS) {
                wantVoice = IsDlgButtonChecked(h, IDC_VOICE) == BST_CHECKED;
                wantStartup = IsDlgButtonChecked(h, IDC_STARTUP) == BST_CHECKED;
            }
            return TRUE;
        case PSN_QUERYCANCEL:
            if (installing || MessageBoxW(h, L"Cancel Vintage Antivirus Setup?", L"Setup", MB_YESNO | MB_ICONQUESTION) != IDYES)
                SetWindowLongPtrW(h, DWLP_MSGRESULT, TRUE);
            return TRUE;
        case PSN_WIZFINISH:
            if (result && IsDlgButtonChecked(h, IDC_RUN)) {
                WCHAR exe[PATHLEN];
                if (Join(exe, dir, L"vintage.exe")) ShellExecuteW(NULL, NULL, exe, NULL, dir, SW_SHOWNORMAL);
            }
            return TRUE;
        }
    }
    return FALSE;
}

void Entry(void)
{
    static const WCHAR *titles[] = { NULL, L"License Agreement", L"Choose Install Location", L"Choose Components", L"Installing", NULL };
    static const WCHAR *subs[] = { NULL, L"Read the terms before installing.", L"Choose the folder for Vintage Antivirus.",
                                   L"Choose what Setup should do.", L"Vintage Antivirus is being installed.", NULL };
    static PROPSHEETPAGEW pages[6];
    PROPSHEETHEADERW head = {0};
    INITCOMMONCONTROLSEX ic = { sizeof ic, ICC_PROGRESS_CLASS };
    WCHAR pf[MAX_PATH];
    int i;
    InitCommonControlsEx(&ic);
    CoInitialize(NULL);
    if (SHGetFolderPathW(NULL, CSIDL_PROGRAM_FILES, NULL, 0, pf) != S_OK) lstrcpyW(pf, L"C:\\Program Files");
    Join(dir, pf, L"Vintage Antivirus");
    FindInstalled();
    if (!repair) {   /* files left behind without an uninstall entry */
        WCHAR exe[PATHLEN];
        repair = Join(exe, dir, L"vintage.exe") && GetFileAttributesW(exe) != INVALID_FILE_ATTRIBUTES;
    }
    for (i = 0; i < 6; i++) {
        pages[i].dwSize = sizeof pages[i];
        pages[i].hInstance = GetModuleHandleW(NULL);
        pages[i].pszTemplate = MAKEINTRESOURCEW(IDD_WELCOME + i);
        pages[i].pfnDlgProc = Page;
        pages[i].lParam = IDD_WELCOME + i;
        if (titles[i]) {
            pages[i].dwFlags = PSP_USEHEADERTITLE | PSP_USEHEADERSUBTITLE;
            pages[i].pszHeaderTitle = titles[i];
            pages[i].pszHeaderSubTitle = subs[i];
        } else pages[i].dwFlags = PSP_HIDEHEADER;
    }
    head.dwSize = sizeof head;
    head.dwFlags = PSH_WIZARD97 | PSH_PROPSHEETPAGE | PSH_USEICONID;
    head.pszIcon = MAKEINTRESOURCEW(1);
    head.hInstance = GetModuleHandleW(NULL);
    head.nPages = 6;
    head.ppsp = pages;
    PropertySheetW(&head);
    ExitProcess(0);
}
