/* Lists what starts with Windows. Part of main.c. */

static BOOL Contains(const WCHAR *s, const WCHAR *sub)
{
    int n = lstrlenW(sub), m = lstrlenW(s), i;
    for (i = 0; i + n <= m; i++)
        if (CompareStringW(LOCALE_USER_DEFAULT, NORM_IGNORECASE, s + i, n, sub, n) == CSTR_EQUAL) return TRUE;
    return FALSE;
}

static void AddStartup(const WCHAR *place, const WCHAR *name, const WCHAR *cmd)
{
    WCHAR what[512], where[2048];
    BOOL odd = Contains(cmd, L"\\Temp\\") || Contains(cmd, L"%TEMP%") || Contains(cmd, L"Application Data\\")
            || Contains(cmd, L"\\AppData\\") || Contains(cmd, L"\\RECYCLER\\");
    wsprintfW(what, L"%s%.60s: %.200s", odd ? L"CHECK THIS - " : L"", place, name);
    wsprintfW(where, L"%.900s", cmd);
    Add(what, where);
}

static void RunKey(HKEY root, const WCHAR *sub, const WCHAR *place)
{
    HKEY k; DWORD i, nlen, dlen, type; WCHAR name[256], data[1025];
    if (RegOpenKeyExW(root, sub, 0, KEY_READ, &k)) return;
    for (i = 0; ; i++) {
        LONG r;
        nlen = 256; dlen = 1024 * sizeof(WCHAR);
        r = RegEnumValueW(k, i, name, &nlen, NULL, &type, (BYTE *)data, &dlen);
        if (r == ERROR_NO_MORE_ITEMS) break;
        if (r || (type != REG_SZ && type != REG_EXPAND_SZ)) continue;
        data[dlen / sizeof(WCHAR)] = 0;
        AddStartup(place, name, data);
    }
    RegCloseKey(k);
}

static void StartupFolder(int csidl)
{
    WCHAR dir[MAX_PATH], path[PATHLEN]; WIN32_FIND_DATAW fd; HANDLE h;
    if (SHGetFolderPathW(NULL, csidl, NULL, 0, dir) != S_OK || !Join(path, dir, L"*")) return;
    h = FindFirstFileW(path, &fd);
    if (h == INVALID_HANDLE_VALUE) return;
    do {
        if ((fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) || !lstrcmpiW(fd.cFileName, L"desktop.ini")) continue;
        if (Join(path, dir, fd.cFileName)) AddStartup(L"Startup folder", fd.cFileName, path);
    } while (FindNextFileW(h, &fd));
    FindClose(h);
}

static void Winlogon(const WCHAR *value, const WCHAR *expect)
{
    HKEY k; WCHAR data[1025]; DWORD len = 1024 * sizeof(WCHAR), type;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon", 0, KEY_READ, &k)) return;
    if (!RegQueryValueExW(k, value, NULL, &type, (BYTE *)data, &len)) {
        WCHAR what[128];
        data[len / sizeof(WCHAR)] = 0;
        /* Userinit normally ends in a comma, Shell is just explorer.exe. */
        wsprintfW(what, L"%sWinlogon %s", Contains(data, expect) && lstrlenW(data) <= MAX_PATH ? L"" : L"CHECK THIS - ", value);
        Add(what, data);
    }
    RegCloseKey(k);
}

static void Startup(void)
{
    ShowList(1);
    RunKey(HKEY_LOCAL_MACHINE, L"Software\\Microsoft\\Windows\\CurrentVersion\\Run", L"All users Run");
    RunKey(HKEY_LOCAL_MACHINE, L"Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce", L"All users RunOnce");
    RunKey(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Run", L"Your Run");
    RunKey(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce", L"Your RunOnce");
    StartupFolder(CSIDL_STARTUP);
    StartupFolder(CSIDL_COMMON_STARTUP);
    Winlogon(L"Shell", L"explorer.exe");
    Winlogon(L"Userinit", L"userinit.exe");
    Status(L"Startup entries listed. \"CHECK THIS\" means unusual, not proven bad.");
}
