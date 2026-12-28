/* Real-time monitor. Part of main.c. */

static DWORD WINAPI Watch(LPVOID arg)
{
    WCHAR root[4] = L"C:\\", *path = HeapAlloc(GetProcessHeap(), 0, PATHLEN * sizeof(WCHAR));
    DWORD buf[4096], got;
    HANDLE dir;
    root[0] = (WCHAR)(INT_PTR)arg;
    dir = CreateFileW(root, FILE_LIST_DIRECTORY, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                      NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    if (dir == INVALID_HANDLE_VALUE) return 0;
    while (path && ReadDirectoryChangesW(dir, buf, sizeof buf, TRUE,
               FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_LAST_WRITE, &got, NULL, NULL)) {
        FILE_NOTIFY_INFORMATION *n = (FILE_NOTIFY_INFORMATION *)buf;
        while (got) {
            int len = n->FileNameLength / sizeof(WCHAR);
            if (realtime && n->Action != FILE_ACTION_REMOVED && n->Action != FILE_ACTION_RENAMED_OLD_NAME && len < PATHLEN - 4) {
                WIN32_FILE_ATTRIBUTE_DATA a;
                lstrcpyW(path, root);
                memcpy(path + 3, n->FileName, len * sizeof(WCHAR));
                path[3 + len] = 0;
                if (GetFileAttributesExW(path, GetFileExInfoStandard, &a) && !(a.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)
                        && !a.nFileSizeHigh && a.nFileSizeLow < 50 * 1024 * 1024) {
                    const WCHAR *what = Classify(path, NULL);
                    if (what) SendMessageW(win, WM_THREAT, (WPARAM)what, (LPARAM)path);
                }
            }
            if (!n->NextEntryOffset) break;
            n = (FILE_NOTIFY_INFORMATION *)((BYTE *)n + n->NextEntryOffset);
        }
    }
    CloseHandle(dir);
    return 0;
}

static void StartMonitor(void)
{
    DWORD drives = GetLogicalDrives(); int i;
    WCHAR root[4] = L"A:\\";
    realtime = 1;
    for (i = 2; i < 26; i++) {
        root[0] = (WCHAR)(L'A' + i);
        if ((drives >> i & 1) && GetDriveTypeW(root) == DRIVE_FIXED)
            CloseHandle(CreateThread(NULL, 0, Watch, (LPVOID)(INT_PTR)root[0], 0, NULL));
    }
}

static void Balloon(const WCHAR *text)
{
    tray.uFlags = NIF_INFO;
    lstrcpynW(tray.szInfoTitle, L"Vintage Antivirus", 64);
    lstrcpynW(tray.szInfo, text, 256);
    tray.dwInfoFlags = NIIF_WARNING;
    Shell_NotifyIconW(NIM_MODIFY, &tray);
}
