/* Quarantine and restore. Part of main.c. */

static BOOL QuarDir(WCHAR *dir)
{
    WCHAR base[MAX_PATH];
    if (SHGetFolderPathW(NULL, CSIDL_APPDATA | CSIDL_FLAG_CREATE, NULL, 0, base) != S_OK) return FALSE;
    Join(dir, base, L"VintageQuarantine");
    return CreateDirectoryW(dir, NULL) || GetLastError() == ERROR_ALREADY_EXISTS;
}

/* Copy with every byte XORed, so a quarantined file cannot run. Never overwrites. */
static BOOL XorCopy(const WCHAR *from, const WCHAR *to)
{
    BYTE buf[4096]; DWORD got, put, i; BOOL ok = FALSE;
    HANDLE in = CreateFileW(from, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL), out;
    if (in == INVALID_HANDLE_VALUE) return FALSE;
    out = CreateFileW(to, GENERIC_WRITE, 0, NULL, CREATE_NEW, 0, NULL);
    if (out != INVALID_HANDLE_VALUE) {
        for (;;) {
            if (!ReadFile(in, buf, sizeof buf, &got, NULL)) break;
            if (!got) { ok = TRUE; break; }
            for (i = 0; i < got; i++) buf[i] ^= XORKEY;
            if (!WriteFile(out, buf, got, &put, NULL) || put != got) break;
        }
        CloseHandle(out);
        if (!ok) DeleteFileW(to);
    }
    CloseHandle(in);
    return ok;
}

/* Moves one file into the quarantine folder. The original path is written down first. */
static BOOL MoveToQuarantine(const WCHAR *src, const WCHAR *dir, DWORD number)
{
    WCHAR dst[PATHLEN], note[PATHLEN], name[64];
    DWORD put;
    BOOL ok = FALSE;
    HANDLE f;

    wsprintfW(name, L"%08x-%u.qtn", GetTickCount(), number);
    if (!Join(dst, dir, name)) return FALSE;
    lstrcpyW(note, dst);
    lstrcpyW(note + lstrlenW(note) - 4, L".txt");

    f = CreateFileW(note, GENERIC_WRITE, 0, NULL, CREATE_NEW, 0, NULL);
    if (f != INVALID_HANDLE_VALUE) {
        ok = WriteFile(f, src, lstrlenW(src) * sizeof(WCHAR), &put, NULL);
        CloseHandle(f);
    }
    ok = ok && XorCopy(src, dst);
    if (ok && !DeleteFileW(src)) { DeleteFileW(dst); ok = FALSE; }
    if (!ok) DeleteFileW(note);
    return ok;
}

static void ItemText(int row, int col, WCHAR *out)
{
    LVITEMW it = {0};
    it.iSubItem = col; it.pszText = out; it.cchTextMax = PATHLEN;
    out[0] = 0;
    SendMessageW(list, LVM_GETITEMTEXTW, row, (LPARAM)&it);
}

static void Quarantine(void)
{
    WCHAR dir[PATHLEN], src[PATHLEN];
    int row, done = 0, failed = 0;
    if (view != 0 || !QuarDir(dir)) { Status(L"Run a scan, then select the results to quarantine."); return; }
    if (ListView_GetSelectedCount(list) == 0) { Status(L"Select one or more results first."); return; }
    if (MessageBoxW(win, L"Move the selected files to quarantine?", L"Vintage Antivirus", MB_YESNO | MB_ICONQUESTION) != IDYES) return;
    for (row = ListView_GetItemCount(list) - 1; row >= 0; row--) {
        if (!ListView_GetItemState(list, row, LVIS_SELECTED)) continue;
        ItemText(row, 1, src);
        if (MoveToQuarantine(src, dir, row)) { done++; ListView_DeleteItem(list, row); }
        else failed++;
    }
    wsprintfW(src, L"Quarantined %d file(s), %d failed (in use, read-only or no permission).", done, failed);
    Status(src);
}

static void ShowQuarantine(void)
{
    WCHAR dir[PATHLEN], path[PATHLEN], orig[PATHLEN]; WIN32_FIND_DATAW fd; HANDLE h, f; DWORD got;
    ShowList(2);
    Status(L"Quarantined files. Select some and press Restore to put them back.");
    if (!QuarDir(dir) || !Join(path, dir, L"*.txt")) return;
    h = FindFirstFileW(path, &fd);
    if (h == INVALID_HANDLE_VALUE) return;
    do {
        Join(path, dir, fd.cFileName);
        f = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        if (f == INVALID_HANDLE_VALUE) continue;
        got = 0;
        ReadFile(f, orig, sizeof orig - sizeof(WCHAR), &got, NULL);
        orig[got / sizeof(WCHAR)] = 0;
        CloseHandle(f);
        Add(fd.cFileName, orig);
    } while (FindNextFileW(h, &fd));
    FindClose(h);
}

static void Restore(void)
{
    WCHAR dir[PATHLEN], id[PATHLEN], note[PATHLEN], data[PATHLEN], orig[PATHLEN];
    int row, done = 0, failed = 0;
    if (view != 2 || !QuarDir(dir)) { Status(L"Open the quarantine view first."); return; }
    for (row = ListView_GetItemCount(list) - 1; row >= 0; row--) {
        if (!ListView_GetItemState(list, row, LVIS_SELECTED)) continue;
        ItemText(row, 0, id); ItemText(row, 1, orig);
        Join(note, dir, id);
        lstrcpyW(data, note); lstrcpyW(data + lstrlenW(data) - 4, L".qtn");
        if (XorCopy(data, orig)) { DeleteFileW(data); DeleteFileW(note); ListView_DeleteItem(list, row); done++; }
        else failed++;
    }
    wsprintfW(orig, L"Restored %d file(s), %d failed (a file may already be at that location).", done, failed);
    Status(orig);
}
