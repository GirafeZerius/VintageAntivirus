/* On-demand file scanner. Part of main.c. */

static void Add(const WCHAR *what, const WCHAR *where)
{
    LVITEMW it = {0};
    it.mask = LVIF_TEXT;
    it.iItem = ListView_GetItemCount(list);
    it.pszText = (WCHAR *)what;
    it.iItem = (int)SendMessageW(list, LVM_INSERTITEMW, 0, (LPARAM)&it);
    it.iSubItem = 1;
    it.pszText = (WCHAR *)where;
    SendMessageW(list, LVM_SETITEMW, 0, (LPARAM)&it);
}

static void Status(const WCHAR *s) { SetWindowTextW(status, s); }

static int Hex(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    c |= 32;
    return (c >= 'a' && c <= 'f') ? c - 'a' + 10 : -1;
}

/* signatures.txt: one SHA-256 (64 hex characters) per line, anything after it is ignored. */
static void LoadSigs(void)
{
    WCHAR path[PATHLEN], *slash;
    HANDLE f; DWORD size, got, i = 0;
    char *text;
    GetModuleFileNameW(NULL, path, PATHLEN);
    for (slash = path + lstrlenW(path); slash > path && *slash != L'\\'; slash--) ;
    lstrcpyW(slash + 1, L"signatures.txt");
    if (!sigs) sigs = HeapAlloc(GetProcessHeap(), 0, MAXSIG * 32);
    nsigs = 0;
    f = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (f == INVALID_HANDLE_VALUE) return;
    size = GetFileSize(f, NULL);
    text = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, size + 65);
    if (text && ReadFile(f, text, size, &got, NULL)) {
        while (i < got && nsigs < MAXSIG) {
            int k;
            for (k = 0; k < 32; k++) {
                int a = Hex(text[i + k * 2]), b = a < 0 ? -1 : Hex(text[i + k * 2 + 1]);
                if (b < 0) break;
                sigs[nsigs][k] = (BYTE)(a * 16 + b);
            }
            if (k == 32) nsigs++;
            while (i < got && text[i] != '\n') i++;
            i++;
        }
    }
    if (text) HeapFree(GetProcessHeap(), 0, text);
    CloseHandle(f);
}

/* The EICAR test string is stored in two halves so this program does not flag itself. */
static BOOL IsEicar(const WCHAR *path)
{
    static const char a[] = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR";
    static const char b[] = "-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
    char buf[128]; DWORD got = 0; int i, na = sizeof a - 1, nb = sizeof b - 1;
    HANDLE f = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (f == INVALID_HANDLE_VALUE) return FALSE;
    if (GetFileSize(f, NULL) > sizeof buf || !ReadFile(f, buf, sizeof buf, &got, NULL)) got = 0;
    CloseHandle(f);
    if ((int)got < na + nb) return FALSE;
    for (i = 0; i < na; i++) if (buf[i] != a[i]) return FALSE;
    for (i = 0; i < nb; i++) if (buf[na + i] != b[i]) return FALSE;
    return TRUE;
}

static const WCHAR *Classify(const WCHAR *path, BOOL *unreadable)
{
    BYTE h[32]; int i, k;
    if (IsEicar(path)) return L"EICAR test file";
    if (!nsigs) return NULL;
    if (!HashFile(path, CALG_SHA_256, h, 32)) { if (unreadable) *unreadable = TRUE; return NULL; }
    for (i = 0; i < nsigs; i++) {
        for (k = 0; k < 32 && sigs[i][k] == h[k]; k++) ;
        if (k == 32) return L"Known malware (signature match)";
    }
    return NULL;
}

static void CheckFile(const WCHAR *path, const WCHAR *name)
{
    BOOL unreadable = FALSE;
    const WCHAR *what = Classify(path, &unreadable);
    scanned++;
    if (!what && lstrcmpiW(name, L"autorun.inf") == 0) what = L"Suspicious: autorun.inf";
    if (what) { found++; Add(what, path); }
    else if (unreadable) skipped++;
}

static void Walk(const WCHAR *dir, int depth)
{
    WIN32_FIND_DATAW fd; HANDLE h; WCHAR *path;
    path = HeapAlloc(GetProcessHeap(), 0, PATHLEN * sizeof(WCHAR));
    if (!path) return;
    if (depth < 64 && Join(path, dir, L"*") && (h = FindFirstFileW(path, &fd)) != INVALID_HANDLE_VALUE) {
        do {
            if (!lstrcmpW(fd.cFileName, L".") || !lstrcmpW(fd.cFileName, L"..")) continue;
            if (!Join(path, dir, fd.cFileName)) { skipped++; continue; }
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
                if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) Walk(path, depth + 1);
            } else {
                CheckFile(path, fd.cFileName);
                if (!(scanned % 50)) Status(path);
            }
        } while (!stop && FindNextFileW(h, &fd));
        FindClose(h);
    }
    HeapFree(GetProcessHeap(), 0, path);
}

static DWORD WINAPI ScanThread(LPVOID unused)
{
    int i;
    for (i = 0; i < nroots && !stop; i++) Walk(roots[i], 0);
    PostMessageW(win, WM_DONE, 0, 0);
    return 0;
}

static void ShowList(int v)
{
    static const int cards[] = { ID_RT, ID_HARDEN, ID_UNDO, ID_COMODO, ID_UPDATE };
    int i;
    view = v;
    ListView_DeleteAllItems(list);
    ShowWindow(list, v == 3 ? SW_HIDE : SW_SHOW);
    for (i = 0; i < 5; i++) ShowWindow(GetDlgItem(win, cards[i]), v == 3 ? SW_SHOW : SW_HIDE);
    InvalidateRect(win, NULL, TRUE);
}

static void StartScan(void)
{
    ShowList(0);
    scanned = found = skipped = 0; stop = 0; busy = 1;
    CloseHandle(CreateThread(NULL, 0, ScanThread, NULL, 0, NULL));
}
