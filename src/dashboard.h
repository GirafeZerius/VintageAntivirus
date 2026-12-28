/* Dashboard cards and the protection switch. Part of main.c. */

static void Card(HDC dc, int y, BOOL good, const WCHAR *title, const WCHAR *text)
{
    RECT r, stripe;
    HBRUSH white = CreateSolidBrush(RGB(255, 255, 255));
    HBRUSH colour = CreateSolidBrush(good ? RGB(60, 170, 60) : RGB(230, 160, 20));
    HFONT bold = CreateFontW(-13, 0, 0, 0, FW_BOLD, 0, 0, 0, DEFAULT_CHARSET, 0, 0, 0, 0, L"Tahoma");
    HGDIOBJ old;
    SetRect(&r, 176, y, 760, y + 72);
    FillRect(dc, &r, white);
    stripe = r; stripe.right = r.left + 10;
    FillRect(dc, &stripe, colour);
    SetBkMode(dc, TRANSPARENT);
    old = SelectObject(dc, bold);
    SetTextColor(dc, RGB(0, 45, 150));
    TextOutW(dc, 198, y + 10, title, lstrlenW(title));
    SelectObject(dc, GetStockObject(DEFAULT_GUI_FONT));
    SetTextColor(dc, RGB(0, 0, 0));
    SetRect(&r, 198, y + 32, 596, y + 70);
    DrawTextW(dc, text, -1, &r, DT_WORDBREAK | DT_NOPREFIX);
    SelectObject(dc, old);
    DeleteObject(bold); DeleteObject(white); DeleteObject(colour);
}

static void Dashboard(HDC dc)
{
    WCHAR s[256]; int total, n = HardenedCount(&total), c = ComodoState();
    wsprintfW(s, L"%s %u signatures loaded. %u threat(s) caught since start. It scans files as they are written; it cannot block them first.",
              realtime ? L"On." : L"Off.", nsigs, blocked);
    Card(dc, 76, realtime && nsigs, L"Real-time protection", s);
    wsprintfW(s, L"%d of %d protections applied (AutoRun, remote access, risky services). Restart after changing. %s",
              n, total, IsXP() && !HasConfickerPatch() ? L"MISSING Conficker patch KB958644!" : L"");
    Card(dc, 158, n == total && (!IsXP() || HasConfickerPatch()), L"Windows hardening", s);
    Card(dc, 240, c == 2, L"Comodo firewall",
         c == 2 ? L"Installed and running." : c ? L"Installed, but its service is not running." :
         L"Not found. Install it, or keep Windows Firewall switched on.");
    wsprintfW(s, L"Build %u. %s", BUILD, UpToDate() ? L"Checked within the last week." : L"Not checked recently. Press Update now.");
    Card(dc, 322, UpToDate(), L"Updates", s);
}

static void SetRealtime(BOOL on)
{
    static BOOL started;
    if (on && !started) { StartMonitor(); started = TRUE; }
    realtime = on;
    SetWindowTextW(GetDlgItem(win, ID_RT), on ? L"Turn off" : L"Turn on");
    SecurityCenter(on, UpToDate(), FALSE);
    InvalidateRect(win, NULL, TRUE);
}
