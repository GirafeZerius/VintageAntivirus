/* Security Center registration, Comodo detection and XP hardening. */
#include <wbemidl.h>

static BOOL IsXP(void)
{
    OSVERSIONINFOW v = { sizeof v };
    return GetVersionExW(&v) && v.dwMajorVersion == 5 && v.dwMinorVersion >= 1;
}

/* ---- Windows Security Center (XP SP2/SP3) ---- */

static void PutText(IWbemClassObject *o, const WCHAR *name, const WCHAR *value)
{
    VARIANT v;
    VariantInit(&v);
    v.vt = VT_BSTR; v.bstrVal = SysAllocString(value);
    o->lpVtbl->Put(o, name, 0, &v, 0);
    VariantClear(&v);
}

static void PutBool(IWbemClassObject *o, const WCHAR *name, BOOL value)
{
    VARIANT v;
    VariantInit(&v);
    v.vt = VT_BOOL; v.boolVal = value ? VARIANT_TRUE : VARIANT_FALSE;
    o->lpVtbl->Put(o, name, 0, &v, 0);
}

#define VINTAGE_GUID L"{8786920F-7156-4995-AC3E-214F9E852A62}"

/* Writes (or, with remove set, deletes) our AntiVirusProduct entry. Only meaningful on XP. */
static BOOL SecurityCenter(BOOL realtime, BOOL haveSigs, BOOL remove)
{
    IWbemLocator *loc = NULL; IWbemServices *svc = NULL; IWbemClassObject *cls = NULL, *obj = NULL;
    BSTR ns, name, path; BOOL ok = FALSE;
    if (!IsXP()) return FALSE;
    if (CoCreateInstance(&CLSID_WbemLocator, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemLocator, (void **)&loc) != S_OK) return FALSE;
    ns = SysAllocString(L"root\\SecurityCenter");
    name = SysAllocString(L"AntiVirusProduct");
    path = SysAllocString(L"AntiVirusProduct.instanceGuid=\"" VINTAGE_GUID L"\"");
    if (loc->lpVtbl->ConnectServer(loc, ns, NULL, NULL, NULL, 0, NULL, NULL, &svc) == S_OK) {
        CoSetProxyBlanket((IUnknown *)svc, RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE, NULL,
                          RPC_C_AUTHN_LEVEL_CALL, RPC_C_IMP_LEVEL_IMPERSONATE, NULL, EOAC_NONE);
        if (remove) {
            ok = svc->lpVtbl->DeleteInstance(svc, path, 0, NULL, NULL) == S_OK;
        } else if (svc->lpVtbl->GetObject(svc, name, 0, NULL, &cls, NULL) == S_OK &&
                   cls->lpVtbl->SpawnInstance(cls, 0, &obj) == S_OK) {
            PutText(obj, L"instanceGuid", VINTAGE_GUID);
            PutText(obj, L"displayName", L"Vintage Antivirus");
            PutText(obj, L"companyName", L"Vintage Antivirus");
            PutText(obj, L"versionNumber", L"1.0");
            PutBool(obj, L"onAccessScanningEnabled", realtime);
            PutBool(obj, L"productUptoDate", haveSigs);
            ok = svc->lpVtbl->PutInstance(svc, obj, WBEM_FLAG_CREATE_OR_UPDATE, NULL, NULL) == S_OK;
        }
    }
    if (obj) obj->lpVtbl->Release(obj);
    if (cls) cls->lpVtbl->Release(cls);
    if (svc) svc->lpVtbl->Release(svc);
    loc->lpVtbl->Release(loc);
    SysFreeString(ns); SysFreeString(name); SysFreeString(path);
    return ok;
}

/* ---- Comodo ---- */

/* 0 = not installed, 1 = installed but stopped, 2 = running */
static int ComodoState(void)
{
    SC_HANDLE m = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT), s;
    SERVICE_STATUS st; int r = 0;
    if (!m) return 0;
    s = OpenServiceW(m, L"cmdagent", SERVICE_QUERY_STATUS);
    if (s) {
        r = QueryServiceStatus(s, &st) && st.dwCurrentState == SERVICE_RUNNING ? 2 : 1;
        CloseServiceHandle(s);
    }
    CloseServiceHandle(m);
    return r;
}

static BOOL OpenComodo(HWND owner)
{
    static const WCHAR *places[] = {
        L"COMODO\\COMODO Internet Security\\cis.exe", L"COMODO\\COMODO Internet Security\\cfp.exe",
        L"COMODO\\Firewall\\cfp.exe", L"Comodo\\Firewall\\cpf.exe" };
    WCHAR pf[MAX_PATH], path[PATHLEN]; int i;
    if (SHGetFolderPathW(NULL, CSIDL_PROGRAM_FILES, NULL, 0, pf) != S_OK) return FALSE;
    for (i = 0; i < 4; i++)
        if (Join(path, pf, places[i]) && GetFileAttributesW(path) != INVALID_FILE_ATTRIBUTES)
            return (INT_PTR)ShellExecuteW(owner, NULL, path, NULL, NULL, SW_SHOWNORMAL) > 32;
    return FALSE;
}

/* ---- hardening ---- */

#define UNDO_KEY L"Software\\VintageAntivirus\\Undo"
#define SVC L"SYSTEM\\CurrentControlSet\\Services\\"

static const struct { const WCHAR *key, *value; DWORD safe; } hard[] = {
    { L"Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer", L"NoDriveTypeAutoRun", 0xFF },
    { L"SYSTEM\\CurrentControlSet\\Control\\Terminal Server", L"fDenyTSConnections", 1 },
    { L"SYSTEM\\CurrentControlSet\\Control\\Remote Assistance", L"fAllowToGetHelp", 0 },
    { L"SYSTEM\\CurrentControlSet\\Control\\Lsa", L"restrictanonymous", 1 },
    { SVC L"RemoteRegistry", L"Start", 4 },
    { SVC L"Messenger", L"Start", 4 },
    { SVC L"SSDPSRV", L"Start", 4 },
    { SVC L"upnphost", L"Start", 4 },
    { SVC L"TlntSvr", L"Start", 4 },
};
#define NHARD (sizeof hard / sizeof hard[0])

static BOOL ReadDword(const WCHAR *key, const WCHAR *value, DWORD *out)
{
    HKEY k; DWORD len = 4, type; BOOL ok;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, key, 0, KEY_READ, &k)) return FALSE;
    ok = !RegQueryValueExW(k, value, NULL, &type, (BYTE *)out, &len) && type == REG_DWORD;
    RegCloseKey(k);
    return ok;
}

static BOOL WriteDword(const WCHAR *key, const WCHAR *value, DWORD data)
{
    HKEY k; BOOL ok;
    if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, key, 0, NULL, 0, KEY_SET_VALUE, NULL, &k, NULL)) return FALSE;
    ok = !RegSetValueExW(k, value, 0, REG_DWORD, (BYTE *)&data, 4);
    RegCloseKey(k);
    return ok;
}

/* A service that is not installed needs no change. */
static BOOL Applies(int i)
{
    HKEY k;
    if (lstrcmpW(hard[i].value, L"Start")) return TRUE;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, hard[i].key, 0, KEY_READ, &k)) return FALSE;
    RegCloseKey(k);
    return TRUE;
}

static int HardenedCount(int *total)
{
    int i, n = 0; DWORD v;
    *total = 0;
    for (i = 0; i < NHARD; i++) {
        if (!Applies(i)) continue;
        ++*total;
        if (ReadDword(hard[i].key, hard[i].value, &v) && v == hard[i].safe) n++;
    }
    return n;
}

/* The old value is saved before each change; 0xFFFFFFFE means "there was none". */
static int Harden(void)
{
    int i, failed = 0; DWORD old, saved; WCHAR id[16];
    for (i = 0; i < NHARD; i++) {
        if (!Applies(i)) continue;
        if (!ReadDword(hard[i].key, hard[i].value, &old)) old = 0xFFFFFFFE;
        if (old == hard[i].safe) continue;
        wsprintfW(id, L"%d", i);
        if (!ReadDword(UNDO_KEY, id, &saved) && !WriteDword(UNDO_KEY, id, old)) { failed++; continue; }
        if (!WriteDword(hard[i].key, hard[i].value, hard[i].safe)) failed++;
    }
    return failed;
}

static void Unharden(void)
{
    int i; DWORD old; WCHAR id[16]; HKEY k, u;
    for (i = 0; i < NHARD; i++) {
        wsprintfW(id, L"%d", i);
        if (!ReadDword(UNDO_KEY, id, &old)) continue;
        if (old == 0xFFFFFFFE) {
            if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, hard[i].key, 0, KEY_SET_VALUE, &k)) continue;
            RegDeleteValueW(k, hard[i].value);
            RegCloseKey(k);
        } else if (!WriteDword(hard[i].key, hard[i].value, old)) continue;
        if (!RegOpenKeyExW(HKEY_LOCAL_MACHINE, UNDO_KEY, 0, KEY_SET_VALUE, &u)) {
            RegDeleteValueW(u, id);
            RegCloseKey(u);
        }
    }
}

/* MS08-067 is the hole Conficker used. SP3 does not include the fix. */
static BOOL HasConfickerPatch(void)
{
    HKEY k;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\HotFix\\KB958644", 0, KEY_READ, &k)) return FALSE;
    RegCloseKey(k);
    return TRUE;
}
