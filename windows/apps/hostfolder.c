/*
 * hostfolder.c: the Windows Installer custom action of installer/apps/extension.wxs.
 *
 * An extension's per-user package places a folder inside another
 * application's own folder, which that application records in a JSON
 * configuration file or in a JSON list of its installations. Windows
 * Installer reads no JSON, so this immediate custom action does, before the
 * launch conditions:
 *
 *   OaHostConfig     (in)  the configuration file's full path
 *   OaHostKey        (in)  a top-level key whose string value is the
 *                          application's folder
 *   OaHostSubfolder  (in)  the folder under it that receives the extension
 *   OaHostRecords    (in)  optional: the application's list of its
 *                          installations, read when the configuration file
 *                          names no folder: one JSON array of objects
 *   OaHostRecordPath, OaHostRecordStatus, OaHostRecordReady,
 *   OaHostRecordSource, OaHostRecordRemote, OaHostRecordAddress,
 *   OaHostInstallBase
 *                    (in)  the list's fields: an installation's folder, its
 *                          state and the value that means ready, its source
 *                          and the value that means remote, a remote address
 *                          that must be empty, and the folder inside an
 *                          installation that holds the subfolder
 *   OaHostBase       (out) the application's folder, with no trailing
 *                          separator, when it is a drive-absolute path on a
 *                          local drive and its subfolder is a directory: the
 *                          configuration file's folder, else the first ready
 *                          local installation's. The package's install-finish
 *                          receives it as --host; Windows Installer writes
 *                          nothing there (architect ruling of 2026-12-02).
 *   OaHostFound      (out) 1 when OaHostBase was set
 *
 * Each file is read up to 1 MiB; a key given more than once takes its last
 * value, as JSON.parse does. The action changes nothing on disk and names no
 * application: every name comes from the package's properties. It always
 * returns success unless Windows Installer itself fails; the package's
 * launch conditions say what was not found.
 *
 * The library also exports FindRecords (oa_records.h), which reads the
 * Panel's program from the registry.
 *
 * Build (a Visual Studio x64 developer environment):
 *   cl /nologo /W4 /WX /O2 /MT /GS /guard:cf /Brepro /LD hostfolder.c
 *      /link /guard:cf /Brepro /DYNAMICBASE /NXCOMPAT msi.lib
 */
#define WIN32_LEAN_AND_MEAN
#define UNICODE
#define _UNICODE
#include <windows.h>
#include <msi.h>
#include <msiquery.h>
#include <stdlib.h>
#include <string.h>

static WCHAR *property(MSIHANDLE install, const WCHAR *name)
{
    WCHAR empty[1] = L"";
    DWORD size = 0;
    UINT result = MsiGetPropertyW(install, name, empty, &size);
    if (result != ERROR_MORE_DATA && result != ERROR_SUCCESS)
        return NULL;
    size += 1;
    WCHAR *value = calloc(size, sizeof(WCHAR));
    if (value == NULL)
        return NULL;
    if (MsiGetPropertyW(install, name, value, &size) != ERROR_SUCCESS) {
        free(value);
        return NULL;
    }
    return value;
}

static void say(MSIHANDLE install, const WCHAR *text)
{
    MSIHANDLE record = MsiCreateRecord(1);
    if (record == 0)
        return;
    MsiRecordSetStringW(record, 0, L"OpenAbstractions extension folder: [1]");
    MsiRecordSetStringW(record, 1, text);
    MsiProcessMessage(install, INSTALLMESSAGE_INFO, record);
    MsiCloseHandle(record);
}

/* A property's value as UTF-8, "" when unset; NULL when memory runs out. */
static char *utf8_property(MSIHANDLE install, const WCHAR *name)
{
    WCHAR *value = property(install, name);
    char *text = NULL;
    if (value == NULL)
        return NULL;
    int length = WideCharToMultiByte(CP_UTF8, 0, value, -1, NULL, 0, NULL, NULL);
    text = length > 0 ? malloc((size_t)length) : NULL;
    if (text != NULL && WideCharToMultiByte(CP_UTF8, 0, value, -1, text, length, NULL, NULL) != length) {
        free(text);
        text = NULL;
    }
    free(value);
    return text;
}

#include "hostfolder_io.h"
#include "oa_records.h"

/* The folder the configuration file names, else NULL with a reason said. */
static WCHAR *configured_folder(MSIHANDLE install, const WCHAR *config, const WCHAR *key, const WCHAR *sub)
{
    char *data = NULL, *found = NULL, *key_utf8 = NULL;
    WCHAR *base = NULL, *folder = NULL;
    size_t size = 0;
    data = read_config(config, &size);
    if (data == NULL) {
        say(install, L"the configuration file could not be read");
        goto out;
    }
    int key_length = WideCharToMultiByte(CP_UTF8, 0, key, -1, NULL, 0, NULL, NULL);
    key_utf8 = key_length > 0 ? malloc((size_t)key_length) : NULL;
    found = malloc(size + 1);
    if (key_utf8 == NULL || found == NULL ||
        WideCharToMultiByte(CP_UTF8, 0, key, -1, key_utf8, key_length, NULL, NULL) != key_length)
        goto out;
    int state = top_level(data, size, key_utf8, found);
    if (state != 1) {
        say(install, state < 0 ? L"the configuration file is not one JSON object" : L"the configuration names no folder");
        goto out;
    }
    base = wide(found);
    folder = base ? host_folder(base, sub) : NULL;
    if (folder == NULL)
        say(install, L"the configured folder is not a local folder holding the extension folder's parent");
out:
    free(data);
    free(found);
    free(key_utf8);
    free(base);
    return folder;
}

/* The first ready local installation the application's list names, else NULL. */
static WCHAR *listed_folder(MSIHANDLE install, const WCHAR *records, const WCHAR *sub)
{
    char *path = utf8_property(install, L"OaHostRecordPath"), *status = utf8_property(install, L"OaHostRecordStatus"),
         *ready = utf8_property(install, L"OaHostRecordReady"), *source = utf8_property(install, L"OaHostRecordSource"),
         *remote = utf8_property(install, L"OaHostRecordRemote"), *address = utf8_property(install, L"OaHostRecordAddress");
    WCHAR *base = property(install, L"OaHostInstallBase"), *folder = NULL;
    if (path != NULL && *path && status != NULL && ready != NULL && source != NULL && remote != NULL && address != NULL &&
        base != NULL) {
        host_records scan = {path, status, ready, source, remote, address, base, sub, NULL};
        folder = records_host_folder(records, &scan);
        if (folder == NULL)
            say(install, L"the application's list of installations names no ready local installation");
    }
    free(path);
    free(status);
    free(ready);
    free(source);
    free(remote);
    free(address);
    free(base);
    return folder;
}

__declspec(dllexport) UINT __stdcall FindHostFolder(MSIHANDLE install)
{
    UINT result = ERROR_INSTALL_FAILURE;
    WCHAR *config = property(install, L"OaHostConfig");
    WCHAR *key = property(install, L"OaHostKey");
    WCHAR *sub = property(install, L"OaHostSubfolder");
    WCHAR *records = property(install, L"OaHostRecords");
    WCHAR *folder = NULL;
    if (config == NULL || key == NULL || sub == NULL || records == NULL || !*config || !*key || !*sub)
        goto out;
    if (MsiSetPropertyW(install, L"OaHostBase", L"") != ERROR_SUCCESS ||
        MsiSetPropertyW(install, L"OaHostFound", L"") != ERROR_SUCCESS)
        goto out;
    result = ERROR_SUCCESS;
    folder = configured_folder(install, config, key, sub);
    if (folder == NULL && *records)
        folder = listed_folder(install, records, sub);
    if (folder == NULL || !host_base_from_folder(folder, sub))
        goto out;
    if (MsiSetPropertyW(install, L"OaHostBase", folder) != ERROR_SUCCESS ||
        MsiSetPropertyW(install, L"OaHostFound", L"1") != ERROR_SUCCESS)
        result = ERROR_INSTALL_FAILURE;
    else
        say(install, folder);
out:
    free(config);
    free(key);
    free(sub);
    free(records);
    free(folder);
    return result;
}
