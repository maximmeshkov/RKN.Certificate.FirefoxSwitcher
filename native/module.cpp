// External CA certificates and server-auth trust records for approved roots.
#include <algorithm>
#include <array>
#include <cstring>
#include <mutex>
#include <memory>
#include "certificate_files.h"

#define CK_PTR *
#define CK_DECLARE_FUNCTION(ret, name) ret name
#define CK_DECLARE_FUNCTION_POINTER(ret, name) ret (*name)
#define CK_CALLBACK_FUNCTION(ret, name) ret (*name)
#define NULL_PTR nullptr
#pragma pack(push, 1)
#include "include/pkcs11.h"
#pragma pack(pop)

namespace {
constexpr CK_SLOT_ID slot = 1;
// PKCS #11 v3.2 trust-object attributes, used with the standard v2.40
// function table. See NSS lib/util/pkcs11t.h.
constexpr CK_ULONG certClass = CKO_CERTIFICATE, trustClass = 0x0b;
constexpr CK_ATTRIBUTE_TYPE serverAuth = 0x62c, clientAuth = 0x62d;
constexpr CK_ATTRIBUTE_TYPE codeSigning = 0x62e, emailProtection = 0x62f;
constexpr CK_ATTRIBUTE_TYPE certHash = 0x635;
constexpr CK_MECHANISM_TYPE hashMechanism = CKM_SHA256;
constexpr CK_ULONG certType = CKC_X_509;
constexpr CK_ULONG serverAnchor = 2, unknown = 0;
constexpr CK_BBOOL yes = CK_TRUE, no = CK_FALSE;
constexpr char label[] = "Firefox local HTTPS certificates";

using certificate_files::Bytes;
using certificate_files::Certificate;
using certificate_files::CertificateSet;
template<class T> constexpr Bytes bytes(const T& value) {
    return {&value, static_cast<CK_ULONG>(sizeof(value))};
}
template<class T> Bytes bytes(const T&&) = delete;
Bytes attribute(const CertificateSet& set, CK_OBJECT_HANDLE object, CK_ATTRIBUTE_TYPE key) {
    const bool trust = object > set.count;
    const size_t index = trust ? set.anchors[object - set.count - 1] : object - 1;
    const Certificate& c = set.certificates[index];
    switch (key) {
        case CKA_CLASS: return trust ? bytes(trustClass) : bytes(certClass);
        case CKA_TOKEN: return bytes(yes);
        case CKA_PRIVATE: case CKA_MODIFIABLE: return bytes(no);
        case CKA_LABEL: return c.label;
        case CKA_ISSUER: return c.issuer;
        case CKA_SUBJECT: return c.subject;
        case CKA_SERIAL_NUMBER: return c.serial;
    }
    if (!trust) {
        switch (key) {
            case CKA_CERTIFICATE_TYPE: return bytes(certType);
            case CKA_ID: return c.sha256;
            case CKA_VALUE: return c.der;
        }
    } else {
        switch (key) {
            case serverAuth: return bytes(serverAnchor);
            case clientAuth: case codeSigning: case emailProtection: return bytes(unknown);
            case CKA_NAME_HASH_ALGORITHM: return bytes(hashMechanism);
            case certHash: return c.sha256;
        }
    }
    return {nullptr, 0};
}

struct Session {
    std::shared_ptr<const CertificateSet> set;
    bool open = false, searching = false;
    std::array<CK_OBJECT_HANDLE, 2 * certificate_files::maxCertificates> matches{};
    size_t next = 0, count = 0;
};
std::array<Session, 64> sessions;
std::mutex lock;
std::shared_ptr<const CertificateSet> current;
size_t clients = 0;

Session* session(CK_SESSION_HANDLE id) {
    if (id == 0 || id > sessions.size() || !sessions[id - 1].open) return nullptr;
    return &sessions[id - 1];
}
template<size_t N> void padded(CK_CHAR (&out)[N], const char* text) {
    memset(out, ' ', N);
    memcpy(out, text, (std::min)(N, strlen(text)));
}
bool matches(const CertificateSet& set, CK_OBJECT_HANDLE object, CK_ATTRIBUTE_PTR attrs, CK_ULONG count) {
    for (CK_ULONG i = 0; i < count; ++i) {
        auto value = attribute(set, object, attrs[i].type);
        if (!value.data || !attrs[i].pValue || value.size != attrs[i].ulValueLen ||
            memcmp(value.data, attrs[i].pValue, value.size) != 0) return false;
    }
    return true;
}
}

CK_RV C_Initialize(CK_VOID_PTR) {
    std::lock_guard guard(lock);
    // NSS may register this DLL again before finalizing the old slot (e.g. after a TLS request).
    // Each session retains the exact verified set it opened with.
    try {
        auto loaded = std::make_shared<CertificateSet>();
        if (!loaded->load()) return CKR_DEVICE_ERROR;
        current = std::move(loaded);
        ++clients;
    } catch (...) {
        return CKR_GENERAL_ERROR;
    }
    return CKR_OK;
}
CK_RV C_Finalize(CK_VOID_PTR reserved) {
    std::lock_guard guard(lock);
    if (reserved) return CKR_ARGUMENTS_BAD;
    if (!clients) return CKR_CRYPTOKI_NOT_INITIALIZED;
    if (--clients == 0) {
        sessions.fill({});
        current.reset();
    }
    return CKR_OK;
}
CK_RV C_GetInfo(CK_INFO_PTR info) {
    if (!info) return CKR_ARGUMENTS_BAD;
    *info = {};
    info->cryptokiVersion = {2, 40};
    info->libraryVersion = {1, 0};
    padded(info->manufacturerID, "Firefox Certificate Switcher");
    padded(info->libraryDescription, "Local HTTPS CA switch");
    return CKR_OK;
}
CK_RV C_GetSlotList(CK_BBOOL, CK_SLOT_ID_PTR out, CK_ULONG_PTR count) {
    if (!count) return CKR_ARGUMENTS_BAD;
    auto capacity = out ? *count : 0;
    *count = 1;
    if (!out) return CKR_OK;
    if (capacity < 1) return CKR_BUFFER_TOO_SMALL;
    out[0] = slot;
    return CKR_OK;
}
CK_RV C_GetSlotInfo(CK_SLOT_ID id, CK_SLOT_INFO_PTR info) {
    if (id != slot) return CKR_SLOT_ID_INVALID;
    if (!info) return CKR_ARGUMENTS_BAD;
    *info = {};
    std::lock_guard guard(lock);
    const auto* description = current && current->folderName.size() <= sizeof(info->slotDescription)
        ? current->folderName.c_str() : "Local HTTPS certificates";
    padded(info->slotDescription, description);
    padded(info->manufacturerID, "Firefox Certificate Switcher");
    info->flags = CKF_TOKEN_PRESENT;
    return CKR_OK;
}
CK_RV C_GetTokenInfo(CK_SLOT_ID id, CK_TOKEN_INFO_PTR info) {
    if (id != slot) return CKR_SLOT_ID_INVALID;
    if (!info) return CKR_ARGUMENTS_BAD;
    *info = {};
    padded(info->label, label);
    padded(info->manufacturerID, "Firefox Certificate Switcher");
    padded(info->model, "CA");
    padded(info->serialNumber, "1");
    padded(info->utcTime, "");
    info->flags = CKF_WRITE_PROTECTED | CKF_TOKEN_INITIALIZED;
    info->ulMaxSessionCount = static_cast<CK_ULONG>(sessions.size());
    info->ulSessionCount = CK_UNAVAILABLE_INFORMATION;
    return CKR_OK;
}
CK_RV C_GetMechanismList(CK_SLOT_ID id, CK_MECHANISM_TYPE_PTR, CK_ULONG_PTR count) {
    if (id != slot) return CKR_SLOT_ID_INVALID;
    if (!count) return CKR_ARGUMENTS_BAD;
    *count = 0;
    return CKR_OK;
}
CK_RV C_OpenSession(CK_SLOT_ID id, CK_FLAGS flags, CK_VOID_PTR, CK_NOTIFY,
                    CK_SESSION_HANDLE_PTR out) {
    if (id != slot) return CKR_SLOT_ID_INVALID;
    if (!out) return CKR_ARGUMENTS_BAD;
    if (flags & CKF_RW_SESSION) return CKR_TOKEN_WRITE_PROTECTED;
    if (!(flags & CKF_SERIAL_SESSION)) return CKR_SESSION_PARALLEL_NOT_SUPPORTED;
    std::lock_guard guard(lock);
    if (!current) return CKR_CRYPTOKI_NOT_INITIALIZED;
    for (size_t i = 0; i < sessions.size(); ++i) {
        if (sessions[i].open) continue;
        sessions[i].set = current;
        sessions[i].open = true;
        *out = static_cast<CK_SESSION_HANDLE>(i + 1);
        return CKR_OK;
    }
    return CKR_SESSION_COUNT;
}
CK_RV C_CloseSession(CK_SESSION_HANDLE id) {
    std::lock_guard guard(lock);
    auto s = session(id);
    if (!s) return CKR_SESSION_HANDLE_INVALID;
    *s = {};
    return CKR_OK;
}
CK_RV C_CloseAllSessions(CK_SLOT_ID id) {
    if (id != slot) return CKR_SLOT_ID_INVALID;
    std::lock_guard guard(lock);
    sessions.fill({});
    return CKR_OK;
}
CK_RV C_GetSessionInfo(CK_SESSION_HANDLE id, CK_SESSION_INFO_PTR info) {
    std::lock_guard guard(lock);
    if (!session(id)) return CKR_SESSION_HANDLE_INVALID;
    if (!info) return CKR_ARGUMENTS_BAD;
    *info = {slot, CKS_RO_PUBLIC_SESSION, CKF_SERIAL_SESSION, 0};
    return CKR_OK;
}
CK_RV C_GetAttributeValue(CK_SESSION_HANDLE id, CK_OBJECT_HANDLE object,
                          CK_ATTRIBUTE_PTR attrs, CK_ULONG count) {
    std::lock_guard guard(lock);
    auto s = session(id);
    if (!s) return CKR_SESSION_HANDLE_INVALID;
    if (object < 1 || object > s->set->objectCount()) return CKR_OBJECT_HANDLE_INVALID;
    if (!attrs && count) return CKR_ARGUMENTS_BAD;
    CK_RV result = CKR_OK;
    for (CK_ULONG i = 0; i < count; ++i) {
        auto& a = attrs[i];
        auto v = attribute(*s->set, object, a.type);
        if (!v.data) {
            a.ulValueLen = CK_UNAVAILABLE_INFORMATION;
            result = CKR_ATTRIBUTE_TYPE_INVALID;
        } else if (a.pValue && a.ulValueLen < v.size) {
            a.ulValueLen = CK_UNAVAILABLE_INFORMATION;
            result = CKR_BUFFER_TOO_SMALL;
        } else {
            if (a.pValue) memcpy(a.pValue, v.data, v.size);
            a.ulValueLen = v.size;
        }
    }
    return result;
}
CK_RV C_FindObjectsInit(CK_SESSION_HANDLE id, CK_ATTRIBUTE_PTR attrs, CK_ULONG count) {
    std::lock_guard guard(lock);
    auto s = session(id);
    if (!s) return CKR_SESSION_HANDLE_INVALID;
    if (!attrs && count) return CKR_ARGUMENTS_BAD;
    if (s->searching) return CKR_OPERATION_ACTIVE;
    s->searching = true;
    s->next = s->count = 0;
    for (CK_OBJECT_HANDLE object = 1; object <= s->set->objectCount(); ++object) {
        if (matches(*s->set, object, attrs, count)) s->matches[s->count++] = object;
    }
    return CKR_OK;
}
CK_RV C_FindObjects(CK_SESSION_HANDLE id, CK_OBJECT_HANDLE_PTR out,
                    CK_ULONG capacity, CK_ULONG_PTR count) {
    std::lock_guard guard(lock);
    auto s = session(id);
    if (!s) return CKR_SESSION_HANDLE_INVALID;
    if (!s->searching) return CKR_OPERATION_NOT_INITIALIZED;
    if (!count || (!out && capacity)) return CKR_ARGUMENTS_BAD;
    *count = 0;
    while (*count < capacity && s->next < s->count) out[(*count)++] = s->matches[s->next++];
    return CKR_OK;
}
CK_RV C_FindObjectsFinal(CK_SESSION_HANDLE id) {
    std::lock_guard guard(lock);
    auto s = session(id);
    if (!s) return CKR_SESSION_HANDLE_INVALID;
    if (!s->searching) return CKR_OPERATION_NOT_INITIALIZED;
    s->searching = false;
    return CKR_OK;
}

// Supply a correctly typed unsupported function for every unused v2.40 entry.
template<class... Args> static CK_RV unsupported(Args...) { return CKR_FUNCTION_NOT_SUPPORTED; }
static CK_FUNCTION_LIST functionTable() {
    CK_FUNCTION_LIST f{};
    f.version = {2, 40};
#define CK_PKCS11_FUNCTION_INFO(name) f.name = unsupported;
#include "include/pkcs11f.h"
#undef CK_PKCS11_FUNCTION_INFO
    f.C_Initialize = C_Initialize;
    f.C_Finalize = C_Finalize;
    f.C_GetInfo = C_GetInfo;
    f.C_GetFunctionList = C_GetFunctionList;
    f.C_GetSlotList = C_GetSlotList;
    f.C_GetSlotInfo = C_GetSlotInfo;
    f.C_GetTokenInfo = C_GetTokenInfo;
    f.C_GetMechanismList = C_GetMechanismList;
    f.C_OpenSession = C_OpenSession;
    f.C_CloseSession = C_CloseSession;
    f.C_CloseAllSessions = C_CloseAllSessions;
    f.C_GetSessionInfo = C_GetSessionInfo;
    f.C_GetAttributeValue = C_GetAttributeValue;
    f.C_FindObjectsInit = C_FindObjectsInit;
    f.C_FindObjects = C_FindObjects;
    f.C_FindObjectsFinal = C_FindObjectsFinal;
    return f;
}
CK_RV C_GetFunctionList(CK_FUNCTION_LIST_PTR_PTR out) {
    if (!out) return CKR_ARGUMENTS_BAD;
    static CK_FUNCTION_LIST functions = functionTable();
    *out = &functions;
    return CKR_OK;
}
