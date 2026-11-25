#pragma once
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <wincrypt.h>
#include <array>
#include <algorithm>
#include <cstring>
#include <filesystem>
#include <string>
#include <string_view>
#include <iterator>

extern "C" IMAGE_DOS_HEADER __ImageBase;

namespace certificate_files {
struct Bytes { const void* data; unsigned long size; };
struct Source { const wchar_t* file; const char* label; const char* fileHash; };
constexpr Source sources[] = {
    {L"russian_trusted_root_ca_pem.crt", "Russian Trusted Root CA",
     "936a43fea6e8e525bcc0f81acd9c3d21b4fc4b9b68acea7906d698005afc6504"},
    {L"russian_trusted_sub_ca_pem.crt", "Russian Trusted Sub CA (2022)",
     "f0ae589f36774f29ef3648f7984b08d42fcce6f1ffeeb6236d773daeb2744ea6"},
    {L"russian_trusted_sub_ca_2024_pem.crt", "Russian Trusted Sub CA (2024)",
     "6f9d829c8e6712444fce3624658d8788672849c5d5b7b53fd9cf7e83eac4193e"},
    {L"ecdsa-a1.crt", "TCI ECDSA ROOT A1",
     "c0d07f5f0583ca143db62eefe5af84163ca6515773d53d53ba25f843972ef736"}
};

struct Certificate {
    PCCERT_CONTEXT context = nullptr;
    std::string fileName;
    std::array<BYTE, 32> hash{};
    std::array<BYTE, 64> serialBuffer{};
    Bytes der{}, serial{}, issuer{}, subject{}, sha256{}, label{};
    void clear() {
        if (context) CertFreeCertificateContext(context);
        context = nullptr;
    }
    ~Certificate() { clear(); }
    Certificate() = default;
    Certificate(const Certificate&) = delete;
    Certificate& operator=(const Certificate&) = delete;
};
constexpr size_t maxCertificates = 64;
struct CertificateSet {
    std::string folderName;
    std::array<Certificate, maxCertificates> certificates{};
    std::array<size_t, maxCertificates> anchors{};
    size_t count = 0, anchorCount = 0;
    CertificateSet() = default;
    CertificateSet(const CertificateSet&) = delete;
    CertificateSet& operator=(const CertificateSet&) = delete;
    unsigned long objectCount() const { return static_cast<unsigned long>(count + anchorCount); }
    bool load();
};

inline bool digest(const BYTE* data, DWORD byteCount, std::array<BYTE, 32>& hash) {
    DWORD size = static_cast<DWORD>(hash.size());
    return CryptHashCertificate2(L"SHA256", 0, nullptr, data, byteCount, hash.data(), &size)
        && size == hash.size();
}

inline bool singleSequence(const BYTE* der, DWORD size) {
    if (size < 2 || der[0] != 0x30) return false;
    size_t header = 2, length = der[1];
    if (length >= 128) {
        const size_t octets = length & 0x7f;
        if (!octets || octets > 3 || header + octets > size || !der[2]) return false;
        length = 0;
        for (size_t i = 0; i < octets; ++i) length = (length << 8) | der[header++];
        if (length < 128) return false;
    }
    return length == size - header;
}

inline bool loadFile(const std::filesystem::path& path, const char* label, const char* expectedHash, Certificate& c) {
    // The certificate context keeps its own copy. Allow removing/replacing the file after this read.
    struct File { HANDLE h; ~File() { if (h != INVALID_HANDLE_VALUE) CloseHandle(h); } };
    File file{CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE, nullptr,
                          OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr)};
    BY_HANDLE_FILE_INFORMATION infoOnDisk{};
    if (file.h == INVALID_HANDLE_VALUE || !GetFileInformationByHandle(file.h, &infoOnDisk)
        || (infoOnDisk.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY))) return false;
    std::array<BYTE, 65536> pem{}, decoded{};
    LARGE_INTEGER length{};
    DWORD byteCount = 0;
    if (!GetFileSizeEx(file.h, &length) || length.QuadPart <= 0
        || length.QuadPart > static_cast<LONGLONG>(pem.size())
        || !ReadFile(file.h, pem.data(), static_cast<DWORD>(length.QuadPart), &byteCount, nullptr)
        || byteCount != length.QuadPart) return false;
    std::array<BYTE, 32> fileHash{};
    char hex[65]{};
    DWORD chars = sizeof(hex);
    if (expectedHash && (!digest(pem.data(), byteCount, fileHash)
        || !CryptBinaryToStringA(fileHash.data(), static_cast<DWORD>(fileHash.size()),
                                 CRYPT_STRING_HEXRAW | CRYPT_STRING_NOCRLF, hex, &chars)
        || _stricmp(hex, expectedHash) != 0)) return false;
    DWORD size = static_cast<DWORD>(decoded.size());
    const BYTE* der = decoded.data();
    if (pem[0] == 0x30) { der = pem.data(); size = byteCount; }
    else {
        std::string_view text(reinterpret_cast<const char*>(pem.data()), byteCount);
        constexpr std::string_view begin = "-----BEGIN CERTIFICATE-----", end = "-----END CERTIFICATE-----";
        const auto start = text.find_first_not_of(" \t\r\n");
        if (start == text.npos) return false;
        text = text.substr(start, text.find_last_not_of(" \t\r\n") - start + 1);
        if (text.size() <= begin.size() + end.size() || text.substr(0, begin.size()) != begin
            || text.find(end) != text.size() - end.size()
            || !CryptStringToBinaryA(text.data(), static_cast<DWORD>(text.size()), CRYPT_STRING_BASE64HEADER,
                                     decoded.data(), &size, nullptr, nullptr)) return false;
    }
    if (!singleSequence(der, size) || !digest(der, size, c.hash)) return false;
    c.context = CertCreateCertificateContext(X509_ASN_ENCODING, der, size);
    if (!c.context) return false;
    auto& info = *c.context->pCertInfo;
    DWORD serialSize = static_cast<DWORD>(c.serialBuffer.size());
    if (!CryptEncodeObjectEx(X509_ASN_ENCODING, X509_MULTI_BYTE_UINT, &info.SerialNumber, 0,
                             nullptr, c.serialBuffer.data(), &serialSize)) return false;
    c.der = {c.context->pbCertEncoded, c.context->cbCertEncoded};
    c.serial = {c.serialBuffer.data(), serialSize};
    c.issuer = {info.Issuer.pbData, info.Issuer.cbData};
    c.subject = {info.Subject.pbData, info.Subject.cbData};
    c.sha256 = {c.hash.data(), static_cast<DWORD>(c.hash.size())};
    c.fileName = path.filename().u8string();
    const char* display = label ? label : c.fileName.c_str();
    c.label = {display, static_cast<DWORD>(std::strlen(display))};
    return true;
}

inline bool isRoot(PCCERT_CONTEXT c) {
    const auto info = c->pCertInfo;
    auto ext = CertFindExtension(szOID_BASIC_CONSTRAINTS2, info->cExtension, info->rgExtension);
    CERT_BASIC_CONSTRAINTS2_INFO constraints{};
    DWORD length = sizeof(constraints);
    BYTE usage[2]{};
    return ext && CryptDecodeObjectEx(X509_ASN_ENCODING, X509_BASIC_CONSTRAINTS2,
               ext->Value.pbData, ext->Value.cbData, 0, nullptr, &constraints, &length)
        && constraints.fCA
        && CertCompareCertificateName(X509_ASN_ENCODING, &info->Issuer, &info->Subject)
        && (!CertFindExtension(szOID_KEY_USAGE, info->cExtension, info->rgExtension)
            || (CertGetIntendedKeyUsage(X509_ASN_ENCODING, info, usage, sizeof(usage))
                && (usage[0] & CERT_KEY_CERT_SIGN_KEY_USAGE)))
        && CryptVerifyCertificateSignatureEx(0, X509_ASN_ENCODING, CRYPT_VERIFY_CERT_SIGN_SUBJECT_CERT,
               const_cast<CERT_CONTEXT*>(c), CRYPT_VERIFY_CERT_SIGN_ISSUER_CERT,
               const_cast<CERT_CONTEXT*>(c), 0, nullptr);
}

inline bool CertificateSet::load() {
    std::array<wchar_t, 32768> modulePath{};
    DWORD size = GetModuleFileNameW(reinterpret_cast<HMODULE>(&__ImageBase), modulePath.data(),
                                    static_cast<DWORD>(modulePath.size()));
    if (!size || size >= modulePath.size()) return false;
    const std::filesystem::path module(modulePath.data());
    auto folder = module.parent_path();
    folderName = folder.u8string();
    for (const auto& src : sources) {
        if (!loadFile(folder / src.file, src.label, src.fileHash, certificates[count])) return false;
        if (count == 0 || count == 3) anchors[anchorCount++] = count;
        ++count;
    }
    for (const auto& entry : std::filesystem::directory_iterator(folder)) {
        const auto& path = entry.path();
        const auto name = path.filename().wstring();
        const auto ext = path.extension().wstring();
        if (_wcsicmp(ext.c_str(), L".crt") && _wcsicmp(ext.c_str(), L".cer")
            && _wcsicmp(ext.c_str(), L".der") && _wcsicmp(ext.c_str(), L".pem")) continue;
        if (std::any_of(std::begin(sources), std::end(sources), [&](const Source& src) {
            return _wcsicmp(src.file, name.c_str()) == 0;
        })) continue;
        Certificate overflow;
        auto& c = count == maxCertificates ? overflow : certificates[count];
        if (!loadFile(path, nullptr, nullptr, c) || !isRoot(c.context)
            || std::any_of(certificates.begin(), certificates.begin() + count,
                           [&](const Certificate& existing) { return existing.hash == c.hash; })) {
            c.clear();
            continue;
        }
        if (count == maxCertificates) return false;
        anchors[anchorCount++] = count++;
    }
    return true;
}
}
