// Source-compatible adapter for the official libdave 1.3.0 C++ interfaces.
#include <algorithm>
#include <atomic>
#include <dave/dave_interfaces.h>
#include <dave/key_serialization.h>
#include <dave/logger.h>
#include <dave/persisted_key_pair.h>
#include <exception>
#include <iostream>
#include <mls/crypto.h>
#include <utility>

extern "C" {
using CppLogCallback = void (*)(int, const char*, int, const uint8_t*, size_t, uintptr_t);
void rsdaveSetCppLogSink(CppLogCallback, uintptr_t);
bool rsdaveEmitCppLog(int, const char*, int, const uint8_t*, size_t);
struct RsProvider {
    uintptr_t object;
    bool (*get)(uintptr_t, uint32_t, uint8_t*);
    void (*erase)(uintptr_t, uint32_t);
    void (*destroy)(uintptr_t);
};
void rsdaveSessionInitCpp(DAVESessionHandle,
                          uint16_t,
                          uint64_t,
                          const char*,
                          size_t,
                          const char*,
                          uint8_t**,
                          size_t*);
void rsdavePersistedPublicKey(const char*, uint8_t**, size_t*, uint8_t**, size_t*);
const uint8_t* rsdaveKeyRatchetSecret(DAVEKeyRatchetHandle);
void* rsdaveRatchetOpen(DAVEKeyRatchetHandle);
bool rsdaveRatchetGet(void*, uint32_t, uint8_t*);
void rsdaveRatchetDelete(void*, uint32_t);
void rsdaveRatchetClose(void*);
void rsdaveEncryptorSetProvider(DAVEEncryptorHandle, RsProvider, const uint8_t*, size_t);
int rsdaveEncryptorCodec(DAVEEncryptorHandle, uint32_t);
void rsdaveDecryptorSetProvider(DAVEDecryptorHandle, RsProvider, const uint8_t*, size_t, uint64_t);
void rsdaveDecryptorRetire(DAVEDecryptorHandle, uint64_t);
void rsdaveDecryptorPassthrough(DAVEDecryptorHandle, bool, uint64_t);
}

namespace discord::dave {
namespace {
using Bytes = std::vector<uint8_t>;
template <class T>
struct Output {
    T* data = nullptr;
    size_t size = 0;
    ~Output() { daveFree(data); }
    std::vector<T> copy() const
    {
        return size ? std::vector<T>(data, data + size) : std::vector<T>{};
    }
};
void wipe(void* data, size_t size) noexcept
{
    auto p = static_cast<volatile uint8_t*>(data);
    while (size--)
        *p++ = 0;
}
struct PrivateString {
    std::string value;
    ~PrivateString() { wipe(value.data(), value.size()); }
};
struct PrivateOutput : Output<uint8_t> {
    ~PrivateOutput() { wipe(data, size); }
};
const ::mlspp::CipherSuite suite{::mlspp::CipherSuite::ID::P256_AES128GCM_SHA256_P256};
thread_local std::exception_ptr* versionCallbackError = nullptr;

class Ratchet final : public IKeyRatchet {
    DAVEKeyRatchetHandle secret_;
    void* keys_;

public:
    explicit Ratchet(DAVEKeyRatchetHandle h)
      : secret_(h)
      , keys_(rsdaveRatchetOpen(h))
    {
    }
    ~Ratchet() override
    {
        rsdaveRatchetClose(keys_);
        daveKeyRatchetDestroy(secret_);
    }
    Bytes GetDomainIdentity() const noexcept override
    {
        auto p = rsdaveKeyRatchetSecret(secret_);
        return Bytes(p, p + 16);
    }
    EncryptionKey GetKey(KeyGeneration generation) noexcept override
    {
        ::mlspp::bytes_ns::bytes key(16);
        return rsdaveRatchetGet(keys_, generation, key.data()) ? std::move(key) : EncryptionKey{};
    }
    void DeleteKey(KeyGeneration generation) noexcept override
    {
        rsdaveRatchetDelete(keys_, generation);
    }
};

// Flush host logging and destruction after the outer media call leaves Rust.
class MediaCall {
    static thread_local MediaCall* active_;
    std::vector<std::function<void()>> pending_;

public:
    MediaCall()
    {
        if (!active_)
            active_ = this;
    }
    ~MediaCall()
    {
        if (active_ != this)
            return;
        active_ = nullptr;
        for (auto& event : pending_)
            event();
    }
    template <class Fn>
    static void defer(Fn fn)
    {
        if (active_)
            active_->pending_.emplace_back(std::move(fn));
        else
            fn();
    }
};
thread_local MediaCall* MediaCall::active_ = nullptr;

RsProvider releaseProvider(std::unique_ptr<IKeyRatchet> key)
{
    return {
      reinterpret_cast<uintptr_t>(key.release()),
      [](uintptr_t p, uint32_t gen, uint8_t* out) noexcept {
          // EncryptionKey wipes the returned storage, including rejected keys.
          EncryptionKey value = reinterpret_cast<IKeyRatchet*>(p)->GetKey(gen);
#ifdef RSDAVE_CPP_OPENSSL_RATCHETS
          if (value.size() < 16)
#else
          if (value.size() != 16)
#endif
              return false;
          std::copy_n(value.data(), 16, out);
          return true;
      },
      [](uintptr_t p, uint32_t gen) noexcept { reinterpret_cast<IKeyRatchet*>(p)->DeleteKey(gen); },
      [](uintptr_t p) noexcept {
          MediaCall::defer([p] { delete reinterpret_cast<IKeyRatchet*>(p); });
      }};
}

template <class Handle, class Ids, class Signature>
RosterMap roster(Handle result, Ids ids, Signature signature)
{
    Output<uint64_t> users;
    ids(result, &users.data, &users.size);
    RosterMap changes;
    for (size_t i = 0; i < users.size; ++i) {
        Output<uint8_t> key;
        signature(result, users.data[i], &key.data, &key.size);
        changes.emplace(users.data[i], key.copy());
    }
    return changes;
}

class Session final : public mls::ISession {
    mls::MLSFailureCallback failure_;
    DAVESessionHandle handle_;

public:
    Session(mls::KeyPairContextType ctx, const std::string& auth, mls::MLSFailureCallback cb)
      : failure_(std::move(cb))
      , handle_(daveSessionCreate(
          const_cast<void*>(static_cast<const void*>(ctx)),
          auth.c_str(),
          [](const char* s, const char* r, void* data) noexcept {
              auto& handler = static_cast<Session*>(data)->failure_;
              if (handler)
                  handler(s, r);
          },
          this))
    {
    }
    ~Session() override { daveSessionDestroy(handle_); }
    bool valid() const { return handle_ != nullptr; }
    void Init(ProtocolVersion v,
              uint64_t group,
              const std::string& user,
              std::shared_ptr<::mlspp::SignaturePrivateKey>& key) noexcept override
    {
        PrivateOutput out;
        PrivateString input{key ? mls::SigningKeyToJwk(*key, v) : std::string{}};
        rsdaveSessionInitCpp(handle_,
                             v,
                             group,
                             user.c_str(),
                             user.size(),
                             key ? input.value.c_str() : nullptr,
                             &out.data,
                             &out.size);
        if (out.size) {
            PrivateString jwk{std::string(reinterpret_cast<char*>(out.data), out.size)};
            key = mls::SigningKeyFromJwk(jwk.value, v);
        }
    }
    void Reset() noexcept override { daveSessionReset(handle_); }
    void SetProtocolVersion(ProtocolVersion v) noexcept override
    {
        daveSessionSetProtocolVersion(handle_, v);
    }
    ProtocolVersion GetProtocolVersion() const noexcept override
    {
        return daveSessionGetProtocolVersion(handle_);
    }
    Bytes GetLastEpochAuthenticator() const noexcept override
    {
        Output<uint8_t> b;
        daveSessionGetLastEpochAuthenticator(handle_, &b.data, &b.size);
        return b.copy();
    }
    void SetExternalSender(const Bytes& b) noexcept override
    {
        daveSessionSetExternalSender(handle_, b.data(), b.size());
    }
    void AddRecognizedUser(const std::string& u) noexcept override
    {
        if (u.find('\0') == std::string::npos)
            daveSessionAddRecognizedUser(handle_, u.c_str());
    }
    void RemoveRecognizedUser(const std::string& u) noexcept override
    {
        if (u.find('\0') == std::string::npos)
            daveSessionRemoveRecognizedUser(handle_, u.c_str());
    }
    std::optional<Bytes> ProcessProposals(Bytes b) noexcept override
    {
        Output<uint8_t> out;
        daveSessionProcessProposals(handle_, b.data(), b.size(), &out.data, &out.size);
        if (!out.data)
            return std::nullopt;
        return out.copy();
    }
    RosterVariant ProcessCommit(Bytes b) noexcept override
    {
        auto r = daveSessionProcessCommit(handle_, b.data(), b.size());
        std::unique_ptr<DAVECommitResultHandle_s, decltype(&daveCommitResultDestroy)> guard(
          r, daveCommitResultDestroy);
        if (!r || daveCommitResultIsFailed(r))
            return failed_t{};
        if (daveCommitResultIsIgnored(r))
            return ignored_t{};
        return roster(
          r, daveCommitResultGetRosterMemberIds, daveCommitResultGetRosterMemberSignature);
    }
    std::optional<RosterMap> ProcessWelcome(Bytes b) noexcept override
    {
        auto r = daveSessionProcessWelcome(handle_, b.data(), b.size());
        if (!r)
            return std::nullopt;
        std::unique_ptr<DAVEWelcomeResultHandle_s, decltype(&daveWelcomeResultDestroy)> guard(
          r, daveWelcomeResultDestroy);
        return roster(
          r, daveWelcomeResultGetRosterMemberIds, daveWelcomeResultGetRosterMemberSignature);
    }
    Bytes GetMarshalledKeyPackage() noexcept override
    {
        Output<uint8_t> b;
        daveSessionGetMarshalledKeyPackage(handle_, &b.data, &b.size);
        return b.copy();
    }
    std::unique_ptr<IKeyRatchet> GetKeyRatchet(const std::string& user) const noexcept override
    {
        auto h = daveSessionGetKeyRatchet(handle_, user.c_str());
        return h ? std::make_unique<Ratchet>(h) : nullptr;
    }
    void GetPairwiseFingerprint(uint16_t v,
                                const std::string& user,
                                PairwiseFingerprintCallback callback) const noexcept override
    {
        if (!callback)
            return;
        auto* arg = new PairwiseFingerprintCallback(std::move(callback));
        daveSessionGetPairwiseFingerprint(
          handle_,
          v,
          user.c_str(),
          [](const uint8_t* p, size_t n, void* arg) noexcept {
              std::unique_ptr<PairwiseFingerprintCallback> cb(
                static_cast<PairwiseFingerprintCallback*>(arg));
              (*cb)(n ? Bytes(p, p + n) : Bytes{});
          },
          arg);
    }
};

class Encryptor final : public IEncryptor {
    DAVEEncryptorHandle h_ = daveEncryptorCreate();
    std::shared_ptr<ProtocolVersionChangedCallback> callback_;

public:
    ~Encryptor() override
    {
        MediaCall call;
        daveEncryptorDestroy(std::exchange(h_, nullptr));
    }
    void SetKeyRatchet(std::unique_ptr<IKeyRatchet> k) override
    {
        MediaCall call;
        if (!k) {
            daveEncryptorSetKeyRatchet(h_, nullptr);
            return;
        }
        // Adopt the returned vector in zeroizing storage. It can contain a base secret.
        EncryptionKey id(k->GetDomainIdentity());
        rsdaveEncryptorSetProvider(h_, releaseProvider(std::move(k)), id.data(), id.size());
    }
    void SetPassthroughMode(bool mode) override
    {
        std::exception_ptr error;
        auto previous = std::exchange(versionCallbackError, &error);
        daveEncryptorSetPassthroughMode(h_, mode);
        versionCallbackError = previous;
        if (error)
            std::rethrow_exception(error);
    }
    bool HasKeyRatchet() const override { return daveEncryptorHasKeyRatchet(h_); }
    bool IsPassthroughMode() const override { return daveEncryptorIsPassthroughMode(h_); }
    void AssignSsrcToCodec(uint32_t ssrc, Codec c) override
    {
        daveEncryptorAssignSsrcToCodec(h_, ssrc, static_cast<DAVECodec>(c));
    }
    Codec CodecForSsrc(uint32_t ssrc) override
    {
        return static_cast<Codec>(rsdaveEncryptorCodec(h_, ssrc));
    }
    ResultCode Encrypt(MediaType media,
                       uint32_t ssrc,
                       ArrayView<const uint8_t> in,
                       ArrayView<uint8_t> out,
                       size_t* n) override
    {
        MediaCall call;
        return static_cast<ResultCode>(daveEncryptorEncrypt(h_,
                                                            static_cast<DAVEMediaType>(media),
                                                            ssrc,
                                                            in.data(),
                                                            in.size(),
                                                            out.data(),
                                                            out.size(),
                                                            n));
    }
    size_t GetMaxCiphertextByteSize(MediaType m, size_t n) override
    {
        return daveEncryptorGetMaxCiphertextByteSize(h_, static_cast<DAVEMediaType>(m), n);
    }
    EncryptorStats GetStats(MediaType m) const override
    {
        EncryptorStats s{};
        daveEncryptorGetStats(h_, static_cast<DAVEMediaType>(m), &s);
        return s;
    }
    void SetProtocolVersionChangedCallback(ProtocolVersionChangedCallback cb) override
    {
        std::atomic_store(&callback_,
                          std::make_shared<ProtocolVersionChangedCallback>(std::move(cb)));
        daveEncryptorSetProtocolVersionChangedCallback(
          h_,
          [](void* p) noexcept {
              auto f = std::atomic_load(&static_cast<Encryptor*>(p)->callback_);
              try {
                  if (f && *f)
                      (*f)();
              }
              catch (...) {
                  if (versionCallbackError)
                      *versionCallbackError = std::current_exception();
              }
          },
          this);
    }
    ProtocolVersion GetProtocolVersion() const override
    {
        return daveEncryptorGetProtocolVersion(h_);
    }
};
class Decryptor final : public IDecryptor {
    DAVEDecryptorHandle h_ = daveDecryptorCreate();

public:
    ~Decryptor() override
    {
        MediaCall call;
        daveDecryptorDestroy(std::exchange(h_, nullptr));
    }
    void TransitionToKeyRatchet(std::unique_ptr<IKeyRatchet> k, Duration expiry) override
    {
        MediaCall call;
        const auto seconds = std::max<int64_t>(0, expiry.count());
        if (!k) {
            rsdaveDecryptorRetire(h_, seconds);
            return;
        }
        EncryptionKey id(k->GetDomainIdentity());
        rsdaveDecryptorSetProvider(
          h_, releaseProvider(std::move(k)), id.data(), id.size(), seconds);
    }
    void TransitionToPassthroughMode(bool mode, Duration expiry) override
    {
        rsdaveDecryptorPassthrough(h_, mode, std::max<int64_t>(0, expiry.count()));
    }
    ResultCode Decrypt(MediaType m,
                       ArrayView<const uint8_t> in,
                       ArrayView<uint8_t> out,
                       size_t* n) override
    {
        MediaCall call;
        return static_cast<ResultCode>(daveDecryptorDecrypt(
          h_, static_cast<DAVEMediaType>(m), in.data(), in.size(), out.data(), out.size(), n));
    }
    size_t GetMaxPlaintextByteSize(MediaType m, size_t n) override
    {
        return daveDecryptorGetMaxPlaintextByteSize(h_, static_cast<DAVEMediaType>(m), n);
    }
    DecryptorStats GetStats(MediaType m) const override
    {
        DecryptorStats s{};
        daveDecryptorGetStats(h_, static_cast<DAVEMediaType>(m), &s);
        return s;
    }
};
} // namespace

ProtocolVersion MaxSupportedProtocolVersion()
{
    return daveMaxSupportedProtocolVersion();
}
std::unique_ptr<IEncryptor> CreateEncryptor()
{
    return std::make_unique<Encryptor>();
}
std::unique_ptr<IDecryptor> CreateDecryptor()
{
    return std::make_unique<Decryptor>();
}
namespace mls {
std::unique_ptr<ISession> CreateSession(KeyPairContextType ctx,
                                        std::string auth,
                                        MLSFailureCallback cb) noexcept
{
    if (auth.find('\0') != std::string::npos)
        return nullptr;
    auto s = std::make_unique<Session>(ctx, auth, std::move(cb));
    return s->valid() ? std::move(s) : nullptr;
}
std::string SigningKeyToJwk(const ::mlspp::SignaturePrivateKey& key, ProtocolVersion) noexcept
{
    try {
        return key.to_jwk(suite);
    }
    catch (const std::exception&) {
        return {};
    }
}
std::shared_ptr<::mlspp::SignaturePrivateKey> SigningKeyFromJwk(const std::string& jwk,
                                                                ProtocolVersion) noexcept
{
    try {
        return std::make_shared<::mlspp::SignaturePrivateKey>(
          ::mlspp::SignaturePrivateKey::from_jwk(suite, jwk));
    }
    catch (const std::exception&) {
        return {};
    }
}
KeyAndSelfSignature GetPersistedPublicKey(KeyPairContextType,
                                          const std::string& session,
                                          SignatureVersion) noexcept
{
    if (session.find('\0') != std::string::npos)
        return {};
    Output<uint8_t> pk, signature;
    rsdavePersistedPublicKey(session.c_str(), &pk.data, &pk.size, &signature.data, &signature.size);
    return {pk.copy(), signature.copy()};
}
} // namespace mls
void SetLogSink(LogSink sink)
{
    rsdaveSetCppLogSink(sink ? +[](int level, const char* file, int line,
                                 const uint8_t* message, size_t size, uintptr_t context) noexcept {
        reinterpret_cast<LogSink>(context)(static_cast<LoggingSeverity>(level), file, line,
                                           std::string(reinterpret_cast<const char*>(message), size));
    } : nullptr, reinterpret_cast<uintptr_t>(sink));
}
LogStreamer::LogStreamer(LoggingSeverity s, const char* f, int line)
  : severity_(s)
  , file_(f)
  , line_(line)
{
}
LogStreamer::~LogStreamer()
{
    auto text = stream_.str();
    if (text.empty())
        return;
    MediaCall::defer(
      [text = std::move(text), file = std::string(file_), level = severity_, line = line_] {
          if (!rsdaveEmitCppLog(level,
                                file.c_str(),
                                line,
                                reinterpret_cast<const uint8_t*>(text.data()),
                                text.size()) &&
              level != LS_NONE)
              std::cout << "(" << file << ":" << line << ") " << text << std::endl;
      });
}
} // namespace discord::dave
