#include <dave/dave_interfaces.h>
#include <dave/key_serialization.h>
#include <dave/logger.h>
#include <mls/messages.h>
#include <stdexcept>
#include "external_sender.h"
#include "static_key_ratchet.h"

namespace d = discord::dave;
void check(bool value)
{
    if (!value)
        throw std::runtime_error("public libdave C++ interface check failed");
}
class InspectingRatchet final : public d::test::StaticKeyRatchet {
    std::function<void()> inspect_;

public:
    explicit InspectingRatchet(std::function<void()> inspect)
      : StaticKeyRatchet("777")
      , inspect_(std::move(inspect))
    {
    }
    d::EncryptionKey GetKey(d::KeyGeneration generation) noexcept override
    {
        inspect_();
        return StaticKeyRatchet::GetKey(generation);
    }
};
class SizedRatchet final : public d::test::StaticKeyRatchet {
    size_t size_;

public:
    explicit SizedRatchet(size_t size)
      : StaticKeyRatchet("777")
      , size_(size)
    {
    }
    d::EncryptionKey GetKey(d::KeyGeneration generation) noexcept override
    {
        auto key = StaticKeyRatchet::GetKey(generation).as_vec();
        key.resize(size_);
        return d::EncryptionKey(std::move(key));
    }
};
int main()
{
    int failures = 0;
    auto cb = [&](const auto&, const auto&) { ++failures; };
    auto a = d::mls::CreateSession(nullptr, "", cb), b = d::mls::CreateSession(nullptr, "", cb);
    std::shared_ptr<mlspp::SignaturePrivateKey> key_a, key_b;
    a->Init(1, 123, "11", key_a);
    b->Init(1, 123, "22", key_b);
    check(key_a && key_b);
    const auto jwk = d::mls::SigningKeyToJwk(*key_a, 1);
    check(!jwk.empty());
    auto restored = d::mls::SigningKeyFromJwk(jwk, 1);
    a->Reset();
    a->Init(1, 123, "11", restored);
    d::test::ExternalSender authority(1, 123);
    a->SetExternalSender(authority.GetMarshalledExternalSender());
    b->SetExternalSender(authority.GetMarshalledExternalSender());
    const std::string extended("22\0suffix", 9);
    auto first = authority.ProposeAdd(0, b->GetMarshalledKeyPackage());
    a->AddRecognizedUser(extended);
    check(!a->ProcessProposals(first).has_value() && failures > 0);
    failures = 0;
    a->AddRecognizedUser("22");
    a->RemoveRecognizedUser(extended);
    b->AddRecognizedUser("11");
    auto batch = authority.ProposeAdd(0, b->GetMarshalledKeyPackage());
    auto bundle = a->ProcessProposals(std::move(batch));
    check(bundle.has_value());
    auto [commit, welcome] = authority.SplitCommitWelcome(*bundle);
    check(std::holds_alternative<d::RosterMap>(a->ProcessCommit(commit)));
    check(b->ProcessWelcome(welcome).has_value());
    check(a->GetLastEpochAuthenticator() == b->GetLastEpochAuthenticator());
    auto enc = d::CreateEncryptor();
    auto dec = d::CreateDecryptor();
    enc->AssignSsrcToCodec(7, d::Codec::Opus);
    check(enc->CodecForSsrc(7) == d::Codec::Opus);
    std::vector<uint8_t> plain(160, 17), packet(enc->GetMaxCiphertextByteSize(d::Audio, 160)),
      opened(160);
    for (bool custom : {false, true}) {
        if (custom) {
            enc->SetKeyRatchet(std::make_unique<InspectingRatchet>([&] {
                check(enc->HasKeyRatchet());
                check(enc->GetStats(d::Audio).encryptSuccessCount > 0);
                check(dec->GetStats(d::Audio).decryptSuccessCount > 0);
            }));
            dec->TransitionToKeyRatchet(std::make_unique<InspectingRatchet>([&] {
                                            check(enc->HasKeyRatchet());
                                            check(enc->GetStats(d::Audio).encryptSuccessCount > 0);
                                            check(dec->GetStats(d::Audio).decryptSuccessCount > 0);
                                        }),
                                        std::chrono::seconds(0));
        }
        else {
            enc->SetKeyRatchet(a->GetKeyRatchet("11"));
            dec->TransitionToKeyRatchet(b->GetKeyRatchet("11"));
        }
        size_t n = 0, m = 0;
        check(enc->Encrypt(
                d::Audio, 7, {plain.data(), plain.size()}, {packet.data(), packet.size()}, &n) ==
              d::IEncryptor::Success);
        check(dec->Decrypt(d::Audio, {packet.data(), n}, {opened.data(), opened.size()}, &m) ==
              d::IDecryptor::Success);
        check(m == plain.size() && opened == plain);
    }
    for (size_t size : {15, 32}) {
        auto sized = d::CreateEncryptor();
        sized->AssignSsrcToCodec(7, d::Codec::Opus);
        sized->SetKeyRatchet(std::make_unique<SizedRatchet>(size));
        size_t n = 0;
        const auto result = sized->Encrypt(
          d::Audio, 7, {plain.data(), plain.size()}, {packet.data(), packet.size()}, &n);
#ifdef RSDAVE_CPP_OPENSSL_RATCHETS
        if (size == 32) {
            auto regular = d::CreateDecryptor();
            regular->TransitionToKeyRatchet(std::make_unique<d::test::StaticKeyRatchet>("777"));
            size_t m = 0;
            check(result == d::IEncryptor::Success);
            check(regular->Decrypt(d::Audio, {packet.data(), n}, {opened.data(), opened.size()}, &m) ==
                  d::IDecryptor::Success);
            check(m == plain.size() && opened == plain);
            continue;
        }
#endif
        check(result != d::IEncryptor::Success);
    }
    struct CallbackError {};
    enc->SetProtocolVersionChangedCallback([] { throw CallbackError{}; });
    bool callbackThrew = false;
    try {
        enc->SetPassthroughMode(true);
    }
    catch (const CallbackError&) {
        callbackThrew = true;
    }
    check(callbackThrew && enc->IsPassthroughMode());

    static int cppLogs = 0, cLogs = 0;
    d::SetLogSink(+[](d::LoggingSeverity, const char*, int, const std::string&) { ++cppLogs; });
    DISCORD_LOG(LS_NONE) << "C++ callback";
    daveSetLogSinkCallback(+[](DAVELoggingSeverity, const char*, int, const char*) { ++cLogs; });
    DISCORD_LOG(LS_INFO) << "C callback";
    daveSetLogSinkCallback(nullptr);
    DISCORD_LOG(LS_NONE) << "discarded";
    check(cppLogs == 1 && cLogs == 1);
    check(enc->GetStats(d::Audio).encryptSuccessCount == 2 && failures == 0);
}
