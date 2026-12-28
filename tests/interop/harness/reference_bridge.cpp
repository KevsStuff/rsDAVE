// Test-only subprocess bridge to pinned libdave, not part of the Rust runtime.
// Authority proposal construction follows libdave's authorized external_sender test helper.
#include <iostream>
#include <future>
#include <chrono>
#include <map>
#include <limits>
#include <memory>
#include <new>
#include <optional>
#include <set>
#include <string>
#include <vector>
#include <nlohmann/json.hpp>
#include <openssl/sha.h>
#include <mls/messages.h>
#include <mls/state.h>
#include <dave/dave_interfaces.h>
#include <dave/logger.h>
#include <dave/key_serialization.h>
#include "mls/session.h"
#include "mls_key_ratchet.h"
#include "manager_cases.h"
#include "decryptor.h"
#include "codec_utils.h"
#include "cryptor.h"

using json = nlohmann::json;
using Bytes = std::vector<uint8_t>;
namespace dave = discord::dave;
namespace mls = mlspp;

mls::bytes_ns::bytes big_endian(uint64_t value) {
    Bytes bytes(8);
    for (size_t i = 0; i < 8; ++i) bytes[i] = static_cast<uint8_t>(value >> (56 - 8 * i));
    return mls::bytes_ns::bytes(bytes);
}
Bytes fingerprint(const Bytes& secret) {
    Bytes result(SHA256_DIGEST_LENGTH);
    SHA256(secret.data(), secret.size(), result.data());
    return result;
}
struct Participant {
    std::string user;
    std::set<std::string> recognized;
    std::shared_ptr<mls::SignaturePrivateKey> signing_key;
    std::unique_ptr<dave::mls::Session> session;
    std::unique_ptr<dave::IEncryptor> encryptor;
    std::unique_ptr<dave::IKeyRatchet> prepared_ratchet;
    std::optional<uint16_t> prepared_transition;
    std::map<std::string, std::unique_ptr<dave::IDecryptor>> decryptors;
    std::unique_ptr<dave::IDecryptor> observer;
    std::shared_ptr<size_t> failures = std::make_shared<size_t>(0);
    std::shared_ptr<std::vector<std::string>> failure_sources = std::make_shared<std::vector<std::string>>();
};

dave::Codec codec_for(const std::string& name) {
    if (name == "opus") return dave::Codec::Opus;
    if (name == "vp8") return dave::Codec::VP8;
    if (name == "vp9") return dave::Codec::VP9;
    if (name == "h264") return dave::Codec::H264;
    if (name == "h265") return dave::Codec::H265;
    if (name == "av1") return dave::Codec::AV1;
    throw std::runtime_error("unknown codec");
}

int main() {
    // libdave's diagnostic logging includes key material; disable its sink.
    dave::SetLogSink([](dave::LoggingSeverity, const char*, int, const std::string&) {});
    const auto suite = mls::CipherSuite{mls::CipherSuite::ID::P256_AES128GCM_SHA256_P256};
    auto authority_key = mls::SignaturePrivateKey::generate(suite);
    mls::ExternalSender authority{authority_key.public_key, mls::Credential::basic({0, 1, 1, 0})};
    uint64_t group_id = 0;
    std::map<std::string, Participant> participants;
    std::string line;
    while (std::getline(std::cin, line)) {
        try {
            const auto request = json::parse(line);
            const std::string op = request.at("op");
            json result;
            if (op == "authority") {
                group_id = request.at("group").get<uint64_t>();
                if (request.value("rotate", false)) {
                    authority_key = mls::SignaturePrivateKey::generate(suite);
                    authority = {authority_key.public_key, mls::Credential::basic({0, 1, 1, 0})};
                }
                result["bytes"] = mls::tls::marshal(authority);
            } else if (op == "aes_gcm8") {
                const auto key = request.at("key").get<Bytes>();
                const auto nonce = request.at("nonce").get<Bytes>();
                const auto aad = request.at("aad").get<Bytes>();
                const auto input = request.at("bytes").get<Bytes>();
                if (key.size() != 16 || nonce.size() != 12) throw std::runtime_error("invalid AES vector key/nonce");
                auto cryptor = dave::CreateCryptor(mls::bytes_ns::bytes(key));
                Bytes output(input.size()), tag(8);
                if (!cryptor || !cryptor->Encrypt(dave::MakeArrayView(output),
                    dave::ArrayView<const uint8_t>(input.data(), input.size()),
                    dave::ArrayView<const uint8_t>(nonce.data(), nonce.size()),
                    dave::ArrayView<const uint8_t>(aad.data(), aad.size()), dave::MakeArrayView(tag))) throw std::runtime_error("AES vector encryption failed");
                result["bytes"] = output;
                result["tag"] = tag;
            } else if (op == "crypto_verify") {
                const auto public_key = suite.sig().deserialize(mls::bytes_ns::bytes(request.at("public").get<Bytes>()));
                result["valid"] = suite.sig().verify(mls::bytes_ns::bytes(request.at("bytes").get<Bytes>()),
                    mls::bytes_ns::bytes(request.at("signature").get<Bytes>()), *public_key);
                result["public"] = suite.sig().serialize(*public_key).as_vec();
            } else if (op == "hpke_seal" || op == "hpke_open") {
                const auto& hpke = suite.hpke();
                const auto info = mls::bytes_ns::bytes(request.at("info").get<Bytes>());
                const auto aad = mls::bytes_ns::bytes(request.at("aad").get<Bytes>());
                const auto input = mls::bytes_ns::bytes(request.at("bytes").get<Bytes>());
                const auto psk = mls::bytes_ns::bytes(request.value("psk", Bytes{}));
                const auto psk_id = mls::bytes_ns::bytes(request.value("psk_id", Bytes{}));
                const auto exporter_context = mls::bytes_ns::bytes{1, 2, 3};
                if (op == "hpke_seal") {
                    const auto public_key = hpke.kem.deserialize(mls::bytes_ns::bytes(request.at("public").get<Bytes>()));
                    auto sender = request.contains("psk") ? hpke.setup_psk_s(*public_key, info, psk, psk_id) : hpke.setup_base_s(*public_key, info);
                    result["kem_output"] = sender.first.as_vec();
                    result["bytes"] = sender.second.seal(aad, input).as_vec();
                    result["export_hash"] = fingerprint(sender.second.do_export(exporter_context, 64).as_vec());
                } else {
                    const auto private_key = hpke.kem.deserialize_private(mls::bytes_ns::bytes(request.at("secret").get<Bytes>()));
                    const auto enc = mls::bytes_ns::bytes(request.at("kem_output").get<Bytes>());
                    auto receiver = request.contains("psk") ? hpke.setup_psk_r(enc, *private_key, info, psk, psk_id) : hpke.setup_base_r(enc, *private_key, info);
                    try {
                        const auto plaintext = receiver.open(aad, input);
                        result["valid"] = plaintext.has_value();
                        if (plaintext) result["bytes"] = plaintext->as_vec();
                    } catch (const std::runtime_error&) {
                        result["valid"] = false;
                    }
                    result["export_hash"] = fingerprint(receiver.do_export(exporter_context, 64).as_vec());
                }
            } else if (op == "identity_scalar") {
                const auto bytes = request.at("bytes").get<Bytes>();
                if (bytes.size() != 32) throw std::runtime_error("invalid scalar length");
                const auto key = mls::SignaturePrivateKey::parse(suite, mls::bytes_ns::bytes(bytes));
                result["jwk"] = dave::mls::SigningKeyToJwk(key, 1);
                result["public"] = key.public_key.data.as_vec();
            } else if (op == "manager_case") {
                result = manager_cases();
            } else if (op == "receiver_cleanup_case") {
                result = receiver_cleanup_case(request.at("bytes").get<Bytes>());
            } else if (op == "receive_sequence") {
                class TestClock final : public dave::IClock {
                public:
                    TimePoint time{};
                    TimePoint Now() const override { return time; }
                } clock;
                // Unlike CreateDecryptor's value initialization, the clock
                // constructor leaves scalar stats untouched. Supply zeroed storage.
                alignas(dave::Decryptor) unsigned char storage[sizeof(dave::Decryptor)]{};
                auto receiver = std::unique_ptr<dave::Decryptor, void (*)(dave::Decryptor*)>(
                    new (storage) dave::Decryptor(clock),
                    [](dave::Decryptor* value) { value->~Decryptor(); });
                receiver->TransitionToKeyRatchet(std::make_unique<dave::MlsKeyRatchet>(suite, mls::bytes_ns::bytes(Bytes(16, 9))));
                result = json::array();
                for (const auto& action : request.at("actions")) {
                    clock.time = dave::IClock::TimePoint{} + std::chrono::nanoseconds(action.at("time_ns").get<int64_t>());
                    const auto frame = action.at("bytes").get<Bytes>();
                    Bytes plain(frame.size());
                    size_t written = 0;
                    const auto code = receiver->Decrypt(dave::Audio, {frame.data(), frame.size()}, {plain.data(), plain.size()}, &written);
                    plain.resize(written);
                    const auto stats = receiver->GetStats(dave::Audio);
                    result.push_back(json{{"code", code}, {"bytes", plain}, {"stats", {stats.decryptSuccessCount, stats.decryptFailureCount, stats.decryptAttempts, stats.decryptMissingKeyCount, stats.decryptInvalidNonceCount}}});
                }
            } else if (op == "send_sequence") {
                auto sender = dave::CreateEncryptor();
                sender->AssignSsrcToCodec(1, dave::Codec::Opus);
                result = json::array();
                for (const auto& action : request.at("actions")) {
                    if (action.at("op") == "install") {
                        const auto secret = action.at("secret").get<Bytes>();
                        if (secret.size() != 16) throw std::runtime_error("invalid test secret length");
                        sender->SetKeyRatchet(std::make_unique<dave::MlsKeyRatchet>(suite, mls::bytes_ns::bytes(secret)));
                    } else if (action.at("op") == "remove") {
                        sender->SetKeyRatchet(nullptr);
                    } else if (action.at("op") == "encrypt") {
                        const auto clear = action.at("bytes").get<Bytes>();
                        Bytes output(sender->GetMaxCiphertextByteSize(dave::Audio, clear.size()));
                        size_t written = 0;
                        const auto code = sender->Encrypt(dave::Audio, 1, {clear.data(), clear.size()}, {output.data(), output.size()}, &written);
                        output.resize(written);
                        result.push_back(json{{"code", code}, {"bytes", output}});
                    } else {
                        throw std::runtime_error("invalid sender action");
                    }
                }
            } else if (op == "ratchet_sequence") {
                const auto secret = request.at("secret").get<Bytes>();
                dave::MlsKeyRatchet ratchet(suite, mls::bytes_ns::bytes(secret));
                result["domain"] = fingerprint(ratchet.GetDomainIdentity());
                result["keys"] = json::array();
                for (const auto& action : request.at("actions")) {
                    const auto generation = action.at("generation").get<uint32_t>();
                    if (action.at("op") == "delete") ratchet.DeleteKey(generation);
                    else {
                        const auto key = ratchet.GetKey(generation);
                        result["keys"].push_back(key.empty() ? Bytes{} : fingerprint(key.as_vec()));
                    }
                }
            } else if (op == "media_stats") {
                auto sender = dave::CreateEncryptor();
                auto receiver = dave::CreateDecryptor();
                json versions = json::array();
                sender->SetProtocolVersionChangedCallback([&] { versions.push_back(sender->GetProtocolVersion()); });
                const Bytes clear{1,2,3,4};
                Bytes output(512), plain(512);
                size_t written = 0;
                sender->AssignSsrcToCodec(1, dave::Codec::Opus);
                sender->Encrypt(dave::Audio,1,{clear.data(),clear.size()},{output.data(),output.size()},&written);
                sender->SetPassthroughMode(true);
                sender->Encrypt(dave::Audio,1,{clear.data(),clear.size()},{output.data(),output.size()},&written);
                sender->SetPassthroughMode(false);
                const Bytes secret(16,42);
                sender->SetKeyRatchet(std::make_unique<dave::MlsKeyRatchet>(suite,mls::bytes_ns::bytes(secret)));
                sender->Encrypt(dave::Audio,1,{clear.data(),clear.size()},{output.data(),output.size()},&written);
                output.resize(written);
                receiver->Decrypt(dave::Audio,{output.data(),output.size()},{plain.data(),plain.size()},&written);
                receiver->TransitionToKeyRatchet(std::make_unique<dave::MlsKeyRatchet>(suite,mls::bytes_ns::bytes(secret)));
                auto damaged = output; damaged[0] ^= 1;
                receiver->Decrypt(dave::Audio,{damaged.data(),damaged.size()},{plain.data(),plain.size()},&written);
                receiver->Decrypt(dave::Audio,{output.data(),output.size()},{plain.data(),plain.size()},&written);
                receiver->Decrypt(dave::Audio,{output.data(),output.size()},{plain.data(),plain.size()},&written);
                receiver->Decrypt(dave::Audio,{dave::kOpusSilencePacket.data(),dave::kOpusSilencePacket.size()},{plain.data(),plain.size()},&written);
                receiver->Decrypt(dave::Video,{clear.data(),clear.size()},{plain.data(),plain.size()},&written);
                receiver->TransitionToPassthroughMode(true);
                receiver->Decrypt(dave::Video,{clear.data(),clear.size()},{plain.data(),plain.size()},&written);
                const auto e=sender->GetStats(dave::Audio);
                result["encrypt"]={e.passthroughCount,e.encryptSuccessCount,e.encryptFailureCount,e.encryptAttempts,e.encryptMaxAttempts,e.encryptMissingKeyCount};
                for (const auto media : {dave::Audio,dave::Video}) {
                    const auto d=receiver->GetStats(media);
                    result[media == dave::Audio ? "audio" : "video"]={d.passthroughCount,d.decryptSuccessCount,d.decryptFailureCount,d.decryptAttempts,d.decryptMissingKeyCount,d.decryptInvalidNonceCount};
                }
                result["ciphertext"] = output;
                result["versions"] = versions;
            } else if (op == "sender_api") {
                auto sender = dave::CreateEncryptor();
                auto receiver = dave::CreateDecryptor();
                const Bytes frame = request.at("bytes").get<Bytes>();
                Bytes output(frame.size() * 2 + 512);
                size_t written = 0;
                result["initial_key"] = sender->HasKeyRatchet();
                result["initial_version"] = sender->GetProtocolVersion();
                result["unknown"] = sender->CodecForSsrc(7);
                result["ciphertext_size"] = sender->GetMaxCiphertextByteSize(dave::Video, frame.size());
                result["plaintext_size"] = receiver->GetMaxPlaintextByteSize(dave::Video, frame.size());
                sender->AssignSsrcToCodec(7, dave::Codec::VP8);
                result["assigned"] = sender->CodecForSsrc(7);
                result["missing_key"] = sender->Encrypt(dave::Video, 7, dave::MakeArrayView(frame.data(), frame.size()), dave::MakeArrayView(output.data(), output.size()), &written);
                sender->SetPassthroughMode(true);
                result["disabled_version"] = sender->GetProtocolVersion();
                sender->SetPassthroughMode(false);
                const Bytes secret(16, 42);
                sender->SetKeyRatchet(std::make_unique<dave::MlsKeyRatchet>(suite, mls::bytes_ns::bytes(secret)));
                result["active_key"] = sender->HasKeyRatchet();
                result["active_version"] = sender->GetProtocolVersion();
                result["unknown_result"] = sender->Encrypt(dave::Video, 9, dave::MakeArrayView(frame.data(), frame.size()), dave::MakeArrayView(output.data(), output.size()), &written);
                result["unknown_ciphertext"] = Bytes(output.begin(), output.begin() + written);
                result["assigned_result"] = sender->Encrypt(dave::Video, 7, dave::MakeArrayView(frame.data(), frame.size()), dave::MakeArrayView(output.data(), output.size()), &written);
                result["assigned_ciphertext"] = Bytes(output.begin(), output.begin() + written);
                sender->AssignSsrcToCodec(7, dave::Codec::VP9);
                result["reassigned"] = sender->CodecForSsrc(7);
                result["reassigned_result"] = sender->Encrypt(dave::Video, 7, dave::MakeArrayView(frame.data(), frame.size()), dave::MakeArrayView(output.data(), output.size()), &written);
                result["reassigned_ciphertext"] = Bytes(output.begin(), output.begin() + written);
            } else if (op == "add" || op == "remove") {
                mls::Proposal proposal;
                if (op == "add") {
                    proposal = mls::Proposal{mls::Add{{mls::tls::get<mls::KeyPackage>(mls::bytes_ns::bytes(request.at("bytes").get<Bytes>()))}}};
                } else {
                    proposal = mls::Proposal{mls::Remove{mls::LeafIndex(request.at("leaf").get<uint32_t>())}};
                }
                const auto message = mls::external_proposal(suite, big_endian(group_id), request.at("epoch").get<uint64_t>(), proposal, 0, authority_key);
                mls::tls::ostream out;
                out << false;
                out << std::vector<mls::MLSMessage>{message};
                result["bytes"] = out.bytes();
            } else if (op == "init") {
                Participant participant;
                participant.user = std::to_string(request.at("user").get<uint64_t>());
                participant.session = std::make_unique<dave::mls::Session>(nullptr, "", [failures = participant.failures, sources = participant.failure_sources](const std::string& source, const std::string&) { ++*failures; sources->push_back(source); });
                if (request.contains("jwk")) {
                    const auto jwk = request.at("jwk").get<std::string>();
                    if (jwk.size() > 4096) throw std::runtime_error("oversized identity");
                    participant.signing_key = dave::mls::SigningKeyFromJwk(jwk, 1);
                    if (!participant.signing_key) throw std::runtime_error("invalid identity");
                }
                participant.session->Init(1, group_id, participant.user, participant.signing_key);
                if (request.value("configure", true)) participant.session->SetExternalSender(mls::tls::marshal(authority));
                participants[request.at("slot").get<std::string>()] = std::move(participant);
            } else {
                auto& participant = participants.at(request.at("slot").get<std::string>());
                auto& session = *participant.session;
                std::set<std::string> known;
                if (request.contains("known")) for (auto user : request["known"].get<std::vector<uint64_t>>()) known.insert(std::to_string(user));
                if (request.contains("known")) {
                    for (const auto& user : participant.recognized) if (!known.count(user)) session.RemoveRecognizedUser(user);
                    for (const auto& user : known) if (!participant.recognized.count(user)) session.AddRecognizedUser(user);
                    participant.recognized = known;
                }
                const auto bytes = request.value("bytes", Bytes{});
                if (op == "failures") { result["count"] = *participant.failures; result["sources"] = *participant.failure_sources; }
                else if (op == "kp") result["bytes"] = session.GetMarshalledKeyPackage();
                else if (op == "version") {
                    if (request.contains("version")) session.SetProtocolVersion(request.at("version").get<uint16_t>());
                    result["version"] = session.GetProtocolVersion();
                } else if (op == "reinit") {
                    participant.user=std::to_string(request.at("user").get<uint64_t>());
                    session.Init(request.value("version",uint16_t(1)),request.at("group").get<uint64_t>(),participant.user,participant.signing_key);
                }
                else if (op == "set_external") {
                    const auto before = *participant.failures;
                    session.SetExternalSender(bytes);
                    if (*participant.failures != before) throw std::runtime_error("reference rejected external configuration");
                } else if (op == "reset_init") {
                    session.Init(1, group_id, participant.user, participant.signing_key);
                    participant.encryptor.reset(); participant.decryptors.clear();
                }
                else if (op == "proposals") {
                    const auto before = *participant.failures;
                    auto bundle = session.ProcessProposals(bytes);
                    if (!bundle && *participant.failures != before) throw std::runtime_error("reference rejected proposals");
                    if (!bundle) {
                        result["commit"] = nullptr;
                        result["welcome"] = nullptr;
                    } else {
                        mls::tls::istream in(*bundle);
                        mls::MLSMessage commit;
                        in >> commit;
                        const auto encoded = mls::tls::marshal(commit);
                        result["commit"] = encoded;
                        result["welcome"] = Bytes(bundle->begin() + static_cast<std::ptrdiff_t>(encoded.size()), bundle->end());
                    }
                } else if (op == "commit") {
                    auto outcome = session.ProcessCommit(bytes);
                    if (std::holds_alternative<dave::failed_t>(outcome)) throw std::runtime_error("reference rejected commit");
                    result["ignored"] = std::holds_alternative<dave::ignored_t>(outcome);
                    result["changes"] = json::array();
                    if (const auto* changes = std::get_if<dave::RosterMap>(&outcome)) {
                        for (const auto& [user, key] : *changes) result["changes"].push_back(json::array({user, key}));
                    }
                } else if (op == "welcome") {
                    const auto changes = session.ProcessWelcome(bytes);
                    if (!changes) throw std::runtime_error("reference rejected welcome");
                    result["changes"] = json::array();
                    for (const auto& [user, key] : *changes) result["changes"].push_back(json::array({user, key}));
                } else if (op == "auth") result["bytes"] = session.GetLastEpochAuthenticator();
                else if (op == "identity") {
                    result["jwk"] = dave::mls::SigningKeyToJwk(*participant.signing_key, 1);
                    result["public"] = participant.signing_key->public_key.data.as_vec();
                } else if (op == "fingerprint") {
                    const auto promise = std::make_shared<std::promise<Bytes>>();
                    auto future = promise->get_future();
                    session.GetPairwiseFingerprint(request.at("version").get<uint16_t>(), std::to_string(request.at("user").get<uint64_t>()),
                        [promise](const Bytes& value) { promise->set_value(value); });
                    if (future.wait_for(std::chrono::seconds(5)) != std::future_status::ready) throw std::runtime_error("fingerprint timeout");
                    result["bytes"] = future.get();
                    if (result["bytes"].empty()) throw std::runtime_error("fingerprint rejected");
                } else if (op == "self_sign" || op == "self_verify") {
                    // Same MLS++ label/content as GetPersistedPublicKey, with
                    // explicit test identities instead of platform persistence.
                    const auto session_id = request.at("session_id").get<std::string>();
                    if (session_id.size() > 4096) throw std::runtime_error("oversized session ID");
                    const auto public_key = op == "self_sign" ? participant.signing_key->public_key.data.as_vec() : request.at("public").get<Bytes>();
                    if (public_key.size() != 65) throw std::runtime_error("invalid public key length");
                    auto content = mls::bytes_ns::from_ascii(session_id + ":") + public_key;
                    if (op == "self_sign") result["bytes"] = participant.signing_key->sign(suite, "DiscordSelfSignature", content).as_vec();
                    else {
                        if (bytes.size() > 72) throw std::runtime_error("oversized signature");
                        result["valid"] = mls::SignaturePublicKey{mls::bytes_ns::bytes(public_key)}.verify(suite, "DiscordSelfSignature", content, mls::bytes_ns::bytes(bytes));
                    }
                } else if (op == "sender_passthrough") {
                    if (!participant.encryptor) participant.encryptor = dave::CreateEncryptor();
                    participant.encryptor->SetPassthroughMode(request.at("enabled").get<bool>());
                } else if (op == "receiver_passthrough") {
                    auto& decryptor = participant.decryptors[std::to_string(request.at("user").get<uint64_t>())];
                    if (!decryptor) decryptor = dave::CreateDecryptor();
                    decryptor->TransitionToPassthroughMode(request.at("enabled").get<bool>(), std::chrono::seconds(request.value("grace", 0)));
                }
                else if (op == "hashes") {
                    auto ratchet = session.GetKeyRatchet(std::to_string(request.at("user").get<uint64_t>()));
                    if (!ratchet) throw std::runtime_error("missing reference ratchet");
                    result["domain"] = fingerprint(ratchet->GetDomainIdentity());
                    result["key0"] = fingerprint(ratchet->GetKey(0));
                } else if (op == "media_prepare") {
                    participant.prepared_ratchet = session.GetKeyRatchet(std::to_string(request.at("sender_user").get<uint64_t>()));
                    if (!participant.prepared_ratchet) throw std::runtime_error("missing prepared ratchet");
                    participant.prepared_transition = request.at("transition").get<uint16_t>();
                    const auto grace = std::chrono::seconds(request.value("grace", 10));
                    for (auto& [user, decryptor] : participant.decryptors) {
                        if (!known.count(user)) decryptor->TransitionToKeyRatchet(nullptr, grace);
                    }
                    for (const auto& user : known) {
                        auto& decryptor = participant.decryptors[user];
                        if (!decryptor) decryptor = dave::CreateDecryptor();
                        auto ratchet = session.GetKeyRatchet(user);
                        if (!ratchet) throw std::runtime_error("missing receive ratchet");
                        decryptor->TransitionToKeyRatchet(std::move(ratchet), grace);
                    }
                } else if (op == "media_execute") {
                    if (!participant.prepared_transition || *participant.prepared_transition != request.at("transition").get<uint16_t>())
                        throw std::runtime_error("invalid media transition");
                    if (!participant.encryptor) participant.encryptor = dave::CreateEncryptor();
                    participant.encryptor->SetKeyRatchet(std::move(participant.prepared_ratchet));
                    participant.prepared_transition.reset();
                } else if (op == "media" || op == "fixed_media") {
                    const auto secret = request.value("secret", Bytes{});
                    if (op == "fixed_media" && secret.size() != 16) throw std::runtime_error("invalid test secret length");
                    const auto ratchet_for = [&](const std::string& user) -> std::unique_ptr<dave::IKeyRatchet> {
                        if (op == "fixed_media") return std::make_unique<dave::MlsKeyRatchet>(suite, mls::bytes_ns::bytes(secret));
                        return session.GetKeyRatchet(user);
                    };
                    participant.encryptor = dave::CreateEncryptor();
                    participant.encryptor->SetKeyRatchet(ratchet_for(participant.user));
                    participant.encryptor->AssignSsrcToCodec(1, dave::Codec::Opus);
                    for (auto user : known) {
                        auto& decryptor = participant.decryptors[user];
                        if (!decryptor) decryptor = dave::CreateDecryptor();
                        decryptor->TransitionToKeyRatchet(ratchet_for(user));
                    }
                } else if (op == "observer") {
                    if (participant.observer) throw std::runtime_error("observer already installed");
                    participant.observer = dave::CreateDecryptor();
                    participant.observer->TransitionToKeyRatchet(session.GetKeyRatchet(std::to_string(request.at("user").get<uint64_t>())));
                } else if (op == "validate_collisions") {
                    dave::OutboundFrameProcessor processor;
                    processor.ProcessFrame(dave::MakeArrayView(bytes.data(), bytes.size()), codec_for(request.at("codec")));
                    const auto frame = request.at("frame").get<Bytes>();
                    json outcomes = json::array();
                    auto candidate = frame;
                    for (size_t at = 0; at + 2 < frame.size(); ++at) {
                        candidate = frame;
                        candidate[at] = 0; candidate[at + 1] = 0; candidate[at + 2] = 1;
                        outcomes.push_back(dave::codec_utils::ValidateEncryptedFrame(processor, dave::MakeArrayView(candidate)));
                    }
                    result["outcomes"] = outcomes;
                } else if (op == "encrypt") {
                    if (!participant.encryptor) throw std::runtime_error("missing reference sender");
                    const auto codec = codec_for(request.value("codec", std::string("opus")));
                    const auto media = codec == dave::Codec::Opus ? dave::Audio : dave::Video;
                    participant.encryptor->AssignSsrcToCodec(1, codec);
                    // Safe external capacity even when Annex-B short start codes grow.
                    if (bytes.size() > (std::numeric_limits<size_t>::max() - 512) / 2)
                        throw std::runtime_error("test frame capacity overflow");
                    Bytes output(bytes.size() * 2 + 512);
                    size_t written = 0;
                    const auto before = participant.encryptor->GetStats(media).encryptAttempts;
                    const auto code = participant.encryptor->Encrypt(media, 1, dave::MakeArrayView(bytes.data(), bytes.size()), dave::MakeArrayView(output), &written);
                    result["code"] = code;
                    result["attempts"] = participant.encryptor->GetStats(media).encryptAttempts - before;
                    if (code != dave::IEncryptor::Success && !request.value("allow_failure", false)) throw std::runtime_error("reference encrypt failed");
                    output.resize(written); result["bytes"] = output;
                } else if (op == "decrypt" || op == "observer_decrypt") {
                    auto& decryptor = op == "observer_decrypt" ? participant.observer : participant.decryptors.at(std::to_string(request.at("user").get<uint64_t>()));
                    if (!decryptor) throw std::runtime_error("missing reference receiver");
                    Bytes output(bytes.size()); size_t written = 0;
                    const auto media = request.value("video", false) ? dave::Video : dave::Audio;
                    const auto code = decryptor->Decrypt(media, dave::MakeArrayView(bytes.data(), bytes.size()), dave::MakeArrayView(output), &written);
                    if (code != dave::IDecryptor::Success) throw std::runtime_error("reference decrypt failed");
                    output.resize(written); result["bytes"] = output;
                } else if (op == "reset") {
                    session.Reset(); participant.encryptor.reset(); participant.decryptors.clear();
                } else throw std::runtime_error("unknown command");
            }
            std::cout << json{{"ok", true}, {"result", result}}.dump() << std::endl;
        } catch (const std::exception& error) {
            std::cout << json{{"ok", false}, {"error", error.what()}}.dump() << std::endl;
        }
    }
}
