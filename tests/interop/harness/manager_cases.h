#pragma once

#include <algorithm>
#include <chrono>
#include <memory>
#include <new>
#include <stdexcept>
#include <nlohmann/json.hpp>
#include "cryptor_manager.h"
#include "decryptor.h"
#include "mls_key_ratchet.h"

// Controlled-clock checks against actual libdave state, not a second algorithm.
inline nlohmann::json manager_cases() {
    namespace d = discord::dave;
    using namespace std::chrono_literals;
    class TestClock final : public d::IClock {
    public:
        TimePoint time{};
        TimePoint Now() const override { return time; }
    };
    const auto ratchet = [] {
        const auto suite = mlspp::CipherSuite{mlspp::CipherSuite::ID::P256_AES128GCM_SHA256_P256};
        return std::make_unique<d::MlsKeyRatchet>(suite, mlspp::bytes_ns::bytes(std::vector<uint8_t>(16, 9)));
    };
    nlohmann::json result;
    {
        TestClock clock;
        d::CryptorManager manager(clock, ratchet());
        result["future_before_lifetime"] = manager.GetCryptor(1) != nullptr;
        clock.time += 100000s;
        result["future_after_lifetime"] = manager.GetCryptor(1) != nullptr;
        manager.ReportCryptorSuccess(1, 1u << 24);
        result["replay_allowed"] = manager.CanProcessNonce(1, 1u << 24);
        result["previous_missing_nonce_allowed"] = manager.CanProcessNonce(0, (1u << 24) - 1);
        result["unrequested_intermediate_retained"] = manager.GetCryptor(0) != nullptr;
    }
    {
        TestClock clock;
        d::CryptorManager manager(clock, ratchet());
        manager.GetCryptor(0);
        manager.ReportCryptorSuccess(0, 1);
        clock.time += 200000s;
        manager.GetCryptor(2);
        manager.ReportCryptorSuccess(2, 2u << 24);
        clock.time += 9s;
        result["late_intermediate_created"] = manager.GetCryptor(1) != nullptr;
        manager.ReportCryptorSuccess(1, (2u << 24) - 1);
        clock.time += 10s;
        result["late_intermediate_at_deadline"] = manager.GetCryptor(1) != nullptr;
        clock.time += 1ns;
        result["late_intermediate_after_deadline"] = manager.GetCryptor(1) != nullptr;
        manager.UpdateExpiry(clock.time + 1s);
        clock.time += 1s;
        result["domain_expired_at_deadline"] = manager.IsExpired();
        clock.time += 1ns;
        result["domain_expired_after_deadline"] = manager.IsExpired();
    }
    return result;
}

// Observe actual native key-domain destruction without exposing private state.
inline nlohmann::json receiver_cleanup_case(const std::vector<uint8_t>& packet) {
    namespace d = discord::dave;
    using namespace std::chrono_literals;
    class TestClock final : public d::IClock {
    public:
        TimePoint time{};
        TimePoint Now() const override { return time; }
    } clock;
    class TrackedRatchet final : public d::IKeyRatchet {
        std::unique_ptr<d::IKeyRatchet> inner_;
        bool& destroyed_;
    public:
        TrackedRatchet(std::unique_ptr<d::IKeyRatchet> inner, bool& destroyed)
          : inner_(std::move(inner)), destroyed_(destroyed) {}
        ~TrackedRatchet() noexcept override { destroyed_ = true; }
        d::EncryptionKey GetKey(d::KeyGeneration generation) noexcept override {
            return inner_->GetKey(generation);
        }
        void DeleteKey(d::KeyGeneration generation) noexcept override { inner_->DeleteKey(generation); }
        std::vector<uint8_t> GetDomainIdentity() const noexcept override { return inner_->GetDomainIdentity(); }
    };
    bool destroyed = false;
    // The clock-injected native constructor needs the same zeroed stats as CreateDecryptor.
    alignas(d::Decryptor) unsigned char storage[sizeof(d::Decryptor)]{};
    auto receiver = std::unique_ptr<d::Decryptor, void (*)(d::Decryptor*)>(
        new (storage) d::Decryptor(clock), [](d::Decryptor* value) { value->~Decryptor(); });
    const auto suite = mlspp::CipherSuite{mlspp::CipherSuite::ID::P256_AES128GCM_SHA256_P256};
    receiver->TransitionToKeyRatchet(std::make_unique<TrackedRatchet>(
        std::make_unique<d::MlsKeyRatchet>(suite, mlspp::bytes_ns::bytes(std::vector<uint8_t>(16, 9))), destroyed));
    std::vector<uint8_t> output(packet.size());
    size_t written = 0;
    if (receiver->Decrypt(d::Audio, {packet.data(), packet.size()}, d::MakeArrayView(output), &written) != d::IDecryptor::Success)
        throw std::runtime_error("initial native packet rejected");
    receiver->TransitionToKeyRatchet(nullptr, 0s);
    clock.time += 1ns;
    nlohmann::json result = nlohmann::json::array();
    receiver->TransitionToPassthroughMode(true, 0s);
    result.push_back(!destroyed);
    receiver->TransitionToPassthroughMode(false, 10s);
    result.push_back(!destroyed);
    receiver->TransitionToPassthroughMode(false, 20s);
    result.push_back(!destroyed);
    if (receiver->Decrypt(d::Audio, {d::kOpusSilencePacket.data(), d::kOpusSilencePacket.size()}, d::MakeArrayView(output), &written) != d::IDecryptor::Success || written != 3 ||
        !std::equal(output.begin(), output.begin() + 3, d::kOpusSilencePacket.begin()))
        throw std::runtime_error("native silence exception changed");
    result.push_back(!destroyed);
    if (receiver->Decrypt(d::Audio, {packet.data(), packet.size()}, d::MakeArrayView(output), &written) != d::IDecryptor::MissingKeyRatchet)
        throw std::runtime_error("native expired domain was usable");
    result.push_back(!destroyed);
    return result;
}
