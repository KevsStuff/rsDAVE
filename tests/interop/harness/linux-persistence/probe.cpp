#include <dave/persisted_key_pair.h>
#include <dave/logger.h>
#include <cstdio>
#include <string>
int main(int argc, char** argv) {
    if (argc != 2) return 2;
    discord::dave::SetLogSink([](discord::dave::LoggingSeverity, const char*, int, const std::string&) {});
    auto result = discord::dave::mls::GetPersistedPublicKey(nullptr, argv[1], 1);
    if (result.key.empty()) return 1;
    for (auto byte : result.key) std::printf("%02x", byte);
    std::printf("\n");
}
