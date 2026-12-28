// Test-only transport recovery through unmodified upstream WebRTC algorithms.
#pragma once
#include <algorithm>
#include <map>
#include <span>
#include <nlohmann/json.hpp>
#include "call/rtx_receive_stream.h"
#include "modules/rtp_rtcp/source/forward_error_correction.h"
#include "modules/rtp_rtcp/source/rtp_packet_received.h"

struct RecoverySink : webrtc::RtpPacketSinkInterface {
    std::vector<uint8_t> recovered;
    void OnRtpPacket(const webrtc::RtpPacketReceived& packet) override {
        recovered.assign(packet.data(), packet.data() + packet.size());
    }
};

inline std::vector<std::vector<uint8_t>> recover_packets(
    const std::vector<std::vector<uint8_t>>& originals, const std::string& mode,
    size_t missing, bool supply_repair, nlohmann::json& evidence) {
    using Fec = webrtc::ForwardErrorCorrection;
    if (missing >= originals.size()) throw std::runtime_error("invalid recovery loss index");
    auto output = originals;
    webrtc::RtpPacketReceived lost;
    if (!lost.Parse(originals[missing])) throw std::runtime_error("invalid original RTP packet");
    if (mode == "rtx") {
        RecoverySink sink;
        webrtc::RtxReceiveStream receiver(&sink, {{97, 96}}, 1234);
        webrtc::RtpPacketReceived rtx;
        rtx.SetPayloadType(97);
        rtx.SetSsrc(5678);
        rtx.SetSequenceNumber(900);
        rtx.SetTimestamp(lost.Timestamp());
        rtx.SetMarker(lost.Marker());
        std::vector<uint8_t> payload{static_cast<uint8_t>(lost.SequenceNumber() >> 8), static_cast<uint8_t>(lost.SequenceNumber())};
        payload.insert(payload.end(), lost.payload().begin(), lost.payload().end());
        rtx.SetPayload(payload);
        rtx.SetPayloadType(98);
        receiver.OnRtpPacket(rtx);
        if (!sink.recovered.empty()) throw std::runtime_error("upstream RTX accepted unknown payload type");
        rtx.SetPayloadType(97);
        rtx.SetPayload(std::span<const uint8_t>(payload.data(), 1));
        receiver.OnRtpPacket(rtx);
        if (!sink.recovered.empty()) throw std::runtime_error("upstream RTX accepted truncated original sequence");
        rtx.SetPayload(payload);
        if (supply_repair) receiver.OnRtpPacket(rtx);
        if (sink.recovered.empty()) throw std::runtime_error("upstream RTX did not recover dropped packet");
        output[missing] = std::move(sink.recovered);
        evidence = {{"mode", mode}, {"recovered_sequence", lost.SequenceNumber()}, {"repair_packets", 1}, {"invalid_rtx_rejections", 2}};
    } else {
        const bool flex = mode == "flexfec";
        auto encoder = flex ? Fec::CreateFlexfec(5678, 1234) : Fec::CreateUlpfec(1234);
        auto decoder = flex ? Fec::CreateFlexfec(5678, 1234) : Fec::CreateUlpfec(1234);
        Fec::PacketList media;
        for (const auto& bytes : originals) {
            auto packet = std::make_unique<Fec::Packet>();
            packet->data.Set(bytes);
            media.push_back(std::move(packet));
        }
        std::list<Fec::Packet*> repairs;
        if (encoder->EncodeFec(media, 255, 0, false, webrtc::kFecMaskRandom, &repairs) != 0)
            throw std::runtime_error("upstream FEC encode failed");
        Fec::RecoveredPacketList recovered;
        auto deliver = [&](const webrtc::CopyOnWriteBuffer& data, uint16_t sequence, bool fec) {
            Fec::ReceivedPacket packet;
            packet.ssrc = fec && flex ? 5678 : 1234;
            packet.seq_num = sequence;
            packet.is_fec = fec;
            packet.is_recovered = false;
            packet.pkt = webrtc::scoped_refptr<Fec::Packet>(new Fec::Packet());
            packet.pkt->data = data;
            decoder->DecodeFec(packet, &recovered);
        };
        for (size_t i = 0; i < originals.size(); ++i) {
            if (i == missing) continue;
            const auto& bytes = originals[i];
            deliver(webrtc::CopyOnWriteBuffer(bytes), Fec::ParseSequenceNumber(bytes), false);
        }
        uint16_t sequence = static_cast<uint16_t>(Fec::ParseSequenceNumber(originals.back()) + 1);
        if (supply_repair) for (const auto* repair : repairs) deliver(repair->data, sequence++, true);
        auto found = std::find_if(recovered.begin(), recovered.end(), [&](const auto& packet) {
            return packet->seq_num == lost.SequenceNumber() && packet->was_recovered;
        });
        if (found == recovered.end()) throw std::runtime_error("upstream FEC did not recover dropped packet");
        const auto& data = (*found)->pkt->data;
        output[missing].assign(data.data(), data.data() + data.size());
        evidence = {{"mode", flex ? "flexfec-03" : "ulpfec"}, {"recovered_sequence", lost.SequenceNumber()}, {"repair_packets", repairs.size()}};
    }
    if (output != originals) throw std::runtime_error("upstream recovery changed RTP bytes");
    return output;
}
