// Test-only upstream WebRTC transport. AV1 optionally uses DAVE Appendix A.
#include <iostream>
#include <algorithm>
#include <memory>
#include <stdexcept>
#include <string>
#include <span>
#include <utility>
#include <vector>
#include <nlohmann/json.hpp>
#include "api/video/video_codec_type.h"
#include "modules/rtp_rtcp/source/create_video_rtp_depacketizer.h"
#include "dave_video_rtp_depacketizer_av1.h"
#include "modules/rtp_rtcp/source/rtp_format.h"
#include "modules/rtp_rtcp/source/rtp_packet_to_send.h"
#include "modules/video_coding/h26x_packet_buffer.h"
#include "rtc_base/logging.h"
#include "recovery.h"

using json = nlohmann::json;
using Bytes = std::vector<uint8_t>;
namespace w = webrtc;

using PacketizationFormat = w::RtpPacketizer::PacketizationFormat;

std::pair<w::VideoCodecType, PacketizationFormat> codec_for(const std::string& codec) {
    if (codec == "vp8") return {w::kVideoCodecVP8, PacketizationFormat::kVP8};
    if (codec == "vp9") return {w::kVideoCodecVP9, PacketizationFormat::kVP9};
    if (codec == "h264") return {w::kVideoCodecH264, PacketizationFormat::kH264};
    if (codec == "h265") return {w::kVideoCodecH265, PacketizationFormat::kH265};
    if (codec == "av1") return {w::kVideoCodecAV1, PacketizationFormat::kAV1};
    throw std::runtime_error("unsupported upstream codec");
}

json transport(const json& request) {
    const auto [codec, format] = codec_for(request.at("codec"));
    const int mtu = request.at("mtu");
    if (mtu < 64 || mtu > 65000) throw std::runtime_error("invalid payload MTU");
    const int drop_packet = request.value("drop_packet", -1);
    if (drop_packet < -1) throw std::runtime_error("invalid packet drop index");
    const bool use_packet_buffer = request.value("packet_buffer", false);
    const std::string recovery = request.value("recovery", "none");
    if (recovery != "none" && recovery != "rtx" && recovery != "ulpfec" && recovery != "flexfec") throw std::runtime_error("invalid recovery mode");
    if (recovery != "none" && (!use_packet_buffer || drop_packet < 0)) throw std::runtime_error("recovery requires buffering and a loss index");
    const bool duplicate_packets = request.value("duplicate_packets", false);
    const std::string packet_order = request.value("packet_order", "ordered");
    if (packet_order != "ordered" && packet_order != "reverse" && packet_order != "pairs") throw std::runtime_error("invalid packet order");
    if ((packet_order != "ordered" || duplicate_packets) && !use_packet_buffer) throw std::runtime_error("packet scheduling requires upstream buffering");
    const auto frames = request.at("frames").get<std::vector<Bytes>>();
    const auto keys = request.at("keys").get<std::vector<bool>>();
    if (frames.empty() || frames.size() != keys.size() || frames.size() > 120) throw std::runtime_error("invalid frame sequence");
    auto depacketizer = w::CreateVideoRtpDepacketizer(codec);
    if (codec == w::kVideoCodecAV1 && request.value("dave_av1", false))
        depacketizer = std::make_unique<w::DaveVideoRtpDepacketizerAv1>();
    w::H26xPacketBuffer h26x(false);
    w::video_coding::PacketBuffer generic(512, 2048);
    json result;
    result["frames"] = json::array();
    result["packet_counts"] = json::array();
    result["payload_sizes"] = json::array();
    result["payload_headers"] = json::array();
    result["packet_delivery_sequences"] = json::array();
    result["recovery"] = json::array();
    int64_t sequence = request.value("sequence_start", 1);
    if (sequence < 0 || sequence > 65535) throw std::runtime_error("invalid initial sequence number");
    for (size_t index = 0; index < frames.size(); ++index) {
        const auto& frame = frames[index];
        if (frame.empty() || frame.size() > (1u << 20)) throw std::runtime_error("invalid encoded frame size");
        w::RTPVideoHeader header;
        header.codec = codec;
        header.frame_type = keys[index] ? w::VideoFrameType::kVideoFrameKey : w::VideoFrameType::kVideoFrameDelta;
        header.is_last_frame_in_picture = true;
        if (codec == w::kVideoCodecVP8) {
            auto& vp8 = header.video_type_header.emplace<w::RTPVideoHeaderVP8>();
            vp8.InitRTPVideoHeaderVP8();
        } else if (codec == w::kVideoCodecVP9) {
            auto& vp9 = header.video_type_header.emplace<w::RTPVideoHeaderVP9>();
            vp9.InitRTPVideoHeaderVP9();
            vp9.inter_pic_predicted = !keys[index];
        } else if (codec == w::kVideoCodecH264) {
            auto& h264 = header.video_type_header.emplace<w::RTPVideoHeaderH264>();
            h264.packetization_mode = w::H264PacketizationMode::NonInterleaved;
        }
        w::RtpPacketizer::PayloadSizeLimits limits;
        limits.max_payload_len = mtu;
        auto packetizer = w::RtpPacketizer::Create(format, frame, limits, header);
        if (!packetizer || packetizer->NumPackets() == 0) throw std::runtime_error("upstream packetizer produced no packets");
        std::vector<w::CopyOnWriteBuffer> chunks;
        std::vector<std::unique_ptr<w::H26xPacketBuffer::Packet>> packets;
        std::vector<Bytes> original_packets;
        const auto first_sequence = sequence;
        auto depacketize = [&](std::span<const uint8_t> payload, bool marker, int64_t packet_sequence) {
            auto parsed = depacketizer->Parse(w::CopyOnWriteBuffer(payload));
            if (!parsed) throw std::runtime_error("upstream depacketization rejected payload");
            if (use_packet_buffer || codec == w::kVideoCodecH264 || codec == w::kVideoCodecH265) {
                auto buffered = std::make_unique<w::H26xPacketBuffer::Packet>();
                buffered->sequence_number = packet_sequence;
                buffered->timestamp = 90000 + static_cast<uint32_t>(index) * 3000;
                buffered->marker_bit = marker;
                buffered->video_header = std::move(parsed->video_header);
                buffered->video_header.is_last_packet_in_frame |= marker;
                buffered->video_payload = std::move(parsed->video_payload);
                packets.push_back(std::move(buffered));
            } else chunks.push_back(std::move(parsed->video_payload));
        };
        size_t packet_count = 0;
        while (packetizer->NumPackets() > 0) {
            w::RtpPacketToSend packet(nullptr, static_cast<size_t>(mtu) + 256);
            if (!packetizer->NextPacket(&packet)) throw std::runtime_error("upstream packetization failed");
            const auto payload = packet.payload();
            if (payload.size() > static_cast<size_t>(mtu)) throw std::runtime_error("upstream exceeded payload MTU");
            result["payload_sizes"].push_back(payload.size());
            result["payload_headers"].push_back(payload[0]);
            const auto packet_sequence = sequence++;
            ++packet_count;
            if (recovery != "none") {
                packet.SetPayloadType(96);
                packet.SetSsrc(1234);
                packet.SetSequenceNumber(static_cast<uint16_t>(packet_sequence));
                packet.SetTimestamp(90000 + static_cast<uint32_t>(index) * 3000);
                original_packets.emplace_back(packet.data(), packet.data() + packet.size());
            } else if (static_cast<int>(packet_count - 1) != drop_packet) depacketize(payload, packet.Marker(), packet_sequence);
        }
        if (drop_packet >= static_cast<int>(packet_count)) throw std::runtime_error("requested drop packet was absent");
        if (recovery != "none") {
            json evidence;
            const auto restored = recover_packets(original_packets, recovery, drop_packet, request.value("supply_repair", true), evidence);
            result["recovery"].push_back(evidence);
            for (size_t i = 0; i < restored.size(); ++i) {
                w::RtpPacketReceived packet;
                if (!packet.Parse(restored[i])) throw std::runtime_error("recovered RTP parse failed");
                depacketize(packet.payload(), packet.Marker(), first_sequence + i);
            }
        }
        if (packet_order == "reverse") std::reverse(packets.begin(), packets.end());
        if (packet_order == "pairs") {
            for (size_t i = 1; i < packets.size(); i += 2) std::swap(packets[i - 1], packets[i]);
        }
        std::vector<int64_t> delivery_sequences;
        for (auto& buffered : packets) {
            for (int repeat = 0; repeat < (duplicate_packets ? 2 : 1); ++repeat) {
                auto arrival = std::make_unique<w::H26xPacketBuffer::Packet>();
                arrival->sequence_number = buffered->sequence_number;
                arrival->timestamp = buffered->timestamp;
                arrival->marker_bit = buffered->marker_bit;
                arrival->video_header = buffered->video_header;
                arrival->video_payload = buffered->video_payload;
                delivery_sequences.push_back(arrival->sequence_number);
                auto assembled = codec == w::kVideoCodecH264 || codec == w::kVideoCodecH265
                    ? h26x.InsertPacket(std::move(arrival)) : generic.InsertPacket(std::move(arrival));
                if (assembled.buffer_cleared) throw std::runtime_error("upstream packet buffer cleared");
                for (auto& ready : assembled.packets) chunks.push_back(std::move(ready->video_payload));
            }
        }
        result["packet_delivery_sequences"].push_back(delivery_sequences);
        if (chunks.empty()) throw std::runtime_error("upstream packet buffer did not release a complete frame");
        std::vector<std::span<const uint8_t>> views;
        for (const auto& chunk : chunks) views.emplace_back(chunk);
        const auto assembled = depacketizer->AssembleFrame(views);
        if (!assembled) throw std::runtime_error("upstream frame assembly failed");
        result["frames"].push_back(Bytes(assembled->data(), assembled->data() + assembled->size()));
        result["packet_counts"].push_back(packet_count);
    }
    return result;
}

int main() {
    w::LoggingConfig logging;
    logging.set_debug_severity(w::LS_NONE);
    w::InitializeLogging(std::move(logging));
    std::string line;
    while (std::getline(std::cin, line)) {
        try { std::cout << json{{"ok", true}, {"result", transport(json::parse(line))}}.dump() << std::endl; }
        catch (const std::exception& error) { std::cout << json{{"ok", false}, {"error", error.what()}}.dump() << std::endl; }
    }
}
