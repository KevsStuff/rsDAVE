# Compile upstream transport plus the official DAVE Appendix A AV1 variant.
set(WEBRTC_ROOT "${CMAKE_CURRENT_LIST_DIR}/../../../dependencies/tools/media-2026-12/webrtc-2026-12-13")
set(ABSEIL_ROOT "${CMAKE_CURRENT_LIST_DIR}/../../../dependencies/tools/media-2026-12/chromium-third-party-2026-12-13/abseil-cpp")
set(CMAKE_CXX_STANDARD 20)
set(ABSL_PROPAGATE_CXX_STD ON CACHE BOOL "" FORCE)
set(ABSL_BUILD_TESTING OFF CACHE BOOL "" FORCE)
set(ABSL_MSVC_STATIC_RUNTIME ON CACHE BOOL "" FORCE)
add_subdirectory("${ABSEIL_ROOT}" abseil EXCLUDE_FROM_ALL)
set(WEBRTC_SOURCES
  call/rtx_receive_stream.cc
  api/video/encoded_image.cc
  api/video/video_frame_metadata.cc
  api/video/color_space.cc
  api/video/hdr_metadata.cc
  api/video/video_content_type.cc
  api/rtp_headers.cc
  api/rtp_packet_info.cc
  api/rtc_error.cc
  api/task_queue/task_queue_base.cc
  api/video/video_timing.cc
  api/units/time_delta.cc
  common_video/h264/h264_common.cc
  common_video/h264/pps_parser.cc
  common_video/h264/sps_parser.cc
  common_video/h264/sps_vui_rewriter.cc
  common_video/h265/h265_common.cc
  common_video/h265/h265_inline.cc
  common_video/h265/h265_bitstream_parser.cc
  common_video/h265/h265_pps_parser.cc
  common_video/h265/h265_sps_parser.cc
  common_video/h265/h265_vps_parser.cc
  logging/rtc_event_log/events/rtc_event_rtp_packet_incoming.cc
  modules/rtp_rtcp/source/create_video_rtp_depacketizer.cc
  modules/rtp_rtcp/source/rtp_format.cc
  modules/rtp_rtcp/source/rtp_format_video_generic.cc
  modules/rtp_rtcp/source/rtp_format_vp8.cc
  modules/rtp_rtcp/source/rtp_format_vp9.cc
  modules/rtp_rtcp/source/rtp_format_h264.cc
  modules/rtp_rtcp/source/rtp_packetizer_h265.cc
  modules/rtp_rtcp/source/rtp_packetizer_sframe.cc
  modules/rtp_rtcp/source/rtp_packetizer_av1.cc
  modules/rtp_rtcp/source/video_rtp_depacketizer.cc
  modules/rtp_rtcp/source/video_rtp_depacketizer_generic.cc
  modules/rtp_rtcp/source/video_rtp_depacketizer_vp8.cc
  modules/rtp_rtcp/source/video_rtp_depacketizer_vp9.cc
  modules/rtp_rtcp/source/video_rtp_depacketizer_h264.cc
  modules/rtp_rtcp/source/video_rtp_depacketizer_h265.cc
  modules/rtp_rtcp/source/video_rtp_depacketizer_av1.cc
  modules/rtp_rtcp/source/rtp_packet.cc
  modules/rtp_rtcp/source/rtp_packet_received.cc
  modules/rtp_rtcp/source/forward_error_correction.cc
  modules/rtp_rtcp/source/forward_error_correction_internal.cc
  modules/rtp_rtcp/source/fec_private_tables_bursty.cc
  modules/rtp_rtcp/source/fec_private_tables_random.cc
  modules/rtp_rtcp/source/ulpfec_header_reader_writer.cc
  modules/rtp_rtcp/source/flexfec_03_header_reader_writer.cc
  modules/rtp_rtcp/source/rtp_packet_to_send.cc
  modules/rtp_rtcp/source/rtp_header_extension_map.cc
  modules/rtp_rtcp/source/rtp_header_extensions.cc
  modules/rtp_rtcp/source/rtp_video_header.cc
  modules/rtp_rtcp/source/leb128.cc
  modules/video_coding/h26x_packet_buffer.cc
  modules/video_coding/packet_buffer.cc
  modules/video_coding/h264_sprop_parameter_sets.cc
  rtc_base/bit_buffer.cc
  rtc_base/base64.cc
  rtc_base/bitstream_reader.cc
  rtc_base/byte_buffer.cc
  rtc_base/checks.cc
  rtc_base/copy_on_write_buffer.cc
  rtc_base/logging.cc
  rtc_base/platform_thread_types.cc
  rtc_base/ref_counter.cc
  rtc_base/string_encode.cc
  rtc_base/string_utils.cc
  rtc_base/strings/string_builder.cc
  rtc_base/time_utils.cc
  rtc_base/system_time.cc
  rtc_base/zero_memory.cc
  system_wrappers/source/metrics.cc
)
list(TRANSFORM WEBRTC_SOURCES PREPEND "${WEBRTC_ROOT}/")
if(CMAKE_CXX_COMPILER_ID STREQUAL "MSVC")
  # MSVC rejects WebRTC's out-of-line defaulted RtpPacketInfo comparison in strict mode.
  set_source_files_properties("${WEBRTC_ROOT}/api/rtp_packet_info.cc" PROPERTIES COMPILE_OPTIONS /permissive)
endif()
# Keep stock assembly available for negative tests. Generate a separate class
# with Discord's Appendix A patch; the upstream checkout stays unchanged.
set(DAVE_AV1_DIR "${CMAKE_CURRENT_BINARY_DIR}/dave-av1")
file(MAKE_DIRECTORY "${DAVE_AV1_DIR}")
file(READ "${WEBRTC_ROOT}/modules/rtp_rtcp/source/video_rtp_depacketizer_av1.h" DAVE_AV1_HEADER)
file(READ "${WEBRTC_ROOT}/modules/rtp_rtcp/source/video_rtp_depacketizer_av1.cc" DAVE_AV1_SOURCE)
function(dave_av1_replace OLD NEW)
  string(FIND "${DAVE_AV1_SOURCE}" "${OLD}" MATCH)
  if(MATCH EQUAL -1)
    message(FATAL_ERROR "Pinned WebRTC no longer matches the DAVE Appendix A patch")
  endif()
  string(REPLACE "${OLD}" "${NEW}" DAVE_AV1_SOURCE "${DAVE_AV1_SOURCE}")
  set(DAVE_AV1_SOURCE "${DAVE_AV1_SOURCE}" PARENT_SCOPE)
endfunction()
dave_av1_replace("bool CalculateObuSizes(ObuInfo* obu_info) {"
                 "bool CalculateObuSizes(ObuInfo* obu_info, bool is_last_obu) {")
dave_av1_replace("obu_info->prefix[0] = obu_header | kObuSizePresentBit;"
                 "obu_info->prefix[0] = is_last_obu ? obu_header : obu_header | kObuSizePresentBit;")
dave_av1_replace("  obu_info->prefix_size +=\n      WriteLeb128(dchecked_cast<uint64_t>(obu_info->payload_size),\n                  obu_info->prefix.data() + obu_info->prefix_size);"
                 "  if (!is_last_obu) {\n    obu_info->prefix_size +=\n        WriteLeb128(dchecked_cast<uint64_t>(obu_info->payload_size),\n                    obu_info->prefix.data() + obu_info->prefix_size);\n  }")
dave_av1_replace("  for (ObuInfo& obu_info : obu_infos) {\n    if (!CalculateObuSizes(&obu_info)) {"
                 "  for (size_t i = 0; i < obu_infos.size(); ++i) {\n    ObuInfo& obu_info = obu_infos[i];\n    if (!CalculateObuSizes(&obu_info, i + 1 == obu_infos.size())) {")
string(REPLACE "MODULES_RTP_RTCP_SOURCE_VIDEO_RTP_DEPACKETIZER_AV1_H_" "RSDAVE_TEST_DAVE_AV1_H_" DAVE_AV1_HEADER "${DAVE_AV1_HEADER}")
string(REPLACE "VideoRtpDepacketizerAv1" "DaveVideoRtpDepacketizerAv1" DAVE_AV1_HEADER "${DAVE_AV1_HEADER}")
string(REPLACE "VideoRtpDepacketizerAv1" "DaveVideoRtpDepacketizerAv1" DAVE_AV1_SOURCE "${DAVE_AV1_SOURCE}")
string(REPLACE "modules/rtp_rtcp/source/video_rtp_depacketizer_av1.h" "dave_video_rtp_depacketizer_av1.h" DAVE_AV1_SOURCE "${DAVE_AV1_SOURCE}")
file(WRITE "${DAVE_AV1_DIR}/dave_video_rtp_depacketizer_av1.h" "${DAVE_AV1_HEADER}")
file(WRITE "${DAVE_AV1_DIR}/dave_video_rtp_depacketizer_av1.cc" "${DAVE_AV1_SOURCE}")
add_library(rsdave_webrtc STATIC ${WEBRTC_SOURCES} "${DAVE_AV1_DIR}/dave_video_rtp_depacketizer_av1.cc")
target_include_directories(rsdave_webrtc PUBLIC "${WEBRTC_ROOT}" "${ABSEIL_ROOT}" "${DAVE_AV1_DIR}")
target_compile_features(rsdave_webrtc PUBLIC cxx_std_20)
target_compile_definitions(rsdave_webrtc PUBLIC WEBRTC_WIN RTC_ENABLE_H265 NOMINMAX WIN32_LEAN_AND_MEAN)
target_compile_options(rsdave_webrtc PRIVATE /Gy)
target_link_libraries(rsdave_webrtc PUBLIC absl::inlined_vector absl::strings absl::str_format absl::base winmm ws2_32)
add_executable(rsdave_webrtc_bridge webrtc_bridge.cpp)
target_link_libraries(rsdave_webrtc_bridge PRIVATE rsdave_webrtc nlohmann_json::nlohmann_json)
