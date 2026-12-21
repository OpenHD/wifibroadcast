//
// Created by consti10 on 28.06.23.
//

#include "WBStreamTx.h"

#include <algorithm>
#include <cstring>
#include <utility>

#include "BlockSizeHelper.hpp"
#include "SchedulingHelper.hpp"

WBStreamTx::WBStreamTx(
    std::shared_ptr<WBTxRx> txrx, Options options1,
    std::shared_ptr<RadiotapHeaderTxHolder> radiotap_header_holder)
    : options(options1),
      m_txrx(txrx),
      m_radiotap_header_holder(std::move(radiotap_header_holder)) {
  assert(m_txrx);
  if (options.opt_console) {
    m_console = options.opt_console;
  } else {
    m_console = wifibroadcast::log::create_or_get(
        "wb_tx" + std::to_string(options.radio_port));
  }
  assert(m_console);
  m_max_history_size_by_type.fill(DEFAULT_HISTORY_SIZE);
  m_console->info("WBTransmitter radio_port: {} fec:{} retransmission:{}",
                  options.radio_port, options.enable_fec ? "Y" : "N",
                  options.enable_retransmission ? "Y" : "N");

  // A feedback callback can run immediately after registration.
  if (options.enable_fec)
    m_block_queue = std::make_unique<BlockQueueType>(options.block_data_queue_size);

  // If retransmission enabled, register listener for requests
  if (options.enable_retransmission || options.allow_video_repair) {
    auto cb_packet = [this](uint64_t nonce, int wlan_index, const uint8_t* data,
                            const int data_len) {
      if (options.allow_video_repair && data_len == sizeof(video_repair::Report)) {
        video_repair::Report report;
        memcpy(&report, data, sizeof(report));
        const auto& h = report.feedback.header;
        if (h.packet_type == video_repair::kReport && h.total_length == sizeof(report) &&
            h.packet_flags <= 1 && report.missing <= report.expected &&
            report.expected <= 1100000)
          handle_video_feedback(report, nonce);
        return;
      }
      if (options.allow_video_repair &&
          data_len == sizeof(video_repair::Feedback)) {
        video_repair::Feedback message;
        memcpy(&message, data, sizeof(message));
        if (message.header.packet_type == video_repair::kFeedback &&
            message.header.total_length == sizeof(message) &&
            message.header.packet_flags == 0) {
          handle_video_feedback(video_repair::Report{message}, nonce);
          return;
        }
      }
      if (!options.enable_retransmission) return;
      // Check if it's a retransmission request
      if (data_len >= (int)sizeof(WBPacketHeader)) {
        const WBPacketHeader* header = (const WBPacketHeader*)data;
        if (header->packet_type == WB_PACKET_TYPE_RETRANSMISSION_REQ) {
          uint8_t requested_packet_type = options.default_packet_type;
          uint16_t request_index = 0;
          if (data_len >= (int)(sizeof(WBPacketHeader) + sizeof(uint8_t))) {
            requested_packet_type = *(data + sizeof(WBPacketHeader));
          }
          if (data_len >= (int)(sizeof(WBPacketHeader) + sizeof(uint8_t) +
                                sizeof(uint16_t))) {
            memcpy(&request_index,
                   data + sizeof(WBPacketHeader) + sizeof(uint8_t),
                   sizeof(uint16_t));
          }
          // Use stream_packet_idx for the requested sequence number.
          process_retransmission_request(
              requested_packet_type, header->stream_packet_idx, request_index);
        }
      }
    };
    auto cb_session = [this]() { m_repair.reset(); };
    auto handler = std::make_shared<WBTxRx::StreamRxHandler>(
        options.radio_port, cb_packet, cb_session);
    m_txrx->rx_register_stream_handler(handler);
  }

  if (options.enable_fec) {
    // m_block_queue=std::make_unique<moodycamel::BlockingReaderWriterCircularBuffer<std::shared_ptr<EnqueuedBlock>>>(options.block_data_queue_size);
    m_fec_encoder = std::make_unique<FECEncoder>();
    auto cb = [this](const uint8_t* packet, int packet_len) {
      // Use the current block's packet type for the outgoing packet
      prepare_and_send_packet(packet, packet_len,
                              m_current_block_packet_type.load());
    };
    m_fec_encoder->m_out_cb = cb;
  } else {
    // m_packet_queue=std::make_unique<moodycamel::BlockingReaderWriterCircularBuffer<std::shared_ptr<EnqueuedPacket>>>(options.packet_data_queue_size);
    m_packet_queue =
        std::make_unique<PacketQueueType>(options.packet_data_queue_size);
    m_fec_disabled_encoder = std::make_unique<FECDisabledEncoder>();
    auto cb = [this](const uint8_t* packet, int packet_len) {
      // Telemetry usually doesn't use FEC
      prepare_and_send_packet(packet, packet_len, options.default_packet_type);
    };
    m_fec_disabled_encoder->outputDataCallback = cb;
  }
  m_process_data_thread_run = true;
  m_process_data_thread =
      std::make_unique<std::thread>(&WBStreamTx::loop_process_data, this);
}

WBStreamTx::~WBStreamTx() {
  if (options.enable_retransmission || options.allow_video_repair) {
    m_txrx->rx_unregister_stream_handler(options.radio_port);
  }
  m_process_data_thread_run = false;
  if (m_process_data_thread && m_process_data_thread->joinable()) {
    m_process_data_thread->join();
  }
}

bool WBStreamTx::try_enqueue_packet(
    std::shared_ptr<std::vector<uint8_t>> packet, int n_injections) {
  return try_enqueue_packet_with_type(std::move(packet), n_injections,
                                      options.default_packet_type);
}

bool WBStreamTx::try_enqueue_packet_with_type(
    std::shared_ptr<std::vector<uint8_t>> packet, int n_injections,
    uint8_t packet_type) {
  assert(!options.enable_fec);
  m_n_input_packets++;
  m_count_bytes_data_provided += packet->size();
  auto item = std::make_shared<EnqueuedPacket>();
  item->data = std::move(packet);
  item->n_injections = n_injections;
  item->packet_type = packet_type;
  const bool res = m_packet_queue->try_enqueue(item);
  if (!res) {
    m_n_dropped_packets++;
  }
  return res;
}

int WBStreamTx::enqueue_packet_dropping(
    std::shared_ptr<std::vector<uint8_t>> packet, int n_injections) {
  return enqueue_packet_dropping_with_type(std::move(packet), n_injections,
                                           options.default_packet_type);
}

int WBStreamTx::enqueue_packet_dropping_with_type(
    std::shared_ptr<std::vector<uint8_t>> packet, int n_injections,
    uint8_t packet_type) {
  assert(!options.enable_fec);
  m_n_input_packets++;
  m_count_bytes_data_provided += packet->size();
  auto item = std::make_shared<EnqueuedPacket>();
  item->data = std::move(packet);
  item->n_injections = n_injections;
  item->packet_type = packet_type;
  const int n_dropped = m_packet_queue->enqueue_or_clear_enqueue(item);
  if (n_dropped > 0) {
    m_n_dropped_packets += n_dropped;
  }
  return n_dropped;
}

bool WBStreamTx::try_enqueue_block(
    std::vector<std::shared_ptr<std::vector<uint8_t>>> fragments,
    int max_block_size, int fec_overhead_perc,
    std::chrono::steady_clock::time_point creation_time) {
  return try_enqueue_block_with_type(
      std::move(fragments), max_block_size, fec_overhead_perc,
      options.default_packet_type, creation_time);
}

bool WBStreamTx::try_enqueue_block_with_type(
    std::vector<std::shared_ptr<std::vector<uint8_t>>> fragments,
    int max_block_size, int fec_overhead_perc, uint8_t packet_type,
    std::chrono::steady_clock::time_point creation_time) {
  assert(options.enable_fec);
  m_n_input_packets += fragments.size();
  for (const auto& fragment : fragments) {
    if (fragment->empty() || fragment->size() > FEC_PACKET_MAX_PAYLOAD_SIZE) {
      m_console->warn("Fed fragment with incompatible size:{}",
                      fragment->size());
      return false;
    }
    m_count_bytes_data_provided += fragment->size();
  }
  auto item = std::make_shared<EnqueuedBlock>();
  item->fragments = std::move(fragments);
  item->max_block_size = max_block_size;
  item->fec_overhead_perc = fec_overhead_perc;
  item->creation_time = creation_time;
  item->packet_type = packet_type;
  const bool res = m_block_queue->try_enqueue(item);
  if (!res) {
    m_n_dropped_packets += item->fragments.size();
    m_n_dropped_frames++;
    // m_curr_seq_nr+=fragments.size();
  }
  return res;
}

int WBStreamTx::enqueue_block_dropping(
    std::vector<std::shared_ptr<std::vector<uint8_t>>> fragments,
    int max_block_size, int fec_overhead_perc,
    std::chrono::steady_clock::time_point creation_time) {
  assert(options.enable_fec);
  m_n_input_packets += fragments.size();
  for (const auto& fragment : fragments) {
    if (fragment->empty() || fragment->size() > FEC_PACKET_MAX_PAYLOAD_SIZE) {
      m_console->warn("Fed fragment with incompatible size:{}",
                      fragment->size());
      return false;
    }
    m_count_bytes_data_provided += fragment->size();
  }
  auto item = std::make_shared<EnqueuedBlock>();
  item->packet_type = options.default_packet_type;
  item->fragments = fragments;
  item->max_block_size = max_block_size;
  item->fec_overhead_perc = fec_overhead_perc;
  item->creation_time = creation_time;
  const int ret = m_block_queue->enqueue_or_clear_enqueue(item);
  if (ret != 0) {
    m_n_dropped_packets += fragments.size();
    m_n_dropped_frames += ret;
  }
  return ret;
}

bool WBStreamTx::try_enqueue_frame(
    std::shared_ptr<std::vector<uint8_t>> frame, int max_block_size,
    int fec_overhead_perc,
    std::chrono::steady_clock::time_point creation_time) {
  return try_enqueue_frame_with_type(
      std::move(frame), max_block_size, fec_overhead_perc,
      options.default_packet_type, creation_time);
}

bool WBStreamTx::try_enqueue_frame_with_type(
    std::shared_ptr<std::vector<uint8_t>> frame, int max_block_size,
    int fec_overhead_perc, uint8_t packet_type,
    std::chrono::steady_clock::time_point creation_time) {
  assert(options.enable_fec);
  m_n_input_packets += 1;
  m_count_bytes_data_provided += frame->size();
  auto item = std::make_shared<EnqueuedBlock>();
  item->frame = std::move(frame);
  item->max_block_size = max_block_size;
  item->fec_overhead_perc = fec_overhead_perc;
  item->creation_time = creation_time;
  item->packet_type = packet_type;
  const bool res = m_block_queue->try_enqueue(item);
  if (!res) {
    m_n_dropped_packets += 1;
    m_n_dropped_frames++;
    // m_curr_seq_nr+=fragments.size();
  }
  return res;
}

WBStreamTx::FECStats WBStreamTx::get_latest_fec_stats() {
  WBStreamTx::FECStats ret{};
  if (m_fec_encoder) {
    ret.curr_fec_encode_time = m_fec_encoder->m_curr_fec_block_encode_time;
    ret.curr_fec_block_length = m_fec_encoder->m_curr_fec_block_sizes;
  }
  return ret;
}

WBStreamTx::Statistics WBStreamTx::get_latest_stats() {
  WBStreamTx::Statistics ret{};
  ret.n_provided_bytes = m_count_bytes_data_provided;
  ret.n_provided_packets = m_n_input_packets;
  ret.n_injected_packets = m_n_injected_packets;
  ret.n_injected_bytes = static_cast<int64_t>(m_count_bytes_data_injected);
  ret.current_injected_bits_per_second =
      m_bitrate_calculator_injected_bytes.get_last_or_recalculate(
          m_count_bytes_data_injected, std::chrono::seconds(2));
  ret.current_provided_bits_per_second =
      m_bitrate_calculator_data_provided.get_last_or_recalculate(
          m_count_bytes_data_provided, std::chrono::seconds(2));
  ret.n_dropped_packets = m_n_dropped_packets;
  ret.n_dropped_frames = m_n_dropped_frames;
  ret.current_injected_packets_per_second =
      m_packets_per_second_calculator.get_last_or_recalculate(
          m_n_injected_packets, std::chrono::seconds(2));
  ret.curr_block_until_tx_min_us = m_curr_block_until_tx_min_max_avg_us.min;
  ret.curr_block_until_tx_max_us = m_curr_block_until_tx_min_max_avg_us.max;
  ret.curr_block_until_tx_avg_us = m_curr_block_until_tx_min_max_avg_us.avg;
  return ret;
}

void WBStreamTx::loop_process_data() {
  if (options.dequeue_thread_max_realtime) {
    SchedulingHelper::set_thread_params_max_realtime(
        "WBStreamTx::loop_process_data");
  }
  static constexpr std::int64_t timeout_usecs = 100 * 1000;
  if (options.enable_fec) {
    while (m_process_data_thread_run) {
      const bool repair_window = options.allow_video_repair &&
                                 m_repair.live(video_repair::Clock::now());
      auto opt_frame = m_block_queue->wait_dequeue_timed(
          repair_window ? video_repair::kDeadline : std::chrono::milliseconds(100));
      if (!opt_frame && repair_window) try_video_repair();
      if (opt_frame.has_value()) {
        auto frame = opt_frame.value();
        // dequeued frame
        m_queue_time_calculator.add(std::chrono::steady_clock::now() -
                                    frame->enqueue_time_point);
        if (m_queue_time_calculator.get_delta_since_last_reset() >
            std::chrono::seconds(1)) {
          if (options.log_time_spent_in_atomic_queue) {
            m_console->debug("Time in queue {}",
                             m_queue_time_calculator.getAvgReadable());
          }
          m_queue_time_calculator.reset();
        }
        process_enqueued_block(*frame);
        const auto delta =
            std::chrono::steady_clock::now() - frame->creation_time;
        m_block_until_tx_time.add(delta);
        if (m_block_until_tx_time.get_delta_since_last_reset() >
            std::chrono::seconds(2)) {
          if (options.log_time_blocks_until_tx) {
            m_console->debug("Time until tx {}",
                             m_block_until_tx_time.getAvgReadable());
          }
          m_curr_block_until_tx_min_max_avg_us =
              min_max_avg_as_us(m_block_until_tx_time.getMinMaxAvg());
          m_block_until_tx_time.reset();
        }
      }
    }
  } else {
    std::shared_ptr<EnqueuedPacket> packet;
    while (m_process_data_thread_run) {
      auto opt_packet =
          m_packet_queue->wait_dequeue_timed(std::chrono::milliseconds(100));
      if (opt_packet.has_value()) {
        auto packet = opt_packet.value();
        m_queue_time_calculator.add(std::chrono::steady_clock::now() -
                                    packet->enqueue_time_point);
        if (m_queue_time_calculator.get_delta_since_last_reset() >
            std::chrono::seconds(1)) {
          if (options.log_time_spent_in_atomic_queue) {
            m_console->debug("Time in queue {}",
                             m_queue_time_calculator.getAvgReadable());
          }
          m_queue_time_calculator.reset();
        }
        process_enqueued_packet(*packet);
      }
    }
  }
}

void WBStreamTx::process_enqueued_packet(
    const WBStreamTx::EnqueuedPacket& packet) {
  auto buff = m_fec_disabled_encoder->encode_packet_buffer(packet.data->data(),
                                                           packet.data->size());
  for (int i = 0; i < packet.n_injections; i++) {
    prepare_and_send_packet(buff.data(), buff.size(), packet.packet_type);
  }
  // m_fec_disabled_encoder->encode_packet_cb(packet.data->data(),packet.data->size());
}

void WBStreamTx::process_enqueued_block(
    const WBStreamTx::EnqueuedBlock& block) {
  m_current_block_packet_type.store(block.packet_type);
  if (block.frame != nullptr) {
    dirty_process_enqueued_frame(block);
    return;
  }
  auto blocks =
      blocksize::split_frame_if_needed(block.fragments, block.max_block_size);
  for (auto& x_block : blocks) {
    const auto n_secondary_f = calculate_n_secondary_fragments(
        x_block.size(), block.fec_overhead_perc);
    begin_video_block(x_block.size() + n_secondary_f);
    m_fec_encoder->encode_block(x_block, n_secondary_f);
  }
}

void WBStreamTx::dirty_process_enqueued_frame(
    const WBStreamTx::EnqueuedBlock& block) {
  // TODO: Figure out the ideal fragment size for this frame
  // Reserve the external packet header and provider AEAD overhead. The normal
  // path keeps its existing MTU; only opt-in external crypto pays this cost.
  const int MTU = m_use_external_crypto.load() ? 1424 : 1440;
  const int n_primary_fragments = blocksize::div_ceil(block.frame->size(), MTU);
  const int n_secondary_fragments = calculate_n_secondary_fragments(
      n_primary_fragments, block.fec_overhead_perc);
  begin_video_block(n_primary_fragments + n_secondary_fragments);
  m_fec_encoder->fragment_and_encode(block.frame->data(), block.frame->size(),
                                     n_primary_fragments,
                                     n_secondary_fragments);
}

void WBStreamTx::begin_video_block(int total) {
  if (options.allow_video_repair)
    m_remaining_fragments = m_repair.begin(video_repair::Clock::now()) ? total : 0;
}

void WBStreamTx::try_video_repair() {
  using namespace video_repair;
  m_repair.repair(Clock::now(), [this](const Sender::Packet& packet,
                                       Clock::time_point deadline) {
    const auto header = m_radiotap_header_holder->thread_safe_get();
    if (!m_process_data_thread_run || m_block_queue->get_current_size() ||
        Clock::now() >= deadline || packet.external != m_use_external_crypto.load() ||
        packet.encrypt != m_enable_encryption.load() ||
        packet.generation != m_txrx->video_crypto_generation()) return false;
    if (!m_txrx->tx_inject_packet(options.radio_port, packet.bytes.data(),
                                 packet.bytes.size(), header, packet.encrypt,
                                 packet.external, true)) return false;
    ++m_n_injected_packets;
    m_count_bytes_data_injected += packet.bytes.size();
    return true;
  });
}

void WBStreamTx::send_packet(const std::vector<uint8_t>& bytes, bool cache) {
  const auto* packet = bytes.data();
  const int packet_len = bytes.size();
  const auto radiotap_header = m_radiotap_header_holder->thread_safe_get();
  const bool encrypt = m_enable_encryption.load();
  const bool use_external_crypto = m_use_external_crypto.load();
  if (cache) m_repair.remember(bytes, encrypt, use_external_crypto,
                               m_txrx->video_crypto_generation());
  m_txrx->tx_inject_packet(options.radio_port, packet, packet_len,
                           radiotap_header, encrypt, use_external_crypto);
  m_n_injected_packets++;
  m_count_bytes_data_injected += packet_len;
}

void WBStreamTx::prepare_and_send_packet(const uint8_t* data, int len,
                                         uint8_t packet_type) {
  // Construct new packet with WBPacketHeader
  size_t new_len = sizeof(WBPacketHeader) + len;
  std::vector<uint8_t> new_packet(new_len);

  WBPacketHeader* header = (WBPacketHeader*)new_packet.data();
  header->packet_type = packet_type;
  header->packet_flags = 0;

  {
    std::lock_guard<std::mutex> lock(m_history_mutex);
    auto& seq = m_sequence_numbers_by_type[packet_type];
    header->stream_packet_idx = seq++;
    header->total_length = new_len;

    memcpy(new_packet.data() + sizeof(WBPacketHeader), data, len);

    // Store in history if retransmission is enabled
    if (is_retransmission_enabled_for_packet_type(packet_type)) {
      SentPacket sent;
      sent.sequence_number = header->stream_packet_idx;
      sent.data = new_packet;
      sent.packet_type = packet_type;
      sent.timestamp = std::chrono::steady_clock::now();

      auto& history = m_sent_packets_history_by_type[packet_type];
      history.push_back(sent);
      auto& history_limit = m_max_history_size_by_type[packet_type];
      while (history.size() > history_limit) {
        const auto old_seq = history.front().sequence_number;
        history.pop_front();
        m_seen_retransmission_requests[packet_type].erase(old_seq);
      }
    }
  }

  bool cache = false;
  if (m_remaining_fragments > 0 && packet_type == WB_PACKET_TYPE_VIDEO &&
      len >= sizeof(FECPayloadHdr)) {
    FECPayloadHdr fec;
    memcpy(&fec, data, sizeof(fec));
    if (--m_remaining_fragments == 0) {
      header->packet_flags |= video_repair::kEnd;
      if (m_weak_uplink.load()) header->packet_flags |= video_repair::kWeakUplink;
      m_repair.last_sequence = header->stream_packet_idx;
    } else if (m_remaining_fragments <= video_repair::kEarlyWindow) {
      header->packet_flags |= m_remaining_fragments << video_repair::kRemainingShift;
      if (m_weak_uplink.load()) header->packet_flags |= video_repair::kWeakUplink;
    }
    cache = fec.fragment_idx < fec.n_primary_fragments;
  }
  send_packet(new_packet, cache);
}

void WBStreamTx::process_retransmission_request(uint8_t packet_type,
                                                uint32_t sequence_number,
                                                uint16_t request_index) {
  if (!is_retransmission_enabled_for_packet_type(packet_type)) return;

  std::lock_guard<std::mutex> lock(m_history_mutex);
  auto& seen_requests = m_seen_retransmission_requests[packet_type];
  if (seen_requests.find(sequence_number) != seen_requests.end()) {
    return;
  }
  seen_requests.emplace(sequence_number, request_index);
  const auto& history = m_sent_packets_history_by_type[packet_type];
  for (const auto& packet : history) {
    if (packet.packet_type == packet_type &&
        packet.sequence_number == sequence_number) {
      // Found packet, re-send it
      // We need to modify the flags to indicate retransmission
      // Copy data to modify
      std::vector<uint8_t> retransmit_data = packet.data;
      WBPacketHeader* header = (WBPacketHeader*)retransmit_data.data();
      header->packet_flags |= WB_PACKET_FLAG_RETRANSMITTED;

      send_packet(retransmit_data);
      return;
    }
  }
}

int WBStreamTx::get_tx_queue_available_size_approximate() {
  // const auto ret=options.enable_fec ? m_block_queue->size_approx() :
  // m_packet_queue->size_approx(); return (int)ret;
  if (options.enable_fec) return m_block_queue->get_current_size();
  return m_packet_queue->get_current_size();
}

bool WBStreamTx::is_retransmission_enabled_for_packet_type(
    uint8_t packet_type) const {
  if (!options.enable_retransmission) return false;
  if (options.retransmission_packet_type_mask == 0) {
    return packet_type == options.default_packet_type;
  }
  return (options.retransmission_packet_type_mask & (1u << packet_type)) != 0;
}

void WBStreamTx::set_max_history_size_for_type(uint8_t packet_type,
                                               size_t max_size) {
  if (max_size < 1) {
    max_size = 1;
  }
  std::lock_guard<std::mutex> lock(m_history_mutex);
  if (m_max_history_size_by_type[packet_type] == max_size) {
    return;
  }
  m_max_history_size_by_type[packet_type] = max_size;
  auto& history = m_sent_packets_history_by_type[packet_type];
  auto& seen_requests = m_seen_retransmission_requests[packet_type];
  while (history.size() > m_max_history_size_by_type[packet_type]) {
    const auto old_seq = history.front().sequence_number;
    history.pop_front();
    seen_requests.erase(old_seq);
  }
}
