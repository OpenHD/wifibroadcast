//
// Created by consti10 on 29.06.23.
//

#ifndef WIFIBROADCAST_WBSTREAMRX_H
#define WIFIBROADCAST_WBSTREAMRX_H

#include <array>
#include <atomic>
#include <condition_variable>
#include <thread>

#include "../fec/FEC.h"
#include "../fec/FECDecoder.h"
#include "FunkyQueue.h"
#include "Helper.hpp"
#include "SequenceNumberDebugger.hpp"
#include "SimpleStream.hpp"
#include "TimeHelper.hpp"
#include "UINT16SeqNrHelper.hpp"
#include "WBTxRx.h"
#include "../radiotap/RadiotapHeaderTxHolder.hpp"
#include "VideoRepair.h"
#include "wifibroadcast_spdlog.h"

/**
 * Receiver for a (multiplexed) wifbroadcast stream
 * uses WBTxRx to receive packets
 * supports enabling / disabling FEC and more
 */
class WBStreamRx {
 public:
  typedef std::function<void(const uint8_t *payload,
                             const std::size_t payloadSize)>
      OUTPUT_DATA_CALLBACK;
  void set_uart_feedback(bool enabled) { m_uart_feedback.store(enabled); }
  void set_auto_rate(bool enabled);
  void set_video_repair(bool enabled);
  void set_card_snr(unsigned card, int db) {
    std::lock_guard<std::mutex> lock(m_feedback_mutex);
    m_signal.set_card_snr(card, db, video_repair::Clock::now());
  }
  struct Options {
    std::shared_ptr<RadiotapHeaderTxHolder> repair_header;
    std::function<bool()> can_receive_40mhz;
    std::function<bool(const video_repair::Report&)> send_uart_feedback;
    // needs to match the radio port of the corresponding tx
    uint8_t radio_port = 0;
    // enable / disable fec
    bool enable_fec = true;
    // RX queue depth (max n of blocks that can be buffered in the rx pipeline)
    // Use 1 if you have a single RX card, since anything else can result in
    // stuttering (but might/is required for multiple rx card(s))
    unsigned int fec_rx_queue_depth = 1;
    // overwrite the console used for logging
    std::shared_ptr<spdlog::logger> opt_console = nullptr;
    // enable / disable multi threading (decouples the processing of data from
    // the thread that provided the data, e.g. the thread inside WBTxRx
    bool enable_threading = false;
    bool threading_enabled_set_max_realtime = false;
    // only if threading is enabled
    int packet_queue_size = 20;
    // enable fec debug log, obviously only if fec is enbaled
    bool enable_fec_debug_log = false;
    // dirty
    bool forward_gapped_fragments = true;
    // Enable/Disable retransmission requests for this stream
    bool enable_retransmission = false;
    // Bitmask of packet types eligible for retransmission (1 << type)
    uint8_t retransmission_packet_type_mask = 0;
    // Retransmission request repeats for each missing packet
    int retransmission_request_retries = 1;
  };
  WBStreamRx(std::shared_ptr<WBTxRx> txrx, Options options1);
  ~WBStreamRx();
  WBStreamRx(const WBStreamRx &) = delete;
  WBStreamRx &operator=(const WBStreamRx &) = delete;
  void set_callback(WBStreamRx::OUTPUT_DATA_CALLBACK output_data_callback);
  struct Statistics {
    int64_t n_input_packets = 0;
    int64_t n_input_bytes = 0;
    int curr_in_packets_per_second = 0;
    int curr_in_bits_per_second = 0;
    int curr_out_bits_per_second = 0;
    // Running packet counts preserve single events below one packet/s.
    int64_t n_requested_packets = 0;
    int64_t n_retransmitted_packets_received = 0;
    int curr_missing_packets_per_second = 0;
    int curr_retransmission_requests_per_second = 0;
    int curr_retransmission_packets_per_second = 0;
  };
  Statistics get_latest_stats();
  // matches FECDecoder
  struct FECRxStats2 {
    // total block count
    uint64_t count_blocks_total = 0;
    // a block counts as "lost" if it was removed before being fully received or
    // recovered
    uint64_t count_blocks_lost = 0;
    // a block counts as "recovered" if it was recovered using FEC packets
    uint64_t count_blocks_recovered = 0;
    // n of primary fragments that were reconstructed during the recovery
    // process of a block
    uint64_t count_fragments_recovered = 0;
    // n of forwarded bytes
    uint64_t count_bytes_forwarded = 0;
    MinMaxAvg<std::chrono::nanoseconds> curr_fec_decode_time{};
  };
  FECRxStats2 get_latest_fec_stats();
  void reset_stream_stats();
  // DIRTY AF !
  typedef std::function<void(uint64_t block_idx, int n_fragments_total,
                             int n_fragments_forwarded)>
      ON_BLOCK_DONE_CB;
  void set_on_fec_block_done_cb(ON_BLOCK_DONE_CB cb);
  void set_retransmission_request_retries(int retries);

 private:
  const Options m_options;
  std::atomic<bool> m_uart_feedback{false};
  std::atomic<bool> m_auto_rate{false};
  video_repair::LossWindow m_loss;
  std::atomic<bool> m_video_repair{false};
  video_repair::Clock::time_point m_next_refresh{}, m_next_request{};
  struct PendingFeedback {
    video_repair::Report report;
    unsigned requested;
    bool weak;
    bool uart;
    video_repair::Clock::time_point created;
  };
  std::mutex m_feedback_mutex;
  video_repair::SignalWindow m_signal;
  void release_auto_locked();
  unsigned m_release_remaining = 0;
  std::condition_variable m_feedback_ready;
  std::optional<PendingFeedback> m_pending_feedback;
  std::optional<PendingFeedback> m_pending_request;
  std::thread m_feedback_thread;
  bool m_feedback_stop = false;
  void feedback_loop();
  void send_video_feedback(const WBPacketHeader& header, const uint8_t* payload);
  std::shared_ptr<WBTxRx> m_txrx;
  std::shared_ptr<spdlog::logger> m_console;
  // Callback that is called with the decoded data
  WBStreamRx::OUTPUT_DATA_CALLBACK m_out_cb = nullptr;
  int64_t m_n_input_packets = 0;
  int64_t m_n_input_bytes = 0;
  std::atomic<int64_t> m_n_output_bytes = 0;
  std::atomic<int64_t> m_n_missing_packets = 0;
  std::atomic<int64_t> m_n_retransmission_requests = 0;
  std::atomic<int64_t> m_n_retransmission_packets = 0;
  BitrateCalculator m_input_bitrate_calculator{};
  PacketsPerSecondCalculator m_input_packets_per_second_calculator{};
  // for calculating the current rx bitrate
  BitrateCalculator m_received_bitrate_calculator{};
  PacketsPerSecondCalculator m_missing_packets_per_second_calculator{};
  PacketsPerSecondCalculator m_retransmission_requests_per_second_calculator{};
  PacketsPerSecondCalculator m_retransmission_packets_per_second_calculator{};
  // On the rx, either one of those two is active at the same time.
  std::unique_ptr<FECDecoder> m_fec_decoder = nullptr;
  std::unique_ptr<FECDisabledDecoder> m_fec_disabled_decoder = nullptr;
  void on_new_packet(uint64_t nonce, int wlan_index, const uint8_t *data,
                     int data_len);
  void on_new_session();
  void on_decoded_packet(const uint8_t *data, int data_len);
  void internal_process_packet(const uint8_t *data, int data_len);
  // used only if threading is enabled
  struct EnqueuedPacket {
    std::shared_ptr<std::vector<uint8_t>> data;
  };
  using PacketQueueType = FunkyQueue<std::shared_ptr<EnqueuedPacket>>;
  std::unique_ptr<PacketQueueType> m_packet_queue;
  bool m_process_data_thread_run = true;
  std::unique_ptr<std::thread> m_process_data_thread;
  void loop_process_data();

  // Gap detection logic
  std::array<uint32_t, 256> m_last_seq_num_by_type{};
  std::array<bool, 256> m_first_packet_received_by_type{};
  void check_gap_and_request(uint8_t packet_type, uint32_t current_seq_num);
  void send_retransmission_request(uint8_t packet_type, uint32_t seq_num);
  bool is_retransmission_enabled_for_packet_type(uint8_t packet_type) const;
  std::atomic<int> m_retransmission_request_retries = 1;
  uint16_t m_request_index_counter = 0;
};

#endif  // WIFIBROADCAST_WBSTREAMRX_H
