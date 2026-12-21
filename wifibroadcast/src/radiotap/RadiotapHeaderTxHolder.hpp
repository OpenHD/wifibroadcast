//
// Created by consti10 on 13.09.23.
//

#ifndef WIFIBROADCAST_RADIOTAPHEADERHOLDER_H
#define WIFIBROADCAST_RADIOTAPHEADERHOLDER_H

#include <mutex>

#include "../wifibroadcast_spdlog.h"
#include "RadiotapHeaderTx.hpp"

/**
 * Thread-safe holder for a (TX) radiotap header.
 * ( getter / setter) -
 * We modify the tx radiotap header in openhd at run time.
 * This kind of "atomic behaviour" is enough for openhd wifibroadcast.
 * TODO: Use std::atomic instead of std::mutex
 */
class RadiotapHeaderTxHolder {
 public:
  explicit RadiotapHeaderTxHolder(bool air_tx = false) : m_air_tx(air_tx) {
    m_console = wifibroadcast::log::get_default();
  }
  void thread_safe_set(RadiotapHeaderTx::UserSelectableParams params) {
    std::lock_guard<std::mutex> guard(m_radiotap_header_mutex);
    m_radioTapHeaderParams = params;
    update_locked();
  }
  RadiotapHeaderTx thread_safe_get() {
    std::lock_guard<std::mutex> guard(m_radiotap_header_mutex);
    return m_radiotap_header;
  }

 public:
  void update_mcs_index(uint8_t mcs_index) {
    m_console->debug("update_mcs_index {}", mcs_index);
    std::lock_guard<std::mutex> guard(m_radiotap_header_mutex);
    m_radioTapHeaderParams.mcs_index = mcs_index;
    update_locked();
  }
  void update_channel_width(int width_mhz) {
    m_console->debug("update_channel_width {}", width_mhz);
    std::lock_guard<std::mutex> guard(m_radiotap_header_mutex);
    m_radioTapHeaderParams.bandwidth = width_mhz;
    update_locked();
  }
  void update_stbc(int stbc) {
    m_console->debug("update_stbc {}", stbc);
    if (stbc < 0 || stbc > 3) {
      m_console->warn("Invalid stbc index");
      return;
    }
    std::lock_guard<std::mutex> guard(m_radiotap_header_mutex);
    m_radioTapHeaderParams.stbc = stbc;
    update_locked();
  }
  void update_guard_interval(bool short_gi) {
    std::lock_guard<std::mutex> guard(m_radiotap_header_mutex);
    m_radioTapHeaderParams.short_gi = short_gi;
    update_locked();
  }
  void update_ldpc(bool ldpc) {
    std::lock_guard<std::mutex> guard(m_radiotap_header_mutex);
    m_radioTapHeaderParams.ldpc = ldpc;
    update_locked();
  }
  void update_set_flag_tx_no_ack(bool enable) {
    std::lock_guard<std::mutex> guard(m_radiotap_header_mutex);
    m_radioTapHeaderParams.set_flag_tx_no_ack = enable;
    update_locked();
  }

 private:
  void update_locked() {
    auto params = m_radioTapHeaderParams;
    // Low-MCS Air video on a 10 MHz link can suffer heavy loss with STBC.
    // Keep the requested value so a width or MCS change restores it.
    if (m_air_tx && params.bandwidth == 10 && params.mcs_index <= 2) {
      params.stbc = 0;
    }
    m_radiotap_header = RadiotapHeaderTx{params};
  }

 private:
  const bool m_air_tx;
  std::shared_ptr<spdlog::logger> m_console;
  RadiotapHeaderTx::UserSelectableParams m_radioTapHeaderParams{};
  RadiotapHeaderTx m_radiotap_header{RadiotapHeaderTx::UserSelectableParams{}};
  std::mutex m_radiotap_header_mutex;
};

#endif  // WIFIBROADCAST_RADIOTAPHEADERHOLDER_H
