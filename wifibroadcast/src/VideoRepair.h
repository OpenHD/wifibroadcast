#pragma once

#include <array>
#include <chrono>
#include <cstdint>
#include <mutex>
#include <optional>
#include <vector>

#include "WBPacketHeader.h"
#include "fec/FECConstants.hpp"

namespace video_repair {
using Clock = std::chrono::steady_clock;
constexpr auto kDeadline = std::chrono::milliseconds(12);
constexpr auto kRefresh = std::chrono::milliseconds(200);
// Tolerate six consecutive missing refreshes on a lossy uplink. This
// extends only the opt-in, never the deadline for a video fragment.
constexpr auto kLease = std::chrono::milliseconds(1500);
constexpr uint8_t kEnd = 1u << 1;
// Air advertises impaired reverse reception on the final fragment only.
constexpr uint8_t kWeakUplink = 1u << 2;
// The high five flag bits count down to the existing block-end sequence.
// Older peers ignore these bits and continue requesting at kEnd.
constexpr unsigned kRemainingShift = 3;
constexpr unsigned kEarlyWindow = 6;
constexpr uint8_t kFeedback = 0x71;
constexpr unsigned kBudget = 2;

// Same authenticated reverse radio port as the primary video stream.
// The empty mask periodically renews the opt-in without an ACK per frame.
struct Feedback {
  WBPacketHeader header{0, kFeedback, 0, sizeof(Feedback)};
  std::array<uint8_t, 16> missing{};
  void request(unsigned index) {
    missing[index / 8] |= 1u << (index % 8);
  }
  bool wants(unsigned index) const {
    return missing[index / 8] & (1u << (index % 8));
  }
};
static_assert(sizeof(Feedback) == 24);

// Only sent by Ground when automatic rate control is selected. Include any
// simultaneous NACK so feedback never needs two injections for one fragment.
constexpr uint8_t kReport = 0x72;
struct Report {
  Feedback feedback;
  uint32_t expected = 0;
  uint32_t missing = 0;
};
static_assert(sizeof(Report) == 32);

// An empty request mask has no block sequence. Older peers ignore this
// word and UART carries it unchanged. Never reuse the word on a real NACK.
constexpr uint32_t kManual = 0x534cffff;
inline bool empty_mask(const Feedback& msg) {
  for (auto mask : msg.missing)
    if (mask) return false;
  return true;
}

struct Signal {
  int rssi = -128, snr = -128;
  static bool valid_rssi(int dbm) { return dbm >= -120 && dbm < 0; }
  static bool valid_snr(int db) { return db >= -20 && db <= 80; }

  // Keep the measurements from the same antenna on the same packet.
  void consider(int dbm, int noise) {
    if (!valid_rssi(dbm)) return;
    const int margin = noise > -128 && noise <= -40 && valid_snr(dbm - noise)
                           ? dbm - noise : -128;
    if (dbm > rssi || (dbm == rssi && margin > snr)) {
      rssi = dbm;
      snr = margin;
    }
  }

  uint32_t encode() const {
    const unsigned power = valid_rssi(rssi) ? -rssi : 0;
    const unsigned margin = valid_snr(snr) ? snr + 21 : 0;
    return 0x534c0000u | (power << 8) | margin;
  }
  static Signal decode(const Feedback& msg) {
    const uint32_t word = msg.header.stream_packet_idx;
    if (!empty_mask(msg) || (word >> 16) != 0x534c) return {};
    const int power = -int((word >> 8) & 255);
    const int margin = int(word & 255) - 21;
    return {valid_rssi(power) ? power : -128, valid_snr(margin) ? margin : -128};
  }
};

// One window per feedback interval. No allocation or hardware reads in RX.
// A diversity card seeing only a stray packet cannot dominate a full window.
class SignalWindow {
 public:
  void set_card_snr(unsigned card, int db, Clock::time_point now) {
    if (card < fallback.size()) fallback[card] = {db, now};
  }

  void observe(unsigned card, Signal sample, Clock::time_point now) {
    if (card >= cards.size() || !Signal::valid_rssi(sample.rssi)) return;
    auto& c = cards[card];
    if (now - c.start > 2 * kRefresh) c = {};
    if (!c.count) c.start = now;
    if (c.count >= 1000000) return;
    c.power += sample.rssi;
    ++c.count;
    if (Signal::valid_snr(sample.snr)) {
      c.margin += sample.snr;
      ++c.paired;
    }
  }

  Signal take(Clock::time_point now) {
    int most = 0;
    for (auto& c : cards) {
      if (now - c.start > 2 * kRefresh) c = {};
      if (c.count > most) most = c.count;
    }
    Signal best;
    for (unsigned i = 0; i < cards.size(); ++i) {
      const auto& c = cards[i];
      if (!c.count || 2 * c.count < most) continue;
      const int power = (c.power - c.count / 2) / c.count;
      int margin = -128;
      if (4 * c.paired >= c.count) {
        margin = c.margin / c.paired;
      } else if (now - fallback[i].stamp < std::chrono::milliseconds(900) &&
                 Signal::valid_snr(fallback[i].snr)) {
        margin = fallback[i].snr;
      }
      if (power > best.rssi || (power == best.rssi && margin > best.snr))
        best = {power, margin};
    }
    cards = {};
    return best;
  }

 private:
  struct Samples {
    int count = 0, paired = 0, power = 0, margin = 0;
    Clock::time_point start{};
  };
  struct Driver {
    int snr = -128;
    Clock::time_point stamp{};
  };
  std::array<Samples, 4> cards{};
  std::array<Driver, 4> fallback{};
};

struct Quality {
  Clock::time_point received{};
  uint32_t expected = 0;
  uint32_t missing = 0;
  bool wide = false;
  Clock::time_point burst_until{};
  Signal signal{};
  bool manual = false;
};

// Measure original primary stream packets (including parity) before recovery.
// Ignore retransmissions, duplicates and backwards sequence numbers.
struct LossWindow {
  uint32_t last = 0, expected = 0, missing = 0;
  bool initialized = false;
  void observe(uint32_t seq) {
    const uint32_t step = initialized ? seq - last : 1;
    if (!step || step >= 0x80000000u) return;
    initialized = true;
    last = seq;
    if (step > 65535 || expected > 1000000) {
      expected = missing = 0;
      return;
    }
    expected += step;
    missing += step - 1;
  }
};

// Only the video TX worker owns the cache. RX replaces a single feedback
// snapshot and never injects a repair from the radio receive callback.
class Sender {
 public:
  void feedback(const Feedback& message, Clock::time_point now,
                std::optional<uint64_t> radio_id = {}) {
    std::lock_guard<std::mutex> lock(mutex);
    if (empty_mask(message) && !new_observation(radio_id)) return;
    active_until = now + kLease;
    // RC3 sends ordinary empty heartbeats in manual mode. Allow those
    // to release an expired legacy link, but never infer opt-out from silence.
    const auto word = message.header.stream_packet_idx;
    const bool legacy_release = !modern && word == 0 &&
        quality.received != Clock::time_point{} && now - quality.received >= kLease;
    if (empty_mask(message) && (word == kManual || legacy_release)) {
      quality = {};
      quality.manual = true;
      return;
    }
    accept_feedback(message, now);
  }

  void report(const Report& report, Clock::time_point now,
              std::optional<uint64_t> radio_id = {}) {
    std::lock_guard<std::mutex> lock(mutex);
    if (!new_observation(radio_id)) return;
    active_until = now + kLease;
    if (empty_mask(report.feedback) &&
        (report.feedback.header.stream_packet_idx >> 16) == 0x534c)
      modern = true;
    quality.manual = false;
    quality.signal = Signal::decode(report.feedback);
    quality.received = now;
    quality.expected = report.expected;
    quality.missing = report.missing;
    quality.wide = report.feedback.header.packet_flags == 1;
    accept_feedback(report.feedback, now);
  }

  Quality latest_quality() {
    std::lock_guard<std::mutex> lock(mutex);
    return quality;
  }

  void reset() {
    std::lock_guard<std::mutex> lock(mutex);
    quality = {};
    latest_radio_id.reset();
    modern = false;
    last_request = {};
    active_until = {};
    pending.reset();
  }

  bool begin(Clock::time_point now) {
    packets.clear();
    std::lock_guard<std::mutex> lock(mutex);
    pending.reset();
    expires = now < active_until ? now + kDeadline : Clock::time_point{};
    return now < expires;
  }

  void remember(const std::vector<uint8_t>& packet, bool encrypt,
                bool external, uint64_t generation) {
    if (packets.size() < MAX_N_P_FRAGMENTS_PER_BLOCK)
      packets.push_back({packet, encrypt, external, generation});
  }

  bool live(Clock::time_point now) const {
    return now < expires && !packets.empty();
  }

  struct Packet {
    std::vector<uint8_t> bytes;
    bool encrypt;
    bool external;
    uint64_t generation;
  };

  template <typename TrySend>
  void repair(Clock::time_point now, TrySend try_send) {
    if (!live(now)) return;
    Feedback message;
    {
      std::lock_guard<std::mutex> lock(mutex);
      if (!pending || pending->header.stream_packet_idx != last_sequence) return;
      message = *pending;
      pending.reset();
    }
    // Consume this window even if the device is busy or feedback is duplicated.
    const auto deadline = expires;
    expires = {};
    unsigned sent = 0;
    for (unsigned index = 0; index < packets.size(); ++index) {
      if (!message.wants(index)) continue;
      auto& packet = packets[index];
      packet.bytes[0] = WB_PACKET_FLAG_RETRANSMITTED;
      if (!try_send(packet, deadline) || ++sent == kBudget) break;
    }
  }

  uint32_t last_sequence = 0;

 private:
  // Diversity receivers can deliver copies of one radio observation.
  // Do not renew its timestamp or undo a newer mode change. UART has
  // no radio sequence number. Real standalone NACKs bypass this filter.
  bool new_observation(std::optional<uint64_t> id) {
    if (!id) return true;
    if (latest_radio_id && *id <= *latest_radio_id) return false;
    latest_radio_id = id;
    return true;
  }
  std::optional<uint64_t> latest_radio_id;
  bool modern = false;

  // Called under mutex. Ignore empty keepalives and duplicate requests.
  // Two distinct NACKs close together indicate that parity was exhausted,
  // even when a short burst is diluted by hundreds of clean packets.
  void accept_feedback(const Feedback& message, Clock::time_point now) {
    for (auto mask : message.missing) {
      if (!mask) continue;
      const auto sequence = message.header.stream_packet_idx;
      if (last_request != Clock::time_point{} &&
          now - last_request < std::chrono::milliseconds(750)) {
        if (sequence == last_requested_sequence) {
          pending = message;
          return;
        }
        quality.burst_until = now + std::chrono::seconds(3);
      }
      last_requested_sequence = sequence;
      last_request = now;
      pending = message;
      return;
    }
  }

  Clock::time_point last_request{};
  uint32_t last_requested_sequence = 0;
  std::mutex mutex;
  Quality quality;
  std::optional<Feedback> pending;
  Clock::time_point active_until{};
  Clock::time_point expires{};
  std::vector<Packet> packets;
};
}  // namespace video_repair
