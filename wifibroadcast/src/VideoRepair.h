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

struct Quality {
  Clock::time_point received{};
  uint32_t expected = 0;
  uint32_t missing = 0;
  bool wide = false;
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
  void feedback(const Feedback& message, Clock::time_point now) {
    std::lock_guard<std::mutex> lock(mutex);
    active_until = now + kLease;
    pending = message;
  }

  void report(const Report& report, Clock::time_point now) {
    std::lock_guard<std::mutex> lock(mutex);
    active_until = now + kLease;
    quality = {now, report.expected, report.missing,
               report.feedback.header.packet_flags == 1};
    pending = report.feedback;
  }

  Quality latest_quality() {
    std::lock_guard<std::mutex> lock(mutex);
    return quality;
  }

  void reset() {
    std::lock_guard<std::mutex> lock(mutex);
    quality = {};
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
  std::mutex mutex;
  Quality quality;
  std::optional<Feedback> pending;
  Clock::time_point active_until{};
  Clock::time_point expires{};
  std::vector<Packet> packets;
};
}  // namespace video_repair
