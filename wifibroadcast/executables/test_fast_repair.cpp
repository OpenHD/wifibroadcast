// Linux dummy-link test. Drop selected video packets before the Unix socket.
#include <sys/socket.h>

#include <atomic>
#include <iostream>

#include "../src/WBStreamRx.h"
#include "../src/WBStreamTx.h"

using namespace std::chrono_literals;
static std::atomic<int> drops{0}, sent{0};
static std::atomic<int> reverse_packets{0}, reverse_drops{0}, wrong_rate{0};
extern "C" ssize_t __real_sendto(int, const void*, size_t, int, const sockaddr*,
                                 socklen_t);
extern "C" ssize_t __wrap_sendto(int fd, const void* data, size_t n, int flags,
                                 const sockaddr* addr, socklen_t len) {
  // Radiotap, 802.11 header, feedback and authentication tag.
  constexpr auto overhead = RadiotapHeaderTx::SIZE_BYTES + 24 + 16;
  if (n == overhead + sizeof(video_repair::Feedback) ||
      n == overhead + sizeof(video_repair::Report)) {
    ++reverse_packets;
    RadiotapHeaderWithTxFlagsAndMCS header{};
    memcpy(&header, data, sizeof(header));
    if (header.mcs.modulationIndex != 0) ++wrong_rate;
    if (reverse_drops > 0) {
      --reverse_drops;
      return n;
    }
  }
  if (n > 1000) {
    ++sent;
    if (drops > 0) {
      --drops;
      return n;
    }
  }
  return __real_sendto(fd, data, n, flags, addr, len);
}

static void check(bool ok, const char* message) {
  if (!ok) {
    std::cerr << "FAIL " << message << std::endl;
    std::exit(1);
  }
}

int main() {
  using namespace video_repair;
  RadiotapHeaderTx::UserSelectableParams uplink{};
  uplink.bandwidth = 40;
  uplink.mcs_index = 5;
  RadiotapHeaderTx original(uplink);
  auto feedback = original.for_feedback();
  RadiotapHeaderWithTxFlagsAndMCS src{}, dst{};
  memcpy(&src, original.getData(), sizeof(src));
  memcpy(&dst, feedback.getData(), sizeof(dst));
  check(src.mcs.modulationIndex == 5 && dst.mcs.modulationIndex == 0 &&
            dst.mcs.flags == src.mcs.flags, "feedback only uses MCS 0");
  LossWindow window;
  window.observe(0xfffffffeu);
  window.observe(1);
  window.observe(0);
  window.observe(1);
  check(window.expected == 4 && window.missing == 2, "sequence wrap and duplicates");
  Sender sender;
  Feedback nack;
  nack.request(0);
  nack.request(1);
  nack.request(127);
  auto start = Clock::now();
  BitrateCalculator bitrate;
  PacketsPerSecondCalculator rate;
  bitrate.get_last_or_recalculate(100000, 0ms);
  rate.get_last_or_recalculate(250, 0ms);
  std::this_thread::sleep_for(2ms);
  check(bitrate.get_last_or_recalculate(0, 0ms) == 0 &&
            rate.get_last_or_recalculate(0, 0ms) == 0,
        "receiver reset must not inflate rates");
  Sender burst;
  burst.feedback(nack, start);
  burst.feedback(nack, start + 1ms);
  check(burst.latest_quality().burst_until == Clock::time_point{}, "duplicate NACK");
  Report next;
  next.feedback.request(1);
  next.feedback.header.stream_packet_idx = 30;
  burst.report(next, start + 150ms);
  burst.feedback(Feedback{}, start + 200ms);
  check(burst.latest_quality().burst_until == start + 3150ms, "burst protection");
  burst.reset();
  check(burst.latest_quality().burst_until == Clock::time_point{}, "session reset");
  check(!sender.begin(start), "default off");
  sender.feedback(nack, start);
  auto prime = [&] {
    check(sender.begin(start), "lease");
    for (int i = 0; i < 128; ++i) sender.remember({0}, false, false, 0);
    sender.feedback(nack, start);
  };
  int attempts = 0;
  auto send = [&](const Sender::Packet&, Clock::time_point) {
    ++attempts;
    return true;
  };
  prime();
  sender.repair(start + kDeadline, send);
  check(!attempts, "expired");
  prime();
  sender.begin(start + 1ms);
  sender.repair(start + 2ms, send);
  check(!attempts, "new block supersedes old request");
  prime();
  sender.repair(start + 1ms, send);
  sender.feedback(nack, start + 2ms);
  sender.repair(start + 3ms, send);
  check(attempts == 2, "budget and duplicates");
  prime();
  sender.repair(start + 1ms, [&](const Sender::Packet&, Clock::time_point) {
    ++attempts;
    return false;  // Busy radio or new frame arrived during dispatch.
  });
  sender.repair(start + 2ms, send);
  check(attempts == 3, "busy radio skips remaining repairs");
  check(!sender.begin(start + 2s), "return link timeout");

  auto rt = std::make_shared<RadiotapHeaderTxHolder>();
  WBTxRx::Options options{};
  options.secure_keypair = wb::generate_keypair_random();
  options.require_root = false;
  options.tx_without_pcap = true;
  auto radio = [&](bool air) {
    options.use_gnd_identifier = !air;
    return std::make_shared<WBTxRx>(
        std::vector<wifibroadcast::WifiCard>{
            wifibroadcast::create_card_emulate(air)},
        options, rt);
  };
  auto air = radio(true), ground = radio(false);
  WBStreamTx::Options txo{};
  txo.radio_port = 5;
  txo.default_packet_type = WB_PACKET_TYPE_VIDEO;
  txo.enable_fec = txo.allow_video_repair = true;
  WBStreamTx tx(air, txo, rt);
  WBStreamRx::Options rxo{};
  rxo.radio_port = 5;
  rxo.enable_fec = true;
  rxo.repair_header = std::make_shared<RadiotapHeaderTxHolder>();
  rxo.repair_header->thread_safe_set(uplink);
  rxo.can_receive_40mhz = [] { return true; };
  std::atomic<int> uart_requests{0};
  rxo.send_uart_feedback = [&](const Report& report) {
    ++uart_requests;
    tx.on_uart_feedback(report);
    return true;
  };
  WBStreamRx rx(ground, rxo);
  std::atomic<int> received{0};
  rx.set_callback([&](const uint8_t* data, size_t n) {
    check(n == 1250 && *data == 42, "payload");
    ++received;
  });
  air->start_receiving();
  ground->start_receiving();
  auto frame = [&](int count, int overhead) {
    check(tx.try_enqueue_block(
              std::vector<std::shared_ptr<std::vector<uint8_t>>>(
                  count, std::make_shared<std::vector<uint8_t>>(1250, 42)),
              32, overhead),
          "enqueue");
  };
  rx.set_auto_rate(true);
  rx.set_video_repair(true);
  for (int i = 0; i < 6; ++i) {
    frame(4, 0);
    std::this_thread::sleep_for(50ms);
  }
  auto exercise = [&](int loss, int expected, int extra) {
    int before = received, packets = sent;
    drops = loss;
    frame(4, 25);
    std::this_thread::sleep_for(30ms);
    std::cout << "drop=" << loss << " delivered=" << received - before
              << " extra=" << sent - packets - 5 << std::endl;
    check(received - before == expected && sent - packets == 5 + extra,
          "repair count");
  };
  // Lose one more packet than the six parity fragments can replace.
  const int initial = received;
  const int injected = sent;
  drops = 7;
  frame(30, 20);
  std::this_thread::sleep_for(30ms);
  check(received - initial == 30 && sent - injected == 37, "30+6 plus one repair");
  std::this_thread::sleep_for(210ms);
  frame(4, 0);
  std::this_thread::sleep_for(30ms);
  const auto quality = tx.video_quality();
  std::cout << "pre-FEC missing=" << quality.missing << " wide=" << quality.wide
            << std::endl;
  check(quality.wide && quality.missing == 7, "pre-FEC report");
  exercise(1, 4, 0);
  int prior = reverse_packets;
  exercise(2, 4, 1);
  check(reverse_packets == prior + 1, "clean uplink sends one request");
  tx.update_uplink_loss(30);
  prior = reverse_packets;
  reverse_drops = 1;
  exercise(2, 4, 1);
  check(!reverse_drops && reverse_packets == prior + 2, "lost first NACK");
  std::this_thread::sleep_for(20ms);
  prior = reverse_packets;
  exercise(2, 4, 1);
  check(reverse_packets == prior + 2 && !wrong_rate, "duplicate NACK at MCS 0");
  check(uart_requests == 0, "radio feedback by default");
  prior = reverse_packets;
  rx.set_uart_feedback(true);
  exercise(3, 4, 2);
  check(uart_requests == 1 && reverse_packets == prior, "UART only, no duplicate");
  tx.update_uplink_loss(5);
  rx.set_uart_feedback(false);
  exercise(4, 0, 0);  // One parity plus two repairs cannot recover this block.
  // Two blocks of a single frame leave no idle slot between blocks.
  const int packets = sent;
  drops = 2;
  check(tx.try_enqueue_block(
            std::vector<std::shared_ptr<std::vector<uint8_t>>>(
                8, std::make_shared<std::vector<uint8_t>>(1250, 42)),
            4, 25),
        "split frame");
  std::this_thread::sleep_for(30ms);
  check(sent - packets == 10, "new block takes priority");

  check(tx.video_quality().received != Clock::time_point{}, "air received feedback");
  // Change protection on consecutive blocks without restarting either stream.
  for (int fec : {10, 20, 30, 40, 30, 20, 10}) {
    const int parity = fec / 5;
    const int before = received;
    const int start_packets = sent;
    drops = parity;
    frame(20, fec);
    std::this_thread::sleep_for(30ms);
    check(received - before == 20 && sent - start_packets == 20 + parity,
          "live FEC change");
  }
  std::cout << "Live FEC 10/20/30/40/30/20/10 passed" << std::endl;
  for (int rate : {10, 20, 30, 40, 0}) {
    const bool enabled = rate != 0;
    const int mbps = enabled ? rate : 10;
    rx.set_video_repair(enabled);
    int before = received;
    auto epoch = Clock::now();
    for (int i = 0; i < 200; ++i) {
      frame(mbps, 20);
      std::this_thread::sleep_until(epoch + (i + 1) * 10ms);
    }
    std::cout << "repair=" << enabled << " offered Mbps=" << mbps
              << " FEC=20% received=" << received - before << "/" << 200 * mbps
              << std::endl;
    check(received - before == 200 * mbps, "fresh frames");
    if (enabled) {
      auto report = tx.video_quality();
      check(Clock::now() - report.received < kLease && report.expected > 0 &&
            report.missing == 0, "fresh clean report");
    }
  }
  air->stop_receiving();
  ground->stop_receiving();
}
