#include "vpcd_protocol.hpp"

#include <array>
#include <csignal>
#include <pthread.h>
#include <chrono>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>
#include <vector>

namespace {
unsigned int checks = 0;

void check(const bool condition, const char *name) {
  ++checks;
  if (!condition) {
    std::fprintf(stderr, "TEST:FAIL %s\n", name);
    std::exit(EXIT_FAILURE);
  }
}
} // namespace

int main() {
  const std::array<uint8_t, 5> apdu{0x00, 0xa4, 0x04, 0x00, 0x00};
  std::vector<uint8_t> frame;
  check(choupi::vpcd::encode_frame(apdu.data(), apdu.size(), frame),
        "encode APDU frame");
  check(frame.size() == apdu.size() + 2 && frame[0] == 0 &&
            frame[1] == apdu.size(),
        "network-order length prefix");

  std::vector<uint8_t> message;
  check(choupi::vpcd::decode_frame(frame.data(), frame.size(), message) ==
            choupi::vpcd::ReadResult::Message,
        "decode APDU frame");
  check(message.size() == apdu.size() && message[1] == 0xa4 &&
            message[4] == 0x00,
        "APDU payload round trip");

  const uint8_t control = 0x04;
  check(choupi::vpcd::encode_frame(&control, 1, frame),
        "encode control frame");
  check(frame.size() == 3 && frame[0] == 0 && frame[1] == 1 &&
            frame[2] == control,
        "control frame encoding");
  check(choupi::vpcd::decode_frame(frame.data(), frame.size(), message) ==
            choupi::vpcd::ReadResult::Message &&
            message.size() == 1 && message[0] == control,
        "control frame round trip");

  const uint8_t empty_header[] = {0x00, 0x00};
  check(choupi::vpcd::decode_frame(empty_header, sizeof(empty_header), message) ==
            choupi::vpcd::ReadResult::InvalidFrame && message.empty(),
        "reject empty frame");
  const uint8_t short_header[] = {0x00};
  check(choupi::vpcd::decode_frame(short_header, sizeof(short_header), message) ==
            choupi::vpcd::ReadResult::IoError,
        "reject truncated header");
  const uint8_t truncated_payload[] = {0x00, 0x03, 0xaa};
  check(choupi::vpcd::decode_frame(truncated_payload,
                                  sizeof(truncated_payload), message) ==
            choupi::vpcd::ReadResult::IoError && message.empty(),
        "reject truncated payload");
  const uint8_t extra_payload[] = {0x00, 0x01, 0xaa, 0xbb};
  check(choupi::vpcd::decode_frame(extra_payload, sizeof(extra_payload),
                                  message) ==
            choupi::vpcd::ReadResult::IoError,
        "reject trailing payload bytes");
  check(!choupi::vpcd::encode_frame(nullptr, 1, frame),
        "reject null payload");
  check(!choupi::vpcd::encode_frame(&control, 0, frame),
        "reject empty outgoing frame");
  check(choupi::vpcd::decode_frame(nullptr, 0, message) ==
            choupi::vpcd::ReadResult::IoError,
        "reject null frame");

  int sockets[2]{};
  check(::socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0,
        "create socket pair for idle read");
  check(choupi::vpcd::read_message(sockets[0], message, 5) ==
            choupi::vpcd::ReadResult::Timeout && message.empty(),
        "report idle frame timeout");
  const uint8_t partial_header = 0;
  const ssize_t partial_header_sent =
      ::send(sockets[1], &partial_header, 1, 0);
  if (partial_header_sent != 1) {
    std::fprintf(stderr,
                 "TEST:DIAGNOSTIC partial header send=%zd errno=%d\n",
                 partial_header_sent, errno);
  }
  check(partial_header_sent == 1, "send partial frame header");
  check(choupi::vpcd::read_message(sockets[0], message, 5, 5) ==
            choupi::vpcd::ReadResult::IoError && message.empty(),
        "reject timeout after partial frame");
  ::close(sockets[0]);
  ::close(sockets[1]);

  // RV-20261106-13: once a frame starts, the whole frame must arrive within
  // the frame deadline, even with no idle timeout and a peer that keeps
  // sending one byte at a time.
  using Clock = std::chrono::steady_clock;
  struct sigaction interrupt_action {};
  interrupt_action.sa_handler = [](int) {};
  check(::sigaction(SIGUSR1, &interrupt_action, nullptr) == 0,
        "install SIGUSR1 without SA_RESTART");
  const pthread_t reader = ::pthread_self();
  const auto deadline_case = [&](const char *name, const uint8_t *bytes,
                                 const size_t count, const int gap_ms,
                                 const bool interrupt = false) {
    int pair[2]{};
    check(::socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0, name);
    std::thread sender([&] {
      for (size_t i = 0; i < count; ++i) {
        if (::send(pair[1], bytes + i, 1, MSG_NOSIGNAL) != 1) break;
        std::this_thread::sleep_for(std::chrono::milliseconds(gap_ms));
      }
      // Each signal makes poll() fail with EINTR; it must not restart the
      // frame deadline.
      for (int i = 0; interrupt && i < 20; ++i) {
        ::pthread_kill(reader, SIGUSR1);
        std::this_thread::sleep_for(std::chrono::milliseconds(15));
      }
    });
    const auto start = Clock::now();
    const auto result = choupi::vpcd::read_message(pair[0], message, 0, 100);
    const auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                                Clock::now() - start).count();
    std::printf("VPCD_FRAME_DEADLINE case=%s result=%u elapsed_ms=%lld\n", name,
                static_cast<unsigned>(result), static_cast<long long>(elapsed_ms));
    check(result == choupi::vpcd::ReadResult::IoError && message.empty() &&
              elapsed_ms < 400, name);
    ::shutdown(pair[0], SHUT_RDWR);
    sender.join();
    ::close(pair[0]);
    ::close(pair[1]);
  };
  const uint8_t slow_payload[] = {0, 8, 0, 0xa4, 4, 0, 2, 0x3f, 0, 0};
  deadline_case("slow-drip payload exceeds frame deadline", slow_payload,
                sizeof(slow_payload), 40);
  const uint8_t stalled_header[] = {0};
  deadline_case("stalled header exceeds frame deadline", stalled_header,
                sizeof(stalled_header), 0);
  const uint8_t stalled_payload[] = {0, 8, 0, 0xa4};
  deadline_case("stalled payload exceeds frame deadline", stalled_payload,
                sizeof(stalled_payload), 0);
  deadline_case("EINTR during stalled payload keeps frame deadline",
                stalled_payload, sizeof(stalled_payload), 0, true);

  int closing[2]{};
  check(::socketpair(AF_UNIX, SOCK_STREAM, 0, closing) == 0,
        "socket pair for mid-header close");
  check(::send(closing[1], stalled_header, 1, MSG_NOSIGNAL) == 1 &&
            ::close(closing[1]) == 0,
        "send one header byte then close");
  check(choupi::vpcd::read_message(closing[0], message) ==
            choupi::vpcd::ReadResult::IoError,
        "close after a partial header is a frame error, not a clean close");
  ::close(closing[0]);

  // A frame that completes inside the deadline is still accepted.
  int pair[2]{};
  check(::socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0, "socket pair for paced frame");
  std::thread paced([&] {
    for (const uint8_t byte : slow_payload) {
      ::send(pair[1], &byte, 1, MSG_NOSIGNAL);
      std::this_thread::sleep_for(std::chrono::milliseconds(2));
    }
  });
  check(choupi::vpcd::read_message(pair[0], message, 0, 1000) ==
                choupi::vpcd::ReadResult::Message &&
            message.size() == 8 && message[1] == 0xa4,
        "accept a paced frame inside the deadline");
  paced.join();
  ::close(pair[0]);
  ::close(pair[1]);

  std::printf("TEST:SUMMARY pass=%u fail=0\n", checks);
  return EXIT_SUCCESS;
}
