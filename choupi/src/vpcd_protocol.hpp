#ifndef CHOUPI_VPCD_PROTOCOL_HPP
#define CHOUPI_VPCD_PROTOCOL_HPP

#ifdef PC_VERSION

#include <cstddef>
#include <cstdint>
#include <vector>

namespace choupi::vpcd {

enum class ReadResult { Message, Closed, Timeout, InvalidFrame, IoError };

// Total time allowed for one frame once its first byte has arrived.
constexpr int kFrameDeadlineMs = 2000;

// timeout_ms bounds the wait for a frame's first byte (0: wait forever);
// frame_deadline_ms bounds the rest of the frame (RV-20261106-13).
ReadResult read_message(int socket_fd, std::vector<uint8_t> &message,
                        int timeout_ms = 0,
                        int frame_deadline_ms = kFrameDeadlineMs);
bool write_message(int socket_fd, const uint8_t *message, uint16_t length);
ReadResult decode_frame(const uint8_t *frame, size_t frame_length,
                        std::vector<uint8_t> &message);
bool encode_frame(const uint8_t *message, uint16_t length,
                  std::vector<uint8_t> &frame);

} // namespace choupi::vpcd

#endif // PC_VERSION

#endif // CHOUPI_VPCD_PROTOCOL_HPP
