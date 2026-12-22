#ifndef PICO_JCVM_SCP03_HPP
#define PICO_JCVM_SCP03_HPP

#include <cstddef>
#include <cstdint>

#include "short_apdu.hpp"

class Scp03Session {
public:
  // Key source of a session: the ISD keyset record, or the keyset record of
  // Supplementary Security Domain slot 0..3 (gp_security_domain.hpp).
  static constexpr int8_t kIsdDomain = -1;

  void reset() noexcept;

  // Process an ISO 7816 INITIALIZE UPDATE APDU and return response data
  // (without SW1/SW2). Only the default 8-byte SCP03 challenge is supported.
  // `domain_slot` selects the key source; the ISD path is unchanged.
  bool initializeUpdate(const uint8_t *apdu, size_t apdu_length,
                        uint8_t *response, size_t response_capacity,
                        size_t &response_length,
                        int8_t domain_slot = kIsdDomain) noexcept;

  // Process EXTERNAL AUTHENTICATE, including its SCP03 C-MAC.
  bool externalAuthenticate(const uint8_t *apdu,
                            size_t apdu_length) noexcept;

  // Verify a MAC-protected command, decrypt it under C-DECRYPTION, and return
  // the plaintext command data (APDU body or a session buffer) and length.
  bool verifyCommand(const uint8_t *apdu, size_t apdu_length,
                     size_t &data_length) noexcept {
    const uint8_t *data = nullptr;
    return verifyCommand(apdu, apdu_length, data, data_length);
  }
  bool verifyCommand(const uint8_t *apdu, size_t apdu_length,
                     const uint8_t *&data, size_t &data_length) noexcept;

  // Apply R-MAC / R-ENC to the response (data || SW) of the command that
  // verifyCommand last accepted; does nothing for any other response.
  // Error status words lose their data, as SCP03 sends them unprotected.
  void wrapResponse(uint8_t *response, size_t &response_length,
                    size_t response_capacity) noexcept;

  // Largest plaintext response data that still fits `limit` bytes once the
  // session's R-ENC padding and R-MAC are added.
  size_t responseDataLimit(size_t limit) const noexcept;

  // GlobalPlatform PUT KEY (INS D8) replacing the single SCP03 keyset with
  // three AES-128 keys wrapped under the current DEK. Returns the status word
  // and writes KVN || 3 KCVs to the response on success.
  uint16_t putKey(uint8_t p1, uint8_t p2, const uint8_t *data,
                  size_t data_length, uint8_t *response,
                  size_t response_capacity, size_t &response_length) noexcept;

  // GP-02 (user decision 2026-11-30): every key loading (PUT KEY of an SCP03
  // keyset or of a DAP verification key) needs an open session with
  // C-DECRYPTION. 9000 when allowed, otherwise 6982.
  uint16_t keyLoadingStatus() const noexcept {
    return active_ && (security_level_ & 0x02) != 0 ? 0x9000 : 0x6982;
  }

  // Apply R-MAC / R-ENC now, before the response is segmented into 61xx
  // pieces (GET RESPONSE then returns the protected bytes unchanged). No-op
  // without R-MAC or without a pending command; wrapResponse() afterwards
  // does nothing for this command.
  // Returns true when the response is now protected.
  bool wrapResponseBeforeSegmenting(uint8_t *response, size_t &response_length,
                                    size_t response_capacity) noexcept {
    if (!active_ || (security_level_ & 0x10) == 0 || !wrap_pending_) {
      return false;
    }
    wrapResponse(response, response_length, response_capacity);
    return true;
  }

  // Key version of the stored keyset; 0 means the default test keys.
  static uint8_t keyVersion(int8_t domain_slot = kIsdDomain) noexcept;

  int8_t domainSlot() const noexcept { return domain_slot_; }

  // Changes with every successful EXTERNAL AUTHENTICATE. Card-manager work
  // that spans commands (INSTALL [for load] then LOAD) is bound to the
  // session that started it (v0.4.1 review I-05).
  uint32_t sessionSerial() const noexcept { return session_serial_; }

  // The pending response chain already carries this command's protection.
  void discardPendingWrap() noexcept { wrap_pending_ = false; }

  bool active() const noexcept { return active_; }

  // GP-03 (user decision 2026-11-30): after kAuthenticationFailureLimit
  // consecutive failed EXTERNAL AUTHENTICATEs (persistent counter), card
  // management is locked for good; only an empty-card reflash recovers it.
  // True if the last initializeUpdate() or externalAuthenticate() was refused
  // by that lock
  // (answer 6983 instead of 6982).
  bool lastAuthenticationBlocked() const noexcept { return auth_blocked_; }

private:
  bool initialized_ = false;
  bool active_ = false;
  uint8_t host_challenge_[8]{};
  uint8_t card_challenge_[8]{};
  bool wrap_pending_ = false;
  uint8_t security_level_ = 0;
  uint8_t session_enc_key_[16]{};
  uint8_t session_mac_key_[16]{};
  uint8_t session_rmac_key_[16]{};
  uint8_t chaining_value_[16]{};
  uint8_t encryption_counter_[16]{};
  // Decrypted command data: a whole extended command body (F-02, v0.4.1
  // review). The ciphertext is at most kMaxExtendedApduData - 8 MAC bytes.
  uint8_t command_data_[pico_jcvm::kMaxExtendedApduData]{};
  bool auth_blocked_ = false;
  int8_t domain_slot_ = kIsdDomain;
  uint32_t session_serial_ = 0;

  bool loadDomainKeyset(uint8_t keyset[49]) const noexcept;
  uint16_t domainAuthFailures() const noexcept;
  bool storeDomainAuthFailures(uint16_t count) const noexcept;

  bool verifyAndAdvance(uint8_t cla, uint8_t ins, uint8_t p1, uint8_t p2,
                        const uint8_t *data, size_t data_length,
                        const uint8_t *received_mac,
                        bool extended) noexcept;
};

#endif
