#pragma once

#include "jc_types/jc_array.hpp"
#include "jc_types/jc_instance.hpp"
#include "jc_types/jref_t.hpp"

#include <cstdint>
#include <memory>

namespace jcvm {

enum class PqcFamily : uint8_t { MLKEM, MLDSA, FNDSA };

// One ML-KEM, ML-DSA or FN-DSA parameter set (sizes in bytes). FN-DSA is a
// CHOUPI extension (SPEC INV-07) with proprietary NamedParameterSpec names.
struct PqcParameterSet {
  jshort_t name;      // NamedParameterSpec constant
  PqcFamily family;
  int number;         // 512/768/1024, 44/65/87 or 512/1024 (FN-DSA)
  uint16_t pub;       // ek / pk
  uint16_t priv;      // dk / sk (expanded; FN-DSA library form with hvk)
  uint16_t seed;      // d||z (64) / xi (32) / FN-DSA keygen seed (never stored)
  uint16_t extra;     // ciphertext (ML-KEM) or signature (ML-DSA, FN-DSA)
  bool enabled;       // selected by the build profile
  bool isKem() const { return family == PqcFamily::MLKEM; }
};

// nullptr for names other than the ML-KEM / ML-DSA / FN-DSA parameter sets.
const PqcParameterSet *pqcParameterSet(jshort_t name);

// KeyPair(PublicKey, PrivateKey).genKeyPair() and PQCKeyFactory share this.
void pqcGenerateKeyPair(jref_t publicKey, jref_t privateKey);
// KeyPair(PublicKey, PrivateKey): false unless both are PQC keys; throws
// CryptoException.ILLEGAL_VALUE for PQC keys that do not form a pair.
bool pqcCheckKeyPair(jref_t publicKey, jref_t privateKey);

// ML-DSA and FN-DSA inside javacard.security.Signature (cipher algorithms
// SIG_CIPHER_ML_DSA* = 21..24 and the CHOUPI SIG_CIPHER_FN_DSA* = 0x70..0x71,
// digest ALG_NULL, padding PAD_NULL). The cipher byte selects the family.
constexpr uint8_t kSigCipherMlDsa = 21;
constexpr uint8_t kSigCipherMlDsaExternalMu = 22;
constexpr uint8_t kSigCipherMlDsaExpandSeed = 23;
constexpr uint8_t kSigCipherMlDsaExternalMuExpandSeed = 24;
constexpr uint8_t kSigCipherFnDsa = 0x70;
constexpr uint8_t kSigCipherFnDsaExternalMu = 0x71;
inline bool isFnDsaCipher(uint8_t cipher) {
  return cipher == kSigCipherFnDsa || cipher == kSigCipherFnDsaExternalMu;
}
inline bool isPqcDsaCipher(uint8_t cipher) {
  return (cipher >= kSigCipherMlDsa &&
          cipher <= kSigCipherMlDsaExternalMuExpandSeed) ||
         isFnDsaCipher(cipher);
}
// ctx == nullptr: init(Key, byte) (empty context).
void pqcDsaSignatureInit(JC_Instance &signature, jref_t key, uint8_t mode,
                         const std::shared_ptr<JC_Array> &ctx,
                         jshort_t ctxOffset, jshort_t ctxLength);
void pqcDsaSignatureUpdate(JC_Instance &signature,
                           const std::shared_ptr<JC_Array> &input,
                           jshort_t offset, jshort_t length);
jshort_t pqcDsaSignatureLength(JC_Instance &signature);
jshort_t pqcDsaSignatureSign(JC_Instance &signature,
                             const std::shared_ptr<JC_Array> &input,
                             jshort_t offset, jshort_t length,
                             const std::shared_ptr<JC_Array> &output,
                             jshort_t outputOffset);
jbool_t pqcDsaSignatureVerify(JC_Instance &signature,
                              const std::shared_ptr<JC_Array> &input,
                              jshort_t offset, jshort_t length,
                              const std::shared_ptr<JC_Array> &sig,
                              jshort_t sigOffset, jshort_t sigLength);

} // namespace jcvm
