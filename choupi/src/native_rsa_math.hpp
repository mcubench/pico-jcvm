#pragma once

#include "native_crypto_exception.hpp"
#include "native_selftest_state.hpp"
#include "sensitive_buffer.hpp"

#include "mbedtls/bignum.h"
#include "mbedtls/platform_util.h"

#include <array>
#include <cstddef>
#include <cstdint>
#include <type_traits>
#include <vector>

namespace jcvm {

// RSA name kept for existing callers; a class (not an alias) so C++17 class
// template argument deduction still works.
template <typename Buffer>
class RsaSensitiveBufferGuard : public SensitiveBufferGuard<Buffer> {
 public:
  using SensitiveBufferGuard<Buffer>::SensitiveBufferGuard;
};
template <typename Buffer>
RsaSensitiveBufferGuard(Buffer &) -> RsaSensitiveBufferGuard<Buffer>;

#ifdef CHOUPI_RSA_CRT_FAULT_INJECTION
// Test hook only: flips bit 0 of the value at the chosen stage
// (1 = m1, 2 = m2, 3 = recombined result).
inline int rsaCrtFaultStage = 0;
inline void rsaCrtInjectFault(int stage, mbedtls_mpi *value) {
  if (rsaCrtFaultStage == stage)
    mbedtls_mpi_set_bit(value, 0, !mbedtls_mpi_get_bit(value, 0));
}
#define RSA_CRT_FAULT(stage, value) rsaCrtInjectFault(stage, value)
// Test hook only: limb count of each CRT exponent and whether it was raw.
struct RsaCrtExponentUse { size_t limbs; bool raw; };
inline std::vector<RsaCrtExponentUse> rsaCrtExponentUses;
#define RSA_CRT_EXPONENT(exponent, raw)                                     \
  rsaCrtExponentUses.push_back({(exponent)->MBEDTLS_PRIVATE(n),             \
                                mbedtls_mpi_cmp_mpi(exponent, raw) == 0})
#else
#define RSA_CRT_FAULT(stage, value) ((void)0)
#define RSA_CRT_EXPONENT(exponent, raw) ((void)0)
#endif

inline std::vector<unsigned char> rsaCrtModulus(
    const std::vector<unsigned char> &pBytes,
    const std::vector<unsigned char> &qBytes, size_t width) {
  mbedtls_mpi p, q, n;
  mbedtls_mpi_init(&p);
  mbedtls_mpi_init(&q);
  mbedtls_mpi_init(&n);
  int result = pBytes.empty() || qBytes.empty()
      ? -1
      : mbedtls_mpi_read_binary(&p, pBytes.data(), pBytes.size());
  if (result == 0)
    result = mbedtls_mpi_read_binary(&q, qBytes.data(), qBytes.size());
  if (result == 0) result = mbedtls_mpi_mul_mpi(&n, &p, &q);
  std::vector<unsigned char> modulus(width);
  const int writeResult = result == 0
      ? mbedtls_mpi_write_binary(&n, modulus.data(), modulus.size())
      : result;
  mbedtls_mpi_free(&n);
  mbedtls_mpi_free(&q);
  mbedtls_mpi_free(&p);
  if (writeResult != 0)
    throwCryptoException(CryptoExceptionReason::IllegalUse);
  return modulus;
}

inline std::vector<unsigned char> rsaCrtModExp(
    const std::vector<unsigned char> &modulusBytes,
    const std::array<std::vector<unsigned char>, 5> &components,
    const std::vector<unsigned char> &inputBytes) {
  // Java Card's PQ parameter is q^-1 mod p, as required by the PKCS#1 CRT
  // recombination formula m = m2 + q * (((m1 - m2) * qInv) mod p).
  constexpr size_t kExponentBlindingBytes = 28;
  mbedtls_mpi n, p, q, dp, dq, qInv, input, product, m1, m2, h, result;
  mbedtls_mpi pMinusOne, qMinusOne, blind, blindedDp, blindedDq;
  mbedtls_mpi check1, check2;
  mbedtls_mpi_init(&n);
  mbedtls_mpi_init(&p);
  mbedtls_mpi_init(&q);
  mbedtls_mpi_init(&dp);
  mbedtls_mpi_init(&dq);
  mbedtls_mpi_init(&qInv);
  mbedtls_mpi_init(&input);
  mbedtls_mpi_init(&product);
  mbedtls_mpi_init(&m1);
  mbedtls_mpi_init(&m2);
  mbedtls_mpi_init(&h);
  mbedtls_mpi_init(&result);
  mbedtls_mpi_init(&pMinusOne);
  mbedtls_mpi_init(&qMinusOne);
  mbedtls_mpi_init(&blind);
  mbedtls_mpi_init(&blindedDp);
  mbedtls_mpi_init(&blindedDq);
  mbedtls_mpi_init(&check1);
  mbedtls_mpi_init(&check2);

  int rc = modulusBytes.empty() || inputBytes.empty() ? -1 : 0;
  mbedtls_mpi *destinations[] = {&p, &q, &dp, &dq, &qInv};
  for (size_t i = 0; rc == 0 && i < components.size(); ++i) {
    if (components[i].empty()) {
      rc = -1;
      break;
    }
    rc = mbedtls_mpi_read_binary(destinations[i], components[i].data(),
                                 components[i].size());
  }
  if (rc == 0) {
    rc |= mbedtls_mpi_read_binary(&n, modulusBytes.data(), modulusBytes.size());
    rc |= mbedtls_mpi_read_binary(&input, inputBytes.data(), inputBytes.size());
  }
  if (rc == 0 && (mbedtls_mpi_cmp_int(&p, 1) <= 0 ||
                  mbedtls_mpi_cmp_int(&q, 1) <= 0 ||
                  mbedtls_mpi_cmp_mpi(&input, &n) >= 0))
    rc = -1;
  if (rc == 0) rc |= mbedtls_mpi_mul_mpi(&product, &p, &q);
  if (rc == 0 && mbedtls_mpi_cmp_mpi(&product, &n) != 0) rc = -1;
  // Blind each CRT exponent with an independent r*(p-1) or r*(q-1). This
  // works for Java Card CRT keys, which do not expose the public exponent
  // required for conventional input blinding. N's width is public; adding the
  // blinding width covers even unbalanced valid CRT factors, so re-importing
  // at that width keeps the loop length independent of all private values.
  std::vector<unsigned char> exponentBytes(modulusBytes.size() +
                                           kExponentBlindingBytes);
  auto blindExponent = [&](mbedtls_mpi &out, const mbedtls_mpi &d,
                           const mbedtls_mpi &order) {
    int status = mbedtls_mpi_fill_random(&blind, kExponentBlindingBytes,
                                         selftest::randomBytes, nullptr);
    if (status == 0 && mbedtls_mpi_cmp_int(&blind, 0) == 0)
      status = mbedtls_mpi_lset(&blind, 1);
    if (status == 0) status = mbedtls_mpi_mul_mpi(&out, &order, &blind);
    if (status == 0) status = mbedtls_mpi_add_mpi(&out, &out, &d);
    if (status == 0)
      status = mbedtls_mpi_write_binary(&out, exponentBytes.data(),
                                        exponentBytes.size());
    if (status == 0)
      status = mbedtls_mpi_read_binary(&out, exponentBytes.data(),
                                       exponentBytes.size());
    return status;
  };
  if (rc == 0) rc |= mbedtls_mpi_sub_int(&pMinusOne, &p, 1);
  if (rc == 0) rc |= mbedtls_mpi_sub_int(&qMinusOne, &q, 1);
  if (rc == 0) rc |= blindExponent(blindedDp, dp, pMinusOne);
  if (rc == 0) rc |= blindExponent(blindedDq, dq, qMinusOne);
  RSA_CRT_EXPONENT(&blindedDp, &dp);
  if (rc == 0)
    rc |= mbedtls_mpi_exp_mod(&m1, &input, &blindedDp, &p, nullptr);
  RSA_CRT_FAULT(1, &m1);
  RSA_CRT_EXPONENT(&blindedDq, &dq);
  if (rc == 0)
    rc |= mbedtls_mpi_exp_mod(&m2, &input, &blindedDq, &q, nullptr);
  RSA_CRT_FAULT(2, &m2);
  if (rc == 0) rc |= mbedtls_mpi_sub_mpi(&h, &m1, &m2);
  if (rc == 0) rc |= mbedtls_mpi_mod_mpi(&h, &h, &p);
  if (rc == 0) rc |= mbedtls_mpi_mul_mpi(&h, &h, &qInv);
  if (rc == 0) rc |= mbedtls_mpi_mod_mpi(&h, &h, &p);
  if (rc == 0) rc |= mbedtls_mpi_mul_mpi(&h, &h, &q);
  if (rc == 0) rc |= mbedtls_mpi_add_mpi(&result, &m2, &h);
  RSA_CRT_FAULT(3, &result);
  // Fail closed on a fault (Bellcore): the key exposes no public exponent, so
  // recompute both halves with freshly blinded exponents (a different bit
  // pattern from m1/m2, never the raw dp/dq, DR-09-RSA-CRT) and require
  // result mod p/q to match.
  if (rc == 0) rc |= blindExponent(blindedDp, dp, pMinusOne);
  if (rc == 0) rc |= blindExponent(blindedDq, dq, qMinusOne);
  RSA_CRT_EXPONENT(&blindedDp, &dp);
  if (rc == 0)
    rc |= mbedtls_mpi_exp_mod(&check1, &input, &blindedDp, &p, nullptr);
  RSA_CRT_EXPONENT(&blindedDq, &dq);
  if (rc == 0)
    rc |= mbedtls_mpi_exp_mod(&check2, &input, &blindedDq, &q, nullptr);
  mbedtls_platform_zeroize(exponentBytes.data(), exponentBytes.size());
  if (rc == 0 && (mbedtls_mpi_cmp_mpi(&check1, &m1) != 0 ||
                  mbedtls_mpi_cmp_mpi(&check2, &m2) != 0))
    rc = -1;
  if (rc == 0) rc |= mbedtls_mpi_mod_mpi(&check1, &result, &p);
  if (rc == 0) rc |= mbedtls_mpi_mod_mpi(&check2, &result, &q);
  if (rc == 0 && (mbedtls_mpi_cmp_mpi(&check1, &m1) != 0 ||
                  mbedtls_mpi_cmp_mpi(&check2, &m2) != 0))
    rc = -1;

  std::vector<unsigned char> output(modulusBytes.size());
  const int writeResult = rc == 0
      ? mbedtls_mpi_write_binary(&result, output.data(), output.size())
      : rc;
  mbedtls_mpi_free(&check2);
  mbedtls_mpi_free(&check1);
  mbedtls_mpi_free(&result);
  mbedtls_mpi_free(&blindedDq);
  mbedtls_mpi_free(&blindedDp);
  mbedtls_mpi_free(&blind);
  mbedtls_mpi_free(&qMinusOne);
  mbedtls_mpi_free(&pMinusOne);
  mbedtls_mpi_free(&h);
  mbedtls_mpi_free(&m2);
  mbedtls_mpi_free(&m1);
  mbedtls_mpi_free(&product);
  mbedtls_mpi_free(&input);
  mbedtls_mpi_free(&qInv);
  mbedtls_mpi_free(&dq);
  mbedtls_mpi_free(&dp);
  mbedtls_mpi_free(&q);
  mbedtls_mpi_free(&p);
  mbedtls_mpi_free(&n);
  if (writeResult != 0)
    throwCryptoException(CryptoExceptionReason::IllegalUse);
  return output;
}

} // namespace jcvm
