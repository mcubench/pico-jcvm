// Regression for finding F1: C-DECRYPTION of extended commands whose
// ciphertext exceeds 240 bytes (command_data_[240]). Reuses the stubs of
// tests/unit/scp03_keys by inclusion; its main() is renamed.
#define main scp03_keys_original_main
#include "/home/agentdev/projects/pico2-jcvm/tests/unit/scp03_keys/scp03_keys_test.cpp"
#undef main

int main() {
  int fails = 0;
  for (const size_t plain : {size_t{200}, size_t{239}, size_t{240}, size_t{500}, size_t{1000}}) {
    store.clear();
    Scp03Session s;
    const uint8_t init[] = {0x80, 0x50, 0x00, 0x00, 0x08, 1, 2, 3, 4, 5, 6, 7, 8, 0x00};
    uint8_t resp[64]; size_t rl = 0;
    if (!s.initializeUpdate(init, sizeof(init), resp, sizeof(resp), rl)) { std::puts("IU fail"); return 2; }
    uint8_t ctx[16]; std::memcpy(ctx, init + 5, 8); std::memcpy(ctx + 8, resp + 13, 8);
    uint8_t smac[16], senc[16], hc[16], mac[16];
    scp03_kdf(kStaticKey, 0x06, ctx, 128, smac);
    scp03_kdf(kStaticKey, 0x04, ctx, 128, senc);
    scp03_kdf(smac, 0x01, ctx, 64, hc);
    uint8_t ea[21] = {0x84, 0x82, 0x03, 0x00, 0x10};
    std::memcpy(ea + 5, hc, 8);
    uint8_t in[29]{}; std::memcpy(in + 16, ea, 13);
    aes_cmac(smac, in, sizeof(in), mac);
    std::memcpy(ea + 13, mac, 8);
    if (!s.externalAuthenticate(ea, sizeof(ea))) { std::puts("EA fail"); return 2; }
    // Encrypt: counter 1, ICV = AES(S-ENC, counter), ISO 9797-1 M2 padding.
    std::vector<uint8_t> body(plain);
    for (size_t i = 0; i < plain; ++i) body[i] = static_cast<uint8_t>(i * 13 + 1);
    std::vector<uint8_t> enc(body); enc.push_back(0x80);
    while (enc.size() % 16) enc.push_back(0);
    uint8_t counter[16]{}; counter[15] = 1; uint8_t icv[16];
    aes_block(senc, MBEDTLS_AES_ENCRYPT, counter, icv);
    aes_cbc(senc, MBEDTLS_AES_ENCRYPT, icv, enc.data(), enc.size());
    const size_t lc = enc.size() + 8;
    std::vector<uint8_t> cmd = {0x84, 0xE2, 0x00, 0x00, 0x00,
                                static_cast<uint8_t>(lc >> 8), static_cast<uint8_t>(lc)};
    cmd.insert(cmd.end(), enc.begin(), enc.end());
    std::vector<uint8_t> min(mac, mac + 16); min.insert(min.end(), cmd.begin(), cmd.end());
    uint8_t cmac_out[16];
    aes_cmac(smac, min.data(), min.size(), cmac_out);
    cmd.insert(cmd.end(), cmac_out, cmac_out + 8);
    const uint8_t *data = nullptr; size_t length = 0;
    const bool ok = s.verifyCommand(cmd.data(), cmd.size(), data, length) &&
                    length == plain && std::memcmp(data, body.data(), plain) == 0;
    std::printf("TEST:%s extended C-DECRYPTION plaintext=%zu ciphertext=%zu active_after=%d\n",
                ok ? "PASS" : "FAIL", plain, enc.size(), s.active() ? 1 : 0);
    fails += !ok;
  }
  std::printf("TEST:SUMMARY fail=%d\n", fails);
  return fails ? 1 : 0;
}
