# JCAlgTest extended jCardSim support reference

Generated on 2026-12-02 with the pinned client `jcalgtest.client.1.8.6-20261201-1155`
(SHA-256 `5563f25c6f788620e39a5037ed8566d509d14b5c53bb9eff7f12d49306def8f2`).
The client runs its bundled applet in jCardSim. The CSV reports client version
`1.8.6` and applet version `1.8.6_jc305`.

```sh
./tools/run-jcalgtest --client-jar "$(./tools/fixture-path jcalgtest.client.1.8.6-20261201-1155)" \
  --simulator -op ALG_SUPPORT_EXTENDED -fresh -cardname jcardsim_ref_regen
```

The manifest pins the original CSV bytes. A new run can have different
timestamps and timings. All 8,607 shared row identities and statuses match the
[previous reference](../1.8.5/README.md). The 19 additional PQC rows report `no`.

For baseline card reports, pass `--applet-version-pair 1.8.6_jc305 1.8.5_jc305`
to the comparator. This reference supplies simulator comparison data for
INV-08. Physical acceptance uses the unchanged baseline CAP and pinned client
under INV-26 and INV-27.
