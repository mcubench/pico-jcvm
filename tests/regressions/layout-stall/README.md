# LAYOUT-STALL reproduction

TODO item LAYOUT-STALL: an ARM image hangs on one APDU during
`tools/test-symm-crypto-pcsc`, depending on the code layout rather than on
the changed methods. Found while re-converting the five `OneShot.open`
statics (Step-Id `20261220-1740-inv03-oneshot-open` in
[progress.md](../../../progress.md)).

Both patches apply to commit `63824bf8` (pre-monorepo layout: `choupi/os`,
`choupi/javacard-sdk/rommask` and `choupi/javacard-sdk/javacard-api` are
submodules; check them out at the commits `git ls-tree 63824bf8` names).

| Patch | Change | Result on F42D (normal max_crypto) |
| --- | --- | --- |
| `stall-open-natives.patch` | five `OneShot.open` natives | stalls after 2,019 to 2,027 passes |
| `pass-open-plus-unrelated.patch` | the same plus five unrelated natives | 2,208/2,208 |

Steps:

1. `git worktree add --detach <dir> 63824bf8`, provide the three submodules
   at their pinned commits, the toolchain and the SDK submodules.
2. `git apply` one patch.
3. `PICO_JCVM_HOST_USB_ACCESS=1 ./tools/cycle choupi --profile max_crypto
   --chipid <CHIPID>`.
4. `PICO_JCVM_HOST_USB_ACCESS=1 timeout 900 ./tools/test-symm-crypto-pcsc
   '<exact reader>'`. A stall ends with exit 124 and no
   `TEST:SUMMARY pass=2208 fail=0`.

The unrelated natives in the second patch only throw or forward; the probe
applet never calls them, so only the image layout differs.
