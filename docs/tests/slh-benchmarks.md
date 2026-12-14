# SLH-DSA benchmarks

FIPS 205 SLH-DSA keygen, signing and verification on the device, for each
hash backend of the signer in `core/embed/sec/slh` (see its
[README](../../core/embed/sec/slh/README.md)):

| Backend | Hash | Built on |
|---|---|---|
| `sha2`, `sha2-opt` | SHA-256 in software (trezor-crypto) | every model, emulator |
| `shake` | SHAKE256 in software (trezor-crypto) | every model, emulator |
| `sha2-hw-opt5` | SHA-256 on the HASH peripheral, seed block re-sent | STM32U5 models |
| `sha2-hw-ctx` | SHA-256 on the HASH peripheral, saved context | STM32U5 models |

The operations run in the secure world (secmon on T3W1, the kernel
elsewhere), where the HASH peripheral is reachable; the benchmark app calls
them through a syscall. The key comes from a fixed seed and the message is
fixed, so every run does the same work, and every SHA-2 backend produces
the same signature. After each timed signature the firmware compares the
key and the signature with known answers, so a benchmark that returns a
time also checked its output.

## Where it runs

Each world builds its own profile of the signer
(`core/embed/sec/slh/inc/sec/slh_config.h`), sized for the parameter sets
it serves:

| World (T3W1) | Profile | Sets | Backends | Stack |
|---|---|---|---|---|
| secmon | `min` (n = 16, d <= 7, k <= 14) | 128s, SHRINCS fallback | HASH peripheral, `sha2`/`sha2-opt` | 32 KB, SRAM2 |
| kernel | `no128f` (n <= 20, d <= 7, k <= 18) | all but 128f | software (no HASH access) | 12 KB, SRAM5 |
| emulator | default | all | software | host |

The kernel runs a request itself when it has the backend and set, and hands
the rest to secmon. A software backend that both worlds have also appears as
`<backend>@secmon`, the same code timed from secmon. On models without
secmon the kernel is the secure world and runs everything. The screen names
the parameter set, the backend and world, and the operation.

## Build and run

Build the firmware with `--benchmark` (add `-p test` for the device tests,
which need debuglink):

```sh
xtask build firmware -m T3W1 --benchmark -p test     # or --emulator
```

List and run the benchmarks with trezorctl:

```sh
trezorctl benchmark list 'crypto/slh-dsa/*'
trezorctl benchmark run 'crypto/slh-dsa/128f/*'
```

Names are `crypto/slh-dsa/<params>/<backend>/<op>` with params `128s` or
`128f` and op `keygen`, `sign` (every tree rebuilt), `sign-cached` (top
tree from keygen's cache), `verify`, or `sign-usb-masked` and
`sign-cached-usb-masked` (the same with the USB interrupt masked by the
kernel during the call; the link stays up and the host waits), plus `crypto/slh-dsa/kat/<backend>`
for the hash-level known answers. Each request times one operation and
returns milliseconds to the microsecond (three decimals).

A table of all of them, as the median of a few runs:

```sh
core/tools/slh_benchmark.py --params 128f --params 128s --repeat 3 --json slh.json
```

## Tests

- Host: `make -C core/embed/sec/slh/tests PYTHON=.venv/bin/python`.
- Core unit test (emulator): `make -C core test TESTOPTS=test_apps.benchmark.slh.py`.
- Device tests: `pytest tests/device_tests/test_benchmark_slh.py`
  (`test_slh_128s` is marked `slow`). `SLH_BENCH_JSON=<file>` writes the
  timings.
