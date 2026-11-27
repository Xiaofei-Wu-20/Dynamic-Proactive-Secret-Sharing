# Dynamic Proactive Secret Sharing

C++ implementation of the DPSS construction of the paper *Efficient Synchronous Dynamic Proactive Secret Sharing with Reduced Round Complexity*.

Dynamic proactive secret sharing lets a committee that holds a shared secret hand it over to a possibly different committee in every epoch. The shares are refreshed and the secret stays unchanged.

| Phase | Description |
|-------|-------------|
| `DPSS.Setup` | Generates the KZG parameters. Every party generates a BLS key pair with a proof of possession and registers its public key. |
| `DPSS.Share` | A dealer shares *m* secrets among the committee with verifiable secret sharing. |
| `DPSS.Handoff` | Transfers *m* secrets from the old committee to the new committee. |
| `DPSS.Reconstruct` | Recovers *m* secrets from the shares of the committee. |

## Repository layout

| Path | Content |
|------|---------|
| `src/dpss.h`, `src/dpss.cpp` | The four DPSS algorithms |
| `src/vss.*` | Verifiable Secret Sharing (Algorithm 1) |
| `src/coupled_sharing.*` | Verifiable Coupled Sharing (Algorithm 2) |
| `src/batch_gen.*` | Batch Generation (Algorithm 3) |
| `src/refresh.*` | Refresh (Algorithm 4) |
| `src/reconstruct.*` | Reconstruction (Algorithm 5) |
| `src/kzg.*` | KZG polynomial commitment with degree check |
| `src/bls.*` | BLS multi-signature with proof of possession |
| `src/party.h`, `src/utils.*` | Party state, field and polynomial helpers |
| `tests/` | Unit and end-to-end tests |
| `evaluation/` | Benchmark programs and plotting scripts |
| `mcl/` | Copy of the [mcl](https://github.com/herumi/mcl) pairing library, version 3.03 |

The implementation uses the BLS12-381 curve and SHA-256.

## Dependencies

| Dependency | Notes |
|------------|-------|
| CMake 3.16 or later | Build system |
| C++17 compiler | GCC 9 or later, Clang 10 or later |
| GMP with C++ bindings | Required by mcl |
| Python 3 with matplotlib, numpy, pandas | Plotting scripts only |

macOS (Homebrew):

```bash
brew install cmake gmp
pip3 install matplotlib numpy pandas
```

Ubuntu or Debian:

```bash
sudo apt-get install build-essential cmake libgmp-dev
pip3 install matplotlib numpy pandas
```

## Build and test

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel
(cd build && ctest --output-on-failure)
```

## Benchmarks

All parties run as threads of one process and exchange messages through shared memory, so the measurements contain no network latency. Every benchmark writes its CSV files to `evaluation/results/`.

| Program | Measures | Output |
|---------|----------|--------|
| `build/bench_scalability_n` | Per-secret time of the four DPSS algorithms, and of Algorithms 2 to 4 inside `DPSS.Handoff`, for growing committee size *n* | `scalability_n.csv`, `scalability_n_raw.csv` |
| `build/bench_dynamic` | `DPSS.Handoff` for *m* = 1..8 secrets when the new committee is the old one (Same), overlaps with it (Sliding) or is disjoint from it (Disjoint) | `residue_class.csv`, `residue_class_raw.csv` |
| `build/bench_micro` | Single cryptographic operations | `micro.csv`, `micro_raw.csv` |

The first file of each pair holds the medians and the second one every sample.

`bench_scalability_n` and `bench_dynamic` discard 2 warm-up passes and report the medians of 20 recorded passes. The following environment variables adjust them.

| Variable | Default | Meaning |
|----------|---------|---------|
| `DPSS_REPS` | 20 | Number of recorded passes |
| `DPSS_WARMUP` | 2 | Number of discarded warm-up passes |
| `DPSS_N_LIST` | `7,15,23,31,39,47,55,63` | Committee sizes (`bench_scalability_n` only) |
| `DPSS_CONFIG_COOLDOWN_S` | 0 | Idle seconds before every timed configuration |
| `DPSS_COOLDOWN_S` | 0 | Idle seconds between passes |
| `DPSS_SHUFFLE` | 0 | Set to 1 to shuffle the configuration order inside every pass |
| `DPSS_SEED` | 20261111 | Seed of the shuffle |
| `DPSS_RUN_ID` | `unset` | Tag written to every row of the raw CSV files |

The measurements reported in the paper idle before every timed configuration and shuffle the configuration order:

```bash
DPSS_CONFIG_COOLDOWN_S=15 DPSS_SHUFFLE=1 ./build/bench_scalability_n
DPSS_CONFIG_COOLDOWN_S=5  DPSS_SHUFFLE=1 ./build/bench_dynamic
./build/bench_micro
```

A short trial run on small committees:

```bash
DPSS_REPS=3 DPSS_WARMUP=1 DPSS_N_LIST=7,15 ./build/bench_scalability_n
```

## Figures

The plotting scripts read the CSV files of the three benchmarks and write PDF files to `evaluation/figures/`.

```bash
python3 evaluation/plot_results.py
python3 evaluation/plot_op_cost_comparison.py
```

| File | Content |
|------|---------|
| `fig1_phases_vs_n.pdf` | Per-secret time of the four DPSS algorithms against *n* |
| `fig2_handoff_breakdown.pdf` | Per-secret time of Algorithms 2 to 4 inside `DPSS.Handoff` against *n* |
| `fig3_residue_class.pdf` | Time of `DPSS.Handoff` against *m* for Same, Sliding and Disjoint |
| `table_micro.pdf` | Table of the microbenchmark results |
| `fig4_weighted_cost_comparison.pdf` | Estimated cost of our scheme and of FaB-DPSS, obtained from operation counts and the microbenchmark results |

## Scope

This code is a research prototype for the evaluation in the paper and has not been audited. `DPSS.Setup` samples the KZG trapdoor locally, whereas a deployment would take the parameters from a setup ceremony. There is no network layer.

## License

The code outside `mcl/` is released under the MIT License, see `LICENSE`. The directory `mcl/` contains the mcl library by MITSUNARI Shigeo, distributed under the license in `mcl/COPYRIGHT`.
