# DPSS: Dynamic Proactive Secret Sharing

Reference implementation for the paper submitted to ACM CCS 2026 (anonymous submission).

---

## Overview

**DPSS** Dynamic Proactive Secret Sharing (DPSS) is a cryptographic primitive that allows a set of parties holding a shared secret to transfer it to a potentially different committee across epochs, refreshing the secret shares while keeping the secret itself unchanged.

This implementation provides four protocol phases:

| Phase | Description |
|-------|-------------|
| **DPSS.Setup** | KZG structured reference string generation; each party generates a BLS key pair with Proof-of-Possession and registers with the public registry |
| **DPSS.Share** | Verifiable Secret Sharing (VSS) for *m* secrets in parallel |
| **DPSS.Handoff** | Batch proactive refresh transferring *m* secrets from old to new committee |
| **DPSS.Reconstruct** | Threshold reconstruction of *m* secrets |

---

## Dependencies

| Dependency | Notes |
|------------|-------|
| CMake ≥ 3.16 | Build system |
| C++17 compiler | GCC ≥ 9 or Clang ≥ 10 |
| GMP | Multi-precision arithmetic |
| Python 3 + matplotlib, numpy, pandas | Plotting scripts only |

**macOS (Homebrew):**
```bash
brew install cmake gmp
pip3 install matplotlib numpy pandas
```

**Ubuntu/Debian:**
```bash
sudo apt-get install cmake libgmp-dev build-essential
pip3 install matplotlib numpy pandas
```

---

## Building

```bash
mkdir build && cd build
cmake .. -DCMAKE_BUILD_TYPE=Release
cmake --build . --parallel
```

Run unit tests:
```bash
cd build && ctest --output-on-failure
```

---

## Reproducing Results

All benchmarks must be run from the **repository root**.  
Pre-computed CSVs are already in `evaluation/results/` — you can skip to figure generation.

```bash
# Experiment 1: scalability w.r.t. committee size n
./build/bench_scalability_n
# -> evaluation/results/scalability_n.csv

# Experiment 2: batch amortisation w.r.t. number of secrets m
./build/bench_scalability_m
# -> evaluation/results/scalability_m.csv

# Experiment 3: residue-class analysis
./build/bench_dynamic
# -> evaluation/results/residue_class.csv

# Experiment 4: micro-benchmarks
./build/bench_micro
# -> evaluation/results/micro.csv
```

### Generating Figures

```bash
cd evaluation

# Figures 1, 2, 3 and micro-benchmark table
python3 plot_results.py
# -> figures/fig1_phases_vs_n.pdf
# -> figures/fig2_handoff_breakdown.pdf
# -> figures/fig3_residue_class.pdf
# -> figures/table_micro.pdf

# Figure 4: weighted operation-cost comparison
python3 plot_op_cost_comparison.py
# -> figures/fig4_weighted_cost_comparison.pdf
```

