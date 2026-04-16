// evaluation/bench_scalability_n.cpp
// Experiment 1: Scalability w.r.t. committee size n
//
// Parameters: n ∈ {7, 15, 23, 31, 39, 47, 55, 63}, t = (n-1)/2
// m = n - t = (n+1)/2  (perfect amortization: exactly 1 batch round, zero waste)
// Mode: Same (P = P', proactive refresh)
//
// For each n: slots_per_batch = n - t = (n+1)/2 = m → exactly 1 batch round
//   n=7:  t=3,  m=4,  slots=4,  rounds=1
//   n=15: t=7,  m=8,  slots=8,  rounds=1
//   n=23: t=11, m=12, slots=12, rounds=1
//   n=31: t=15, m=16, slots=16, rounds=1
//   n=39: t=19, m=20, slots=20, rounds=1
//   n=47: t=23, m=24, slots=24, rounds=1
//   n=55: t=27, m=28, slots=28, rounds=1
//   n=63: t=31, m=32, slots=32, rounds=1
//
// All timings are per-secret amortized (total / m).
//
// Output: results/scalability_n.csv

#include "dpss.h"
#include "utils.h"
#include <chrono>
#include <iostream>
#include <fstream>
#include <iomanip>
#include <vector>
#include <algorithm>
#include <numeric>

using Clock = std::chrono::high_resolution_clock;
using Ms    = std::chrono::duration<double, std::milli>;

using BatchStoreMap = std::unordered_map<size_t,
    std::unordered_map<BatchKey,
        std::vector<BatchSlot>,
        BatchKeyHash>>;

// ----------------------------------------------------------------
// Helper: create parties and register them
// ----------------------------------------------------------------
struct BenchEnv {
    PublicParams pp;
    std::vector<Party> parties;

    BenchEnv(size_t max_party_id, size_t D = 64) {
        pp = DPSS::Setup(D);
        for (size_t i = 1; i <= max_party_id; i++) {
            Party p(i);
            BLSPoP pop = BLS_GenPoP(p.bls_kp.sk, p.bls_kp.pk);
            pp.registry.registerParty(i, p.bls_kp.pk, pop);
            parties.push_back(p);
        }
    }
};

// ----------------------------------------------------------------
// Helper: compute median of a vector
// ----------------------------------------------------------------
double median(std::vector<double>& v) {
    if (v.empty()) return 0.0;
    std::sort(v.begin(), v.end());
    size_t mid = v.size() / 2;
    if (v.size() % 2 == 0)
        return (v[mid - 1] + v[mid]) / 2.0;
    return v[mid];
}

int main() {
    mcl_init();

    // Warmup: run a complete DPSS cycle (Setup + party registration +
    // Share + Handoff + Reconstruct) to trigger ALL MCL internal lazy
    // precomputation (pairing parameter tables, G1/G2 scalar-mul window
    // tables, hash-to-curve constants, etc.).  Without this, the first
    // BLS_GenPoP / pairing call in the n=7 benchmark would absorb the
    // one-time initialization cost, inflating its Setup measurement.
    // Each n value also has WARMUP=1 discarded round for cache warming.
    {
        auto wpp = DPSS::Setup(64);
        std::vector<Party> wp;
        for (size_t i = 1; i <= 7; i++) {
            Party p(i);
            BLSPoP pop = BLS_GenPoP(p.bls_kp.sk, p.bls_kp.pk);
            wpp.registry.registerParty(i, p.bls_kp.pk, pop);
            wp.push_back(p);
        }
        Committee wc;
        for (size_t i = 1; i <= 7; i++) wc.ids.push_back(i);
        wc.t = 3;
        std::vector<Fr> ws(4);
        for (auto& s : ws) s = random_Fr();
        auto wsh = DPSS::Share(wpp, wp, wc, ws);
        BatchStoreMap wbs;
        auto wn = DPSS::Handoff(wpp, wc, wc, wsh, wp, wbs, nullptr);
        auto wr = DPSS::Reconstruct(wpp, wc, wn);
        (void)wr;
    }

    // n values: m_values - 1, where m_values = {8,16,24,32,40,48,56,64}
    // t = (n-1)/2, m = n - t = (n+1)/2  → perfect amortization (1 batch round)
    std::vector<size_t> n_values = {7, 15, 23, 31, 39, 47, 55, 63};

    // REPS per n value (fewer reps for larger n due to cost)
    auto get_reps = [](size_t n) -> size_t {
        if (n <= 15) return 5;
        if (n <= 31) return 3;
        return 3;  // n>=39: 3 reps for stable median
    };

    const size_t WARMUP = 1;

    // Open CSV output — all values are per-secret amortized
    std::ofstream csv("evaluation/results/scalability_n.csv");
    csv << "n,t,m,slots_per_batch,batch_rounds,"
        << "setup_ms,share_per_secret_ms,"
        << "handoff_per_secret_ms,reconstruct_per_secret_ms,"
        << "coupled_sharing_per_secret_ms,batch_gen_per_secret_ms,refresh_per_secret_ms"
        << std::endl;
    csv << std::fixed << std::setprecision(3);

    std::cout << "=== Experiment 1: DPSS Per-Secret Scalability w.r.t. n ===" << std::endl;
    std::cout << "m=(n+1)/2 per config, Same mode (P = P')" << std::endl;
    std::cout << std::string(110, '-') << std::endl;
    std::cout << std::setw(5) << "n"
              << std::setw(5) << "t"
              << std::setw(6) << "slots"
              << std::setw(6) << "rnds"
              << std::setw(5) << "rep"
              << std::setw(12) << "Setup"
              << std::setw(14) << "Share/m"
              << std::setw(14) << "Handoff/m"
              << std::setw(14) << "Recon/m"
              << std::setw(12) << "CS/m"
              << std::setw(12) << "BG/m"
              << std::setw(12) << "Ref/m"
              << std::endl;
    std::cout << std::string(110, '-') << std::endl;

    for (size_t n : n_values) {
        size_t t = (n - 1) / 2;
        size_t slots_per_batch = n - t;  // = (n+1)/2
        size_t M = slots_per_batch;      // m = slots_per_batch → exactly 1 round
        size_t batch_rounds = 1;
        size_t reps = get_reps(n);

        // Same mode: only need n parties
        size_t max_party_id = n;

        std::cout << "Setting up n=" << n << " (slots/batch=" << slots_per_batch
                  << ", rounds=" << batch_rounds << ")..." << std::flush;

        // DPSS.Setup timing
        auto t0_setup = Clock::now();
        BenchEnv env(max_party_id, 64);
        auto t1_setup = Clock::now();
        double setup_ms_val = Ms(t1_setup - t0_setup).count();

        std::cout << " done (" << std::fixed << std::setprecision(0)
                  << setup_ms_val << " ms)" << std::endl;

        // Committee: parties 1..n (Same mode: old = new)
        Committee com;
        for (size_t i = 1; i <= n; i++) com.ids.push_back(i);
        com.t = t;

        // Collect measurements (all per-secret)
        std::vector<double> v_setup, v_share, v_handoff;
        std::vector<double> v_recon, v_cs, v_bg, v_refresh;

        for (size_t rep = 0; rep < WARMUP + reps; rep++) {
            // --- DPSS.Share (m secrets) ---
            std::vector<Fr> secrets(M);
            for (auto& s : secrets) s = random_Fr();

            auto t0_share = Clock::now();
            auto shares = DPSS::Share(env.pp, env.parties, com, secrets);
            auto t1_share = Clock::now();
            double share_ms_val = Ms(t1_share - t0_share).count();

            // --- DPSS.Handoff (Same mode: P = P') ---
            BatchStoreMap bs;
            HandoffTiming ht;
            auto t0_ho = Clock::now();
            auto new_shares = DPSS::Handoff(
                env.pp, com, com, shares,
                env.parties, bs, &ht);
            auto t1_ho = Clock::now();
            double ho_ms = Ms(t1_ho - t0_ho).count();

            // --- DPSS.Reconstruct (all m secrets) ---
            auto t0_recon = Clock::now();
            auto rr = DPSS::Reconstruct(env.pp, com, new_shares);
            auto t1_recon = Clock::now();
            double recon_ms_val = Ms(t1_recon - t0_recon).count();

            // Verify correctness (spot check first and last)
            if (!rr[0].success || !(rr[0].secret == secrets[0])) {
                std::cerr << "ERROR: reconstruction failed at n=" << n
                          << " rep=" << rep << " secret=0" << std::endl;
                return 1;
            }
            if (M > 1 && (!rr[M-1].success || !(rr[M-1].secret == secrets[M-1]))) {
                std::cerr << "ERROR: reconstruction failed at n=" << n
                          << " rep=" << rep << " secret=" << (M-1) << std::endl;
                return 1;
            }

            // Skip warmup
            if (rep < WARMUP) continue;

            v_setup.push_back(setup_ms_val);
            v_share.push_back(share_ms_val / M);
            v_handoff.push_back(ho_ms / M);
            v_recon.push_back(recon_ms_val / M);
            v_cs.push_back(ht.coupled_sharing_ms / M);
            v_bg.push_back(ht.batch_gen_ms / M);
            v_refresh.push_back(ht.refresh_ms / M);

            std::cout << std::fixed << std::setprecision(2)
                      << std::setw(5) << n
                      << std::setw(5) << t
                      << std::setw(6) << slots_per_batch
                      << std::setw(6) << batch_rounds
                      << std::setw(5) << (rep - WARMUP + 1)
                      << std::setw(12) << std::setprecision(1) << setup_ms_val
                      << std::setw(14) << std::setprecision(2) << (share_ms_val / M)
                      << std::setw(14) << (ho_ms / M)
                      << std::setw(14) << std::setprecision(4) << (recon_ms_val / M)
                      << std::setw(12) << std::setprecision(2) << (ht.coupled_sharing_ms / M)
                      << std::setw(12) << (ht.batch_gen_ms / M)
                      << std::setw(12) << (ht.refresh_ms / M)
                      << std::endl;
        }

        // Write median to CSV
        csv << n << "," << t << "," << (size_t)M << ","
            << slots_per_batch << "," << batch_rounds << ","
            << median(v_setup) << ","
            << median(v_share) << ","
            << median(v_handoff) << ","
            << median(v_recon) << ","
            << median(v_cs) << ","
            << median(v_bg) << ","
            << median(v_refresh)
            << std::endl;

        std::cout << "  -> median per-secret: DPSS.Share=" << std::setprecision(2) << median(v_share)
                  << " DPSS.Handoff=" << median(v_handoff)
                  << " DPSS.Reconstruct=" << std::setprecision(4) << median(v_recon)
                  << std::endl << std::endl;
    }

    csv.close();
    std::cout << "\nResults written to evaluation/results/scalability_n.csv" << std::endl;
    return 0;
}
