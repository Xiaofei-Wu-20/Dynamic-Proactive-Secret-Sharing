// evaluation/bench_scalability_m.cpp
// Experiment 2: Batch amortization w.r.t. number of secrets m
//
// Fixed: n=n'=15, t=t'=7, n'-t'=8 slots per batch, Same mode (P = P')
// m values: {8, 16, 24, 32, 40, 48, 56, 64} (multiples of 8, zero waste)
// Measures: DPSS.Share / DPSS.Handoff / DPSS.Reconstruct total and per-secret
//
// Output: results/scalability_m.csv

#include "dpss.h"
#include "utils.h"
#include <chrono>
#include <iostream>
#include <fstream>
#include <iomanip>
#include <vector>
#include <algorithm>

using Clock = std::chrono::high_resolution_clock;
using Ms    = std::chrono::duration<double, std::milli>;

using BatchStoreMap = std::unordered_map<size_t,
    std::unordered_map<BatchKey,
        std::vector<BatchSlot>,
        BatchKeyHash>>;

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

    const size_t N = 15;
    const size_t T = 7;
    // n'-t' = 8 slots per batch

    // m values: multiples of 8 (= n'-t'), ensuring zero batch slot waste.
    // Arithmetic sequence with step 8.
    // m=64 needs 8 rounds → ~19s per DPSS.Handoff call.
    std::vector<size_t> m_values = {8, 16, 24, 32, 40, 48, 56, 64};

    const size_t WARMUP = 0;
    const size_t REPS   = 3;

    // Same mode: only need N parties
    std::cout << "Setting up environment (n=" << N << ", Same mode)..." << std::flush;
    BenchEnv env(N, 64);
    std::cout << " done" << std::endl;

    // Committee: parties 1..15 (Same mode: old = new)
    Committee com;
    for (size_t i = 1; i <= N; i++) com.ids.push_back(i);
    com.t = T;

    // Open CSV
    std::ofstream csv("evaluation/results/scalability_m.csv");
    csv << "m,share_ms,handoff_ms,reconstruct_ms,"
        << "share_per_secret_ms,handoff_per_secret_ms,reconstruct_per_secret_ms"
        << std::endl;
    csv << std::fixed << std::setprecision(3);

    std::cout << "\n=== Experiment 2: DPSS Batch Amortization w.r.t. m ===" << std::endl;
    std::cout << "n=" << N << ", t=" << T << ", n'-t'=8, Same mode (P = P')" << std::endl;
    std::cout << std::string(90, '-') << std::endl;
    std::cout << std::setw(6) << "m"
              << std::setw(14) << "DPSS.Share"
              << std::setw(14) << "DPSS.Handoff"
              << std::setw(14) << "DPSS.Recon"
              << std::setw(14) << "Share/m"
              << std::setw(14) << "Handoff/m"
              << std::setw(14) << "Recon/m"
              << std::endl;
    std::cout << std::string(90, '-') << std::endl;

    for (size_t m : m_values) {
        std::vector<double> v_share, v_handoff, v_recon;

        for (size_t rep = 0; rep < WARMUP + REPS; rep++) {
            // Generate m random secrets
            std::vector<Fr> secrets(m);
            for (auto& s : secrets) s = random_Fr();

            // --- DPSS.Share ---
            auto t0 = Clock::now();
            auto shares = DPSS::Share(env.pp, env.parties, com, secrets);
            auto t1 = Clock::now();
            double share_ms = Ms(t1 - t0).count();

            // --- DPSS.Handoff (Same mode: P = P') ---
            BatchStoreMap bs;
            auto t2 = Clock::now();
            auto new_shares = DPSS::Handoff(
                env.pp, com, com, shares,
                env.parties, bs);
            auto t3 = Clock::now();
            double handoff_ms = Ms(t3 - t2).count();

            // --- DPSS.Reconstruct ---
            auto t4 = Clock::now();
            auto rr = DPSS::Reconstruct(env.pp, com, new_shares);
            auto t5 = Clock::now();
            double recon_ms = Ms(t5 - t4).count();

            // Verify correctness (spot check first and last)
            if (!rr[0].success || !(rr[0].secret == secrets[0])) {
                std::cerr << "ERROR: reconstruction failed at m=" << m
                          << " secret 0" << std::endl;
                return 1;
            }
            if (!rr[m-1].success || !(rr[m-1].secret == secrets[m-1])) {
                std::cerr << "ERROR: reconstruction failed at m=" << m
                          << " secret " << (m-1) << std::endl;
                return 1;
            }

            if (rep < WARMUP) continue;

            v_share.push_back(share_ms);
            v_handoff.push_back(handoff_ms);
            v_recon.push_back(recon_ms);
        }

        double med_share   = median(v_share);
        double med_handoff = median(v_handoff);
        double med_recon   = median(v_recon);

        csv << m << ","
            << med_share << ","
            << med_handoff << ","
            << med_recon << ","
            << (med_share / m) << ","
            << (med_handoff / m) << ","
            << (med_recon / m)
            << std::endl;

        std::cout << std::fixed << std::setprecision(1)
                  << std::setw(6) << m
                  << std::setw(14) << med_share
                  << std::setw(14) << med_handoff
                  << std::setw(14) << med_recon
                  << std::setw(14) << std::setprecision(2) << (med_share / m)
                  << std::setw(14) << (med_handoff / m)
                  << std::setw(14) << (med_recon / m)
                  << std::endl;
    }

    csv.close();
    std::cout << "\nResults written to evaluation/results/scalability_m.csv" << std::endl;
    return 0;
}
