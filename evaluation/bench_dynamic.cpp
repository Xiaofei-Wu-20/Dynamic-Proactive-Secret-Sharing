// evaluation/bench_dynamic.cpp
// Experiment 3: DPSS.Handoff cost across residue classes (m mod 8)
//
// Fixed: n=n'=15, t=t'=7, n'-t'=8 slots per batch
// m values: 1,2,3,4,5,6,7,8 (all residue classes mod 8)
// Three modes: Same / Sliding / Disjoint
// Single epoch per (m, mode) combination
//
// This experiment reveals how the number of wasted batch slots
// (8 - m mod 8) affects DPSS.Handoff cost across different
// committee transition modes.
//
// Output: results/residue_class.csv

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

    // All residue classes mod 8: m ∈ {1,2,3,4,5,6,7,8}
    // m=8 → 0 wasted slots (1 round, 8/8 used)
    // m=1 → 7 wasted slots (1 round, 1/8 used)
    // m=7 → 1 wasted slot  (1 round, 7/8 used)
    std::vector<size_t> m_values = {1, 2, 3, 4, 5, 6, 7, 8};

    const size_t REPS = 3;

    // Need enough parties for all modes
    // Disjoint: 2*N, Sliding: N + N/2 + N = ~2.5*N
    const size_t MAX_PARTY = 3 * N;

    std::cout << "Setting up environment (max_party=" << MAX_PARTY << ")..."
              << std::flush;
    BenchEnv env(MAX_PARTY, 64);
    std::cout << " done" << std::endl;

    // Define committees
    // Old committee: parties 1..N
    Committee old_com;
    for (size_t i = 1; i <= N; i++) old_com.ids.push_back(i);
    old_com.t = T;

    // Same committee
    Committee new_com_same = old_com;

    // Sliding committee: shift by N/2 (~50% overlap)
    Committee new_com_sliding;
    size_t shift = N / 2;
    for (size_t i = 0; i < N; i++)
        new_com_sliding.ids.push_back(1 + shift + i);
    new_com_sliding.t = T;

    // Disjoint committee: parties N+1..2N
    Committee new_com_disjoint;
    for (size_t i = N + 1; i <= 2 * N; i++) new_com_disjoint.ids.push_back(i);
    new_com_disjoint.t = T;

    // Open CSV
    std::ofstream csv("evaluation/results/residue_class.csv");
    csv << "m,residue,same_ms,sliding_ms,disjoint_ms,"
        << "same_per_secret_ms,sliding_per_secret_ms,disjoint_per_secret_ms"
        << std::endl;
    csv << std::fixed << std::setprecision(3);

    std::cout << "\n=== Experiment 3: DPSS.Handoff Cost by Residue Class (m mod 8) ===" << std::endl;
    std::cout << "n=" << N << ", t=" << T << ", n'-t'=8, single epoch" << std::endl;
    std::cout << std::string(100, '-') << std::endl;
    std::cout << std::setw(5) << "m"
              << std::setw(8) << "m%8"
              << std::setw(16) << "DPSS.HO_same"
              << std::setw(16) << "DPSS.HO_slid"
              << std::setw(16) << "DPSS.HO_disj"
              << std::setw(14) << "same/m"
              << std::setw(14) << "slid/m"
              << std::setw(14) << "disj/m"
              << std::endl;
    std::cout << std::string(100, '-') << std::endl;

    for (size_t m : m_values) {
        std::vector<double> v_same, v_sliding, v_disjoint;

        for (size_t rep = 0; rep < REPS; rep++) {
            // Generate m random secrets
            std::vector<Fr> secrets(m);
            for (auto& s : secrets) s = random_Fr();

            // DPSS.Share (same initial shares for all modes)
            auto shares = DPSS::Share(env.pp, env.parties, old_com, secrets);

            // --- DPSS.Handoff (Same) ---
            {
                BatchStoreMap bs;
                auto t0 = Clock::now();
                auto new_shares = DPSS::Handoff(
                    env.pp, old_com, new_com_same, shares,
                    env.parties, bs);
                auto t1 = Clock::now();
                v_same.push_back(Ms(t1 - t0).count());

                // Verify
                auto rr = DPSS::Reconstruct(env.pp, new_com_same, new_shares);
                for (size_t ell = 0; ell < m; ell++) {
                    if (!rr[ell].success || !(rr[ell].secret == secrets[ell])) {
                        std::cerr << "ERROR: Same mode reconstruction failed, m="
                                  << m << " secret=" << ell << std::endl;
                        return 1;
                    }
                }
            }

            // --- DPSS.Handoff (Sliding) ---
            {
                BatchStoreMap bs;
                auto t0 = Clock::now();
                auto new_shares = DPSS::Handoff(
                    env.pp, old_com, new_com_sliding, shares,
                    env.parties, bs);
                auto t1 = Clock::now();
                v_sliding.push_back(Ms(t1 - t0).count());

                // Verify
                auto rr = DPSS::Reconstruct(env.pp, new_com_sliding, new_shares);
                for (size_t ell = 0; ell < m; ell++) {
                    if (!rr[ell].success || !(rr[ell].secret == secrets[ell])) {
                        std::cerr << "ERROR: Sliding mode reconstruction failed, m="
                                  << m << " secret=" << ell << std::endl;
                        return 1;
                    }
                }
            }

            // --- DPSS.Handoff (Disjoint) ---
            {
                BatchStoreMap bs;
                auto t0 = Clock::now();
                auto new_shares = DPSS::Handoff(
                    env.pp, old_com, new_com_disjoint, shares,
                    env.parties, bs);
                auto t1 = Clock::now();
                v_disjoint.push_back(Ms(t1 - t0).count());

                // Verify
                auto rr = DPSS::Reconstruct(env.pp, new_com_disjoint, new_shares);
                for (size_t ell = 0; ell < m; ell++) {
                    if (!rr[ell].success || !(rr[ell].secret == secrets[ell])) {
                        std::cerr << "ERROR: Disjoint mode reconstruction failed, m="
                                  << m << " secret=" << ell << std::endl;
                        return 1;
                    }
                }
            }
        }

        double med_same     = median(v_same);
        double med_sliding  = median(v_sliding);
        double med_disjoint = median(v_disjoint);
        size_t residue = m % 8;

        csv << m << "," << residue << ","
            << med_same << ","
            << med_sliding << ","
            << med_disjoint << ","
            << (med_same / m) << ","
            << (med_sliding / m) << ","
            << (med_disjoint / m)
            << std::endl;

        std::cout << std::fixed << std::setprecision(1)
                  << std::setw(5) << m
                  << std::setw(8) << residue
                  << std::setw(16) << med_same
                  << std::setw(16) << med_sliding
                  << std::setw(16) << med_disjoint
                  << std::setw(14) << std::setprecision(2) << (med_same / m)
                  << std::setw(14) << (med_sliding / m)
                  << std::setw(14) << (med_disjoint / m)
                  << std::endl;
    }

    csv.close();
    std::cout << "\nResults written to evaluation/results/residue_class.csv" << std::endl;
    return 0;
}
