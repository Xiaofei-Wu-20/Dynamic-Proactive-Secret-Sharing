// Cost of DPSS.Handoff for m = 1..8 secrets and three committee changes
//
// n = n' = 15 and t = t' = 7, so one batch of coupled sharings provides
// n' - t' = 8 slots and every m in 1..8 is served by a single batch. The new
// committee is the old one (Same), shifted by seven parties (Sliding) or
// disjoint from it (Disjoint).
//
// Environment variables: DPSS_REPS, DPSS_WARMUP, DPSS_COOLDOWN_S,
// DPSS_CONFIG_COOLDOWN_S, DPSS_SHUFFLE, DPSS_SEED and DPSS_RUN_ID, with the
// meaning given in bench_scalability_n.cpp. Shuffling applies to the order
// of the values of m inside a pass.
//
// Output: evaluation/results/residue_class.csv      (medians)
//         evaluation/results/residue_class_raw.csv  (every sample)

#include "bench_common.h"
#include <chrono>
#include <iomanip>
#include <iostream>
#include <map>
#include <random>
#include <set>
#include <thread>

using Clock = std::chrono::high_resolution_clock;
using Ms    = std::chrono::duration<double, std::milli>;

int main() {
    mcl_init();

    const size_t N = 15;
    const size_t T = 7;

    std::vector<size_t> m_values = {1, 2, 3, 4, 5, 6, 7, 8};

    // The three Handoffs of a value of m are timed back to back and checked
    // afterwards, so that no verification work sits between the timed
    // regions, and the committee change that runs first rotates with the
    // pass index. Every sample, warm-up included, goes to the raw CSV.
    const size_t WARMUP            = env_size("DPSS_WARMUP", 2);
    const size_t REPS              = env_size("DPSS_REPS", 20);
    const size_t COOLDOWN_S        = env_size("DPSS_COOLDOWN_S", 0);
    const size_t CONFIG_COOLDOWN_S = env_size("DPSS_CONFIG_COOLDOWN_S", 0);
    const bool   SHUFFLE           = env_size("DPSS_SHUFFLE", 0) != 0;
    const size_t SEED              = env_size("DPSS_SEED", 20261111);
    std::mt19937 rng(static_cast<unsigned>(SEED));
    const std::string run_id = env_run_id();
    const auto t_start = Clock::now();

    // The three new committees together use the parties 1..2N
    BenchEnv env(2 * N, 64);

    // Old committee: parties 1..N
    Committee old_com;
    for (size_t i = 1; i <= N; i++) old_com.ids.push_back(i);
    old_com.t = T;

    Committee new_com_same = old_com;

    // Sliding committee: parties 1+N/2 .. N+N/2
    Committee new_com_sliding;
    size_t shift = N / 2;
    for (size_t i = 0; i < N; i++)
        new_com_sliding.ids.push_back(1 + shift + i);
    new_com_sliding.t = T;

    // Disjoint committee: parties N+1..2N
    Committee new_com_disjoint;
    for (size_t i = N + 1; i <= 2 * N; i++) new_com_disjoint.ids.push_back(i);
    new_com_disjoint.t = T;

    std::ofstream csv = open_result("residue_class.csv");
    csv << "m,residue,same_ms,sliding_ms,disjoint_ms,"
        << "same_per_secret_ms,sliding_per_secret_ms,disjoint_per_secret_ms"
        << std::endl;
    csv << std::fixed << std::setprecision(3);

    // One row per timed Handoff, in execution order
    std::ofstream raw = open_result("residue_class_raw.csv");
    raw << "run_id,pass,warmup,order,m,mode,n_old,n_new,parties_union,"
        << "handoff_ms,lambda_verifications,elapsed_s" << std::endl;
    raw << std::fixed << std::setprecision(3);
    size_t order = 0;

    std::cout << "=== DPSS.Handoff for m = 1..8 and three committee changes ===" << std::endl;
    std::cout << "n=" << N << ", t=" << T << ", 8 slots per batch" << std::endl;
    std::cout << "passes: " << WARMUP << " warm-up + " << REPS
              << " recorded, values of m "
              << (SHUFFLE ? "in shuffled order (seed " + std::to_string(SEED) + ")"
                          : "in ascending order")
              << ", idle " << COOLDOWN_S << " s between passes and "
              << CONFIG_COOLDOWN_S << " s before every value of m, run_id="
              << run_id << std::endl;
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

    const Committee* com[3]   = {&new_com_same, &new_com_sliding, &new_com_disjoint};
    const char*      modename[3] = {"Same", "Sliding", "Disjoint"};

    // Number of distinct parties in the union of P and P' (15 / 22 / 30).
    // Every one of them verifies every one of the n' statements of a batch.
    size_t uni[3];
    for (size_t idx = 0; idx < 3; idx++) {
        std::set<size_t> u(old_com.ids.begin(), old_com.ids.end());
        u.insert(com[idx]->ids.begin(), com[idx]->ids.end());
        uni[idx] = u.size();
    }

    // The values of m are swept inside the pass loop, for the reason given
    // in bench_scalability_n.cpp.
    std::map<size_t, std::vector<double>> v[3];

    for (size_t rep = 0; rep < WARMUP + REPS; rep++) {
        if (rep > 0 && COOLDOWN_S > 0)
            std::this_thread::sleep_for(std::chrono::seconds(COOLDOWN_S));
        std::cout << "\n--- pass " << (rep + 1) << "/" << (WARMUP + REPS)
                  << (rep < WARMUP ? "  (warm-up, discarded)" : "")
                  << " ---" << std::endl;

        std::vector<size_t> pass_order = m_values;
        if (SHUFFLE) std::shuffle(pass_order.begin(), pass_order.end(), rng);

        for (size_t m : pass_order) {
            if (CONFIG_COOLDOWN_S > 0)
                std::this_thread::sleep_for(std::chrono::seconds(CONFIG_COOLDOWN_S));
            std::vector<Fr> secrets(m);
            for (auto& s : secrets) s = random_Fr();

            // The three Handoffs start from the same shares
            auto shares = DPSS::Share(env.pp, env.parties, old_com, secrets);

            // Rotate which committee change is timed first
            size_t off = rep % 3;
            std::vector<std::map<size_t, ShareData>> out[3];
            double t_ms[3];
            size_t lv[3], ord[3];

            for (size_t k = 0; k < 3; k++) {
                size_t idx = (k + off) % 3;
                BatchStoreMap bs;
                resetCoupledLambdaVerificationCount();
                auto t0 = Clock::now();
                out[idx] = DPSS::Handoff(env.pp, old_com, *com[idx], shares,
                                         env.parties, bs);
                auto t1 = Clock::now();
                t_ms[idx] = Ms(t1 - t0).count();
                lv[idx]   = coupledLambdaVerificationCount();
                ord[idx]  = ++order;
            }

            // Correctness is checked only after every timing has been taken.
            for (size_t idx = 0; idx < 3; idx++) {
                auto rr = DPSS::Reconstruct(env.pp, *com[idx], out[idx]);
                for (size_t ell = 0; ell < m; ell++) {
                    if (!rr[ell].success || !(rr[ell].secret == secrets[ell])) {
                        std::cerr << "ERROR: " << modename[idx]
                                  << " mode reconstruction failed, m="
                                  << m << " secret=" << ell << std::endl;
                        return 1;
                    }
                }
                if (lv[idx] != uni[idx] * com[idx]->n()) {
                    std::cerr << "ERROR: " << modename[idx]
                              << " mode performed " << lv[idx]
                              << " statement verifications, expected "
                              << uni[idx] * com[idx]->n() << std::endl;
                    return 1;
                }
                raw << run_id << "," << (rep + 1) << "," << (rep < WARMUP ? 1 : 0)
                    << "," << ord[idx] << "," << m << "," << modename[idx] << ","
                    << old_com.n() << "," << com[idx]->n() << "," << uni[idx] << ","
                    << t_ms[idx] << "," << lv[idx] << ","
                    << std::chrono::duration<double>(Clock::now() - t_start).count() << "\n";
            }
            raw.flush();

            if (rep < WARMUP) continue;
            for (size_t idx = 0; idx < 3; idx++) v[idx][m].push_back(t_ms[idx]);

            std::cout << std::fixed << std::setprecision(1)
                      << "  m=" << std::setw(2) << m
                      << "  Same=" << std::setw(8) << t_ms[0]
                      << "  Sliding=" << std::setw(8) << t_ms[1]
                      << "  Disjoint=" << std::setw(8) << t_ms[2]
                      << std::endl;
        }
    }

    std::cout << "\n" << std::string(100, '-') << std::endl;
    for (size_t m : m_values) {
        double med_same     = median(v[0][m]);
        double med_sliding  = median(v[1][m]);
        double med_disjoint = median(v[2][m]);
        size_t residue = m % 8;

        csv << m << "," << residue << ","
            << med_same << "," << med_sliding << "," << med_disjoint << ","
            << (med_same / m) << "," << (med_sliding / m) << ","
            << (med_disjoint / m) << std::endl;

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

    std::cout << "\nResults written to evaluation/results/residue_class.csv"
              << " (raw samples: residue_class_raw.csv)" << std::endl;
    return 0;
}
