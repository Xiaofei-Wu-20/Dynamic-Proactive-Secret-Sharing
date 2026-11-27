// Per-secret cost of the four DPSS algorithms for growing committee size n
//
// n in {7, 15, ..., 63}, t = (n-1)/2, P' = P, and m = n - t secrets, so that
// one batch of coupled sharings serves exactly the m secrets of a Handoff.
//
// Normalisation. Every timed quantity is the wall-clock time of one complete
// execution in which all n parties run as threads on one machine, so it
// covers the computation of every protocol role. The summary CSV divides the
// Share, Handoff and Reconstruct times and the three Handoff windows by the
// number of secrets m. DPSS.Setup is a one-time total and is not divided.
// The Handoff windows (Algorithms 2, 3 and 4) do not overlap; whatever the
// Handoff total spends outside them (slot bookkeeping, merging dealer
// outputs) is reported as other. Medians are taken per column, so the
// medians of the parts need not add up to the median of the total.
//
// Environment variables:
//   DPSS_N_LIST             committee sizes, comma separated
//   DPSS_REPS               recorded passes (default 20)
//   DPSS_WARMUP             discarded warm-up passes (default 2)
//   DPSS_COOLDOWN_S         idle seconds between passes (default 0)
//   DPSS_CONFIG_COOLDOWN_S  idle seconds before every committee size (default 0)
//   DPSS_SHUFFLE            1 = random order of the sizes inside every pass
//   DPSS_SEED               seed of that order
//   DPSS_RUN_ID             label written to the raw CSV
//
// Output: evaluation/results/scalability_n.csv      (per-secret medians)
//         evaluation/results/scalability_n_raw.csv  (every sample, absolute ms)

#include "bench_common.h"
#include <chrono>
#include <iomanip>
#include <iostream>
#include <map>
#include <random>
#include <thread>

using Clock = std::chrono::high_resolution_clock;
using Ms    = std::chrono::duration<double, std::milli>;

int main() {
    mcl_init();

    // One complete untimed run, so that the one-time initialisation inside
    // mcl and the cached constants of this library are not charged to the
    // first measured configuration.
    {
        BenchEnv env(7);
        Committee com;
        for (size_t i = 1; i <= 7; i++) com.ids.push_back(i);
        com.t = 3;
        std::vector<Fr> secrets(4);
        for (auto& s : secrets) s = random_Fr();
        auto shares = DPSS::Share(env.pp, env.parties, com, secrets);
        BatchStoreMap bs;
        auto new_shares = DPSS::Handoff(env.pp, com, com, shares,
                                        env.parties, bs);
        DPSS::Reconstruct(env.pp, com, new_shares);
    }

    std::vector<size_t> n_values =
        env_list("DPSS_N_LIST", {7, 15, 23, 31, 39, 47, 55, 63});

    // The committee sizes are swept inside the pass loop. Nested the other
    // way, n would grow monotonically with wall-clock time and any thermal
    // drift over the run would turn into an n-dependent bias. The cool-down
    // settings let every pass or configuration start from a comparable
    // thermal state, and shuffling removes the fixed position of a size
    // within a pass. Every sample, warm-up included, goes to the raw CSV
    // together with its execution order.
    const size_t REPS              = env_size("DPSS_REPS", 20);
    const size_t WARMUP            = env_size("DPSS_WARMUP", 2);
    const size_t COOLDOWN_S        = env_size("DPSS_COOLDOWN_S", 0);
    const size_t CONFIG_COOLDOWN_S = env_size("DPSS_CONFIG_COOLDOWN_S", 0);
    const bool   SHUFFLE           = env_size("DPSS_SHUFFLE", 0) != 0;
    const size_t SEED              = env_size("DPSS_SEED", 20261111);
    std::mt19937 rng(static_cast<unsigned>(SEED));
    const std::string run_id = env_run_id();
    const auto t_start = Clock::now();

    // Per-secret medians; Setup is a one-time total
    std::ofstream csv = open_result("scalability_n.csv");
    csv << "n,t,m,"
        << "setup_ms,share_per_secret_ms,"
        << "handoff_per_secret_ms,reconstruct_per_secret_ms,"
        << "coupled_sharing_per_secret_ms,batch_gen_per_secret_ms,refresh_per_secret_ms,"
        << "other_per_secret_ms,lambda_verifications"
        << std::endl;
    csv << std::fixed << std::setprecision(3);

    // One row per execution, absolute wall-clock in ms
    std::ofstream raw = open_result("scalability_n_raw.csv");
    raw << "run_id,pass,warmup,order,n,t,m,parties,"
        << "setup_ms,share_ms,handoff_ms,reconstruct_ms,"
        << "cs_ms,bg_ms,refresh_ms,other_ms,lambda_verifications,"
        << "elapsed_s"
        << std::endl;
    raw << std::fixed << std::setprecision(3);

    std::cout << "=== Per-secret cost of DPSS for growing n ===" << std::endl;
    std::cout << "m = n - t secrets per configuration, P' = P" << std::endl;
    std::cout << "passes: " << WARMUP << " warm-up + " << REPS
              << " recorded, committee sizes interleaved within each pass"
              << (SHUFFLE ? " in shuffled order (seed " + std::to_string(SEED) + ")"
                          : " in ascending order")
              << ", idle " << COOLDOWN_S << " s between passes and "
              << CONFIG_COOLDOWN_S << " s before every configuration, run_id="
              << run_id << std::endl;

    std::map<size_t, std::vector<double>> v_setup, v_share, v_handoff,
                                          v_recon, v_cs, v_bg, v_refresh,
                                          v_other, v_lv;
    size_t order = 0;

    for (size_t rep = 0; rep < WARMUP + REPS; rep++) {
        if (rep > 0 && COOLDOWN_S > 0)
            std::this_thread::sleep_for(std::chrono::seconds(COOLDOWN_S));
        std::cout << "\n--- pass " << (rep + 1) << "/" << (WARMUP + REPS)
                  << (rep < WARMUP ? "  (warm-up, discarded)" : "")
                  << " ---" << std::endl;

        std::vector<size_t> pass_order = n_values;
        if (SHUFFLE) std::shuffle(pass_order.begin(), pass_order.end(), rng);

        for (size_t n : pass_order) {
            if (CONFIG_COOLDOWN_S > 0)
                std::this_thread::sleep_for(std::chrono::seconds(CONFIG_COOLDOWN_S));
            size_t t = (n - 1) / 2;
            size_t M = n - t;

            // --- DPSS.Setup ---
            auto t0_setup = Clock::now();
            BenchEnv env(n, 64);
            auto t1_setup = Clock::now();
            double setup_ms_val = Ms(t1_setup - t0_setup).count();

            Committee com;
            for (size_t i = 1; i <= n; i++) com.ids.push_back(i);
            com.t = t;

            // --- DPSS.Share ---
            std::vector<Fr> secrets(M);
            for (auto& sec : secrets) sec = random_Fr();
            auto t0_share = Clock::now();
            auto shares = DPSS::Share(env.pp, env.parties, com, secrets);
            auto t1_share = Clock::now();
            double share_ms_val = Ms(t1_share - t0_share).count();

            // --- DPSS.Handoff ---
            BatchStoreMap bs;
            HandoffTiming ht;
            resetCoupledLambdaVerificationCount();
            auto t0_ho = Clock::now();
            auto new_shares = DPSS::Handoff(env.pp, com, com, shares,
                                            env.parties, bs, &ht);
            auto t1_ho = Clock::now();
            double ho_ms = Ms(t1_ho - t0_ho).count();
            size_t lv = coupledLambdaVerificationCount();
            double other_ms = ho_ms - ht.coupled_sharing_ms
                            - ht.batch_gen_ms - ht.refresh_ms;

            // --- DPSS.Reconstruct ---
            auto t0_recon = Clock::now();
            auto rr = DPSS::Reconstruct(env.pp, com, new_shares);
            auto t1_recon = Clock::now();
            double recon_ms_val = Ms(t1_recon - t0_recon).count();

            // Correctness is checked only after every timing has been taken.
            for (size_t ell = 0; ell < M; ell++) {
                if (!rr[ell].success || !(rr[ell].secret == secrets[ell])) {
                    std::cerr << "ERROR: reconstruction failed at n=" << n
                              << " pass=" << (rep + 1) << " secret=" << ell
                              << std::endl;
                    return 1;
                }
            }
            // Every one of the n parties verifies every one of the n statements
            if (lv != n * n) {
                std::cerr << "ERROR: n=" << n << " performed " << lv
                          << " statement verifications, expected " << n * n
                          << std::endl;
                return 1;
            }

            raw << run_id << "," << (rep + 1) << "," << (rep < WARMUP ? 1 : 0)
                << "," << (++order) << "," << n << "," << t << "," << M << "," << n << ","
                << setup_ms_val << "," << share_ms_val << "," << ho_ms << ","
                << recon_ms_val << "," << ht.coupled_sharing_ms << ","
                << ht.batch_gen_ms << "," << ht.refresh_ms << "," << other_ms << ","
                << lv << ","
                << std::chrono::duration<double>(Clock::now() - t_start).count() << "\n";
            raw.flush();

            std::cout << std::fixed
                      << "  n=" << std::setw(3) << n
                      << "  Setup=" << std::setprecision(1) << std::setw(7) << setup_ms_val
                      << "  Share/m=" << std::setprecision(2) << std::setw(8) << (share_ms_val / M)
                      << "  Handoff/m=" << std::setw(9) << (ho_ms / M)
                      << "  [CS/m=" << std::setw(8) << (ht.coupled_sharing_ms / M)
                      << " BG/m=" << std::setw(8) << (ht.batch_gen_ms / M)
                      << " Ref/m=" << std::setw(7) << (ht.refresh_ms / M)
                      << " other/m=" << std::setw(6) << (other_ms / M) << "]"
                      << "  Recon/m=" << std::setprecision(4) << std::setw(9) << (recon_ms_val / M)
                      << "  verifs=" << lv
                      << std::endl;

            if (rep < WARMUP) continue;

            v_setup[n].push_back(setup_ms_val);
            v_share[n].push_back(share_ms_val / M);
            v_handoff[n].push_back(ho_ms / M);
            v_recon[n].push_back(recon_ms_val / M);
            v_cs[n].push_back(ht.coupled_sharing_ms / M);
            v_bg[n].push_back(ht.batch_gen_ms / M);
            v_refresh[n].push_back(ht.refresh_ms / M);
            v_other[n].push_back(other_ms / M);
            v_lv[n].push_back(static_cast<double>(lv));
        }
    }

    std::cout << "\n" << std::string(96, '-') << std::endl;
    for (size_t n : n_values) {
        size_t t = (n - 1) / 2;
        size_t M = n - t;

        csv << n << "," << t << "," << M << ","
            << median(v_setup[n]) << ","
            << median(v_share[n]) << ","
            << median(v_handoff[n]) << ","
            << median(v_recon[n]) << ","
            << median(v_cs[n]) << ","
            << median(v_bg[n]) << ","
            << median(v_refresh[n]) << ","
            << median(v_other[n]) << ","
            << static_cast<size_t>(median(v_lv[n]))
            << std::endl;

        std::cout << std::fixed
                  << "n=" << std::setw(3) << n
                  << "  median per-secret: Share=" << std::setprecision(2) << std::setw(8) << median(v_share[n])
                  << "  Handoff=" << std::setw(9) << median(v_handoff[n])
                  << "  Reconstruct=" << std::setprecision(4) << std::setw(9) << median(v_recon[n])
                  << std::endl;
    }

    std::cout << "\nResults written to evaluation/results/scalability_n.csv"
              << " (raw samples: scalability_n_raw.csv)" << std::endl;
    return 0;
}
