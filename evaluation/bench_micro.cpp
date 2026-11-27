// Microbenchmarks of the cryptographic primitives
//
// Group operations, KZG and BLS operations, and Lagrange interpolation. The
// KZG operations whose cost depends on the degree (Commit, ProveDeg, Eval)
// are measured for t in {3, 7, ..., 31}, the thresholds of n in {7, ..., 63}.
// KZG verification takes a fixed number of pairings and is measured once.
//
// Output: evaluation/results/micro.csv      (medians in microseconds)
//         evaluation/results/micro_raw.csv  (every sample)

#include "bench_common.h"
#include <chrono>
#include <functional>
#include <iomanip>
#include <iostream>

using Clock = std::chrono::high_resolution_clock;
using Us    = std::chrono::duration<double, std::micro>;

// Runs fn reps times after a warm-up and returns the median in microseconds.
// The samples of the latest call stay in g_last_samples in execution order,
// so that report() can write them to the raw CSV.
static std::vector<double> g_last_samples;

static double bench_us(const std::function<void()>& fn, size_t reps,
                       size_t warmup = 50) {
    for (size_t i = 0; i < warmup; i++) fn();

    std::vector<double> times;
    times.reserve(reps);
    for (size_t i = 0; i < reps; i++) {
        auto t0 = Clock::now();
        fn();
        auto t1 = Clock::now();
        times.push_back(Us(t1 - t0).count());
    }
    g_last_samples = times;
    return median(times);
}

int main() {
    mcl_init();

    const size_t REPS = 500;

    // Committee sizes; the threshold is t = (n-1)/2
    std::vector<size_t> n_values = {7, 15, 23, 31, 39, 47, 55, 63};

    KZGPublicKey kzg_pk = KZG_Setup(64);

    G1 g1_base;
    G2 g2_base;
    Fr scalar = random_Fr();
    mcl::bn::mapToG1(g1_base, 1);
    g2_base = BLS_get_h();

    auto bls_kp = BLS_KeyGen();
    std::string msg = "DPSS_bench_micro_test_message";
    G1 sig = BLS_Sign(bls_kp.sk, msg);

    const std::string run_id = env_run_id();
    std::ofstream csv = open_result("micro.csv");
    csv << "operation,parameter,median_us" << std::endl;
    csv << std::fixed << std::setprecision(2);
    std::ofstream raw = open_result("micro_raw.csv");
    raw << "run_id,operation,parameter,sample,us" << std::endl;
    raw << std::fixed << std::setprecision(3);

    std::cout << "=== Microbenchmarks of the cryptographic primitives ===" << std::endl;
    std::cout << std::string(60, '-') << std::endl;
    std::cout << std::setw(30) << std::left << "Operation"
              << std::setw(12) << "Param"
              << std::setw(15) << "Median (us)"
              << std::endl;
    std::cout << std::string(60, '-') << std::endl;

    auto report = [&](const std::string& name, const std::string& param, double us) {
        csv << name << "," << param << "," << us << std::endl;
        for (size_t i = 0; i < g_last_samples.size(); i++)
            raw << run_id << "," << name << "," << param << "," << i << ","
                << g_last_samples[i] << "\n";
        raw.flush();
        std::cout << std::setw(30) << std::left << name
                  << std::setw(12) << param
                  << std::fixed << std::setprecision(2)
                  << std::setw(15) << std::right << us
                  << std::endl;
    };

    // --- Group operations ---
    {
        G1 r;
        double us = bench_us([&]() {
            G1::mul(r, g1_base, scalar);
        }, REPS);
        report("G1 ScalarMul", "-", us);
    }

    {
        G2 r;
        double us = bench_us([&]() {
            G2::mul(r, g2_base, scalar);
        }, REPS);
        report("G2 ScalarMul", "-", us);
    }

    {
        GT e;
        double us = bench_us([&]() {
            mcl::bn::pairing(e, g1_base, g2_base);
        }, REPS);
        report("Pairing", "-", us);
    }

    // --- KZG operations whose cost depends on the degree t ---
    Fr zeta = random_Fr();

    for (size_t n : n_values) {
        size_t t = (n - 1) / 2;
        std::string param = "t=" + std::to_string(t);

        Polynomial poly = random_polynomial(t);

        {
            double us = bench_us([&]() {
                KZG_Commit(kzg_pk, poly);
            }, REPS);
            report("KZG_Commit", param, us);
        }

        {
            double us = bench_us([&]() {
                KZG_ProveDeg(kzg_pk, poly, t);
            }, REPS);
            report("KZG_ProveDeg", param, us);
        }

        {
            double us = bench_us([&]() {
                KZG_Eval(kzg_pk, poly, zeta);
            }, REPS);
            report("KZG_Eval", param, us);
        }
    }

    // --- KZG verification (fixed number of pairings) ---
    {
        Polynomial poly_mid = random_polynomial(15);
        G1 commit_mid = KZG_Commit(kzg_pk, poly_mid);
        auto eval_mid = KZG_Eval(kzg_pk, poly_mid, zeta);
        Fr eta_mid = eval_mid.first;
        G1 w_mid = eval_mid.second;

        double us = bench_us([&]() {
            KZG_VerifyEval(kzg_pk, commit_mid, zeta, eta_mid, w_mid);
        }, REPS);
        report("KZG_VerifyEval", "-", us);
    }
    {
        Polynomial poly_mid = random_polynomial(15);
        G1 commit_mid = KZG_Commit(kzg_pk, poly_mid);
        G1 c_star_mid = KZG_ProveDeg(kzg_pk, poly_mid, 15);

        double us = bench_us([&]() {
            KZG_VerifyDeg(kzg_pk, commit_mid, c_star_mid, 15);
        }, REPS);
        report("KZG_VerifyDeg", "-", us);
    }

    // --- BLS operations ---
    {
        double us = bench_us([&]() {
            BLS_Sign(bls_kp.sk, msg);
        }, REPS);
        report("BLS_Sign", "-", us);
    }

    {
        double us = bench_us([&]() {
            BLS_Verify(bls_kp.pk, msg, sig);
        }, REPS);
        report("BLS_Verify", "-", us);
    }

    {
        double us = bench_us([&]() {
            BLS_GenPoP(bls_kp.sk, bls_kp.pk);
        }, REPS);
        report("BLS_GenPoP", "-", us);
    }

    {
        BLSPoP pop = BLS_GenPoP(bls_kp.sk, bls_kp.pk);
        double us = bench_us([&]() {
            BLS_VerifyPoP(bls_kp.pk, pop);
        }, REPS);
        report("BLS_VerifyPoP", "-", us);
    }

    {
        double us = bench_us([&]() {
            BLS_H(msg);
        }, REPS);
        report("Hash-to-G1", "-", us);
    }

    // BLS_VerifyAgg for k aggregated public keys
    {
        std::vector<size_t> agg_k_values = {4, 7, 10, 13};
        for (size_t k_agg : agg_k_values) {
            std::string param = "k=" + std::to_string(k_agg);

            std::vector<BLSKeyPair> kps(k_agg);
            std::vector<G2> pks(k_agg);
            std::vector<G1> sigs(k_agg);
            for (size_t i = 0; i < k_agg; i++) {
                kps[i] = BLS_KeyGen();
                pks[i] = kps[i].pk;
                sigs[i] = BLS_Sign(kps[i].sk, msg);
            }

            G1 agg_sig = BLS_Agg(sigs);

            double us = bench_us([&]() {
                BLS_VerifyAgg(pks, msg, agg_sig);
            }, REPS);
            report("BLS_VerifyAgg", param, us);
        }
    }

    // --- Lagrange interpolation from t+1 points ---
    for (size_t n : n_values) {
        size_t t = (n - 1) / 2;
        size_t num_points = t + 1;
        std::string param = "n=" + std::to_string(num_points);

        std::vector<Fr> xs(num_points), ys(num_points);
        for (size_t i = 0; i < num_points; i++) {
            xs[i] = int_to_Fr(i + 1);
            ys[i] = random_Fr();
        }

        {
            double us = bench_us([&]() {
                lagrange_interpolate(xs, ys);
            }, REPS);
            report("LagrangeInterp", param, us);
        }

        {
            double us = bench_us([&]() {
                lagrange_eval_at_zero(xs, ys);
            }, REPS);
            report("LagrangeEvalZero", param, us);
        }
    }

    std::cout << std::string(60, '-') << std::endl;
    std::cout << "\nResults written to evaluation/results/micro.csv"
              << " (raw samples: micro_raw.csv)" << std::endl;
    return 0;
}
