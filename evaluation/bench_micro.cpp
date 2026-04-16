// evaluation/bench_micro.cpp
// Experiment 4: Micro-benchmarks for underlying cryptographic primitives
//
// Measures: G1/G2 scalar multiplication, pairing, KZG operations, BLS operations,
//           Lagrange interpolation / evaluation at zero.
//
// KZG operations that scale with t (Commit, ProveDeg, Eval) are measured
// for ALL 8 threshold values t ∈ {3,7,11,15,19,23,27,31} corresponding
// to n ∈ {7,15,23,31,39,47,55,63}.
//
// KZG verification operations (VerifyEval, VerifyDeg) are constant-time
// (fixed number of pairings), so they are measured once.
//
// Lagrange operations are measured for all 8 point counts (t+1).
//
// Output: results/micro.csv

#include "kzg.h"
#include "bls.h"
#include "utils.h"
#include <chrono>
#include <iostream>
#include <fstream>
#include <iomanip>
#include <vector>
#include <algorithm>
#include <functional>

using Clock = std::chrono::high_resolution_clock;
using Ms    = std::chrono::duration<double, std::milli>;
using Us    = std::chrono::duration<double, std::micro>;

// ----------------------------------------------------------------
// Benchmark helper: run fn REPS times, return median time in microseconds
// ----------------------------------------------------------------
double bench_us(std::function<void()> fn, size_t reps, size_t warmup = 50) {
    // Warmup
    for (size_t i = 0; i < warmup; i++) fn();

    std::vector<double> times;
    times.reserve(reps);
    for (size_t i = 0; i < reps; i++) {
        auto t0 = Clock::now();
        fn();
        auto t1 = Clock::now();
        times.push_back(Us(t1 - t0).count());
    }
    std::sort(times.begin(), times.end());
    size_t mid = times.size() / 2;
    if (times.size() % 2 == 0)
        return (times[mid - 1] + times[mid]) / 2.0;
    return times[mid];
}

int main() {
    mcl_init();

    const size_t REPS = 500;

    // n values and corresponding t values
    std::vector<size_t> n_values = {7, 15, 23, 31, 39, 47, 55, 63};
    // t = (n-1)/2 → {3, 7, 11, 15, 19, 23, 27, 31}

    // DPSS.Setup: KZG params for max degree
    std::cout << "Setting up KZG params (D=64)..." << std::flush;
    auto kzg_params = KZG_Setup(64);
    std::cout << " done" << std::endl;

    // Pre-generate test data
    G1 g1_base;
    G2 g2_base;
    Fr scalar = random_Fr();
    mcl::bn::mapToG1(g1_base, 1);  // deterministic G1 point
    g2_base = BLS_get_h();          // deterministic G2 point

    // BLS test data
    auto bls_kp = BLS_KeyGen();
    std::string msg = "DPSS_bench_micro_test_message";
    G1 sig = BLS_Sign(bls_kp.sk, msg);

    // Open CSV
    std::ofstream csv("evaluation/results/micro.csv");
    csv << "operation,parameter,median_us" << std::endl;
    csv << std::fixed << std::setprecision(2);

    std::cout << "\n=== Experiment 4: DPSS Micro-Benchmarks ===" << std::endl;
    std::cout << std::string(60, '-') << std::endl;
    std::cout << std::setw(30) << std::left << "Operation"
              << std::setw(12) << "Param"
              << std::setw(15) << "Median (μs)"
              << std::endl;
    std::cout << std::string(60, '-') << std::endl;

    auto report = [&](const std::string& name, const std::string& param, double us) {
        csv << name << "," << param << "," << us << std::endl;
        std::cout << std::setw(30) << std::left << name
                  << std::setw(12) << param
                  << std::fixed << std::setprecision(2)
                  << std::setw(15) << std::right << us
                  << std::endl;
    };

    // ================================================================
    // 1. Group operations (constant, independent of t)
    // ================================================================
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

    // ================================================================
    // 2. KZG operations that scale with t
    //    Measured for all 8 threshold values
    // ================================================================
    Fr zeta = random_Fr();

    for (size_t n : n_values) {
        size_t t = (n - 1) / 2;
        std::string param = "t=" + std::to_string(t);

        Polynomial poly = random_polynomial(t);

        // KZG_Commit
        {
            double us = bench_us([&]() {
                KZG_Commit(kzg_params.pk, poly);
            }, REPS);
            report("KZG_Commit", param, us);
        }

        // KZG_ProveDeg
        {
            double us = bench_us([&]() {
                KZG_ProveDeg(kzg_params.pk, poly, t);
            }, REPS);
            report("KZG_ProveDeg", param, us);
        }

        // KZG_Eval
        {
            double us = bench_us([&]() {
                KZG_Eval(kzg_params.pk, poly, zeta);
            }, REPS);
            report("KZG_Eval", param, us);
        }
    }

    // ================================================================
    // 3. KZG verification operations (constant, independent of t)
    //    Only involve a fixed number of pairings
    // ================================================================
    {
        // Use t=15 (mid-range) for verification test data
        Polynomial poly_mid = random_polynomial(15);
        G1 commit_mid = KZG_Commit(kzg_params.pk, poly_mid);
        auto eval_mid = KZG_Eval(kzg_params.pk, poly_mid, zeta);
        Fr eta_mid = eval_mid.first;
        G1 w_mid = eval_mid.second;

        double us = bench_us([&]() {
            KZG_VerifyEval(kzg_params.pk, commit_mid, zeta, eta_mid, w_mid);
        }, REPS);
        report("KZG_VerifyEval", "-", us);
    }
    {
        Polynomial poly_mid = random_polynomial(15);
        G1 commit_mid = KZG_Commit(kzg_params.pk, poly_mid);
        G1 c_star_mid = KZG_ProveDeg(kzg_params.pk, poly_mid, 15);

        double us = bench_us([&]() {
            KZG_VerifyDeg(kzg_params.pk, commit_mid, c_star_mid, 15);
        }, REPS);
        report("KZG_VerifyDeg", "-", us);
    }

    // ================================================================
    // 4. BLS operations (constant, independent of t)
    // ================================================================

    // BLS_Sign (hash-to-G1 + scalar mul)
    {
        double us = bench_us([&]() {
            BLS_Sign(bls_kp.sk, msg);
        }, REPS);
        report("BLS_Sign", "-", us);
    }

    // BLS_Verify (2 pairings)
    {
        double us = bench_us([&]() {
            BLS_Verify(bls_kp.pk, msg, sig);
        }, REPS);
        report("BLS_Verify", "-", us);
    }

    // BLS_GenPoP
    {
        double us = bench_us([&]() {
            BLS_GenPoP(bls_kp.sk, bls_kp.pk);
        }, REPS);
        report("BLS_GenPoP", "-", us);
    }

    // BLS_VerifyPoP
    {
        BLSPoP pop = BLS_GenPoP(bls_kp.sk, bls_kp.pk);
        double us = bench_us([&]() {
            BLS_VerifyPoP(bls_kp.pk, pop);
        }, REPS);
        report("BLS_VerifyPoP", "-", us);
    }

    // Hash-to-G1
    {
        double us = bench_us([&]() {
            BLS_H(msg);
        }, REPS);
        report("Hash-to-G1", "-", us);
    }

    // BLS_VerifyAgg — scales with number of public keys
    // k = number of signers (public keys) in the aggregated signature.
    // In the DPSS scheme, k = |C_set|, where n-t ≤ k ≤ n.
    {
        std::vector<size_t> agg_k_values = {4, 7, 10, 13};
        for (size_t k_agg : agg_k_values) {
            std::string param = "k=" + std::to_string(k_agg);

            // Generate k_agg key pairs
            std::vector<BLSKeyPair> kps(k_agg);
            std::vector<G2> pks(k_agg);
            std::vector<G1> sigs(k_agg);
            for (size_t i = 0; i < k_agg; i++) {
                kps[i] = BLS_KeyGen();
                pks[i] = kps[i].pk;
                sigs[i] = BLS_Sign(kps[i].sk, msg);
            }

            // Aggregate signatures
            G1 agg_sig = BLS_Agg(sigs);

            double us = bench_us([&]() {
                BLS_VerifyAgg(pks, msg, agg_sig);
            }, REPS);
            report("BLS_VerifyAgg", param, us);
        }
    }

    // ================================================================
    // 5. Lagrange operations — measured for all 8 point counts (t+1)
    //    In DPSS, Lagrange interpolation uses t+1 points.
    // ================================================================
    for (size_t n : n_values) {
        size_t t = (n - 1) / 2;
        size_t num_points = t + 1;
        std::string param = "n=" + std::to_string(num_points);

        std::vector<Fr> xs(num_points), ys(num_points);
        for (size_t i = 0; i < num_points; i++) {
            xs[i] = int_to_Fr(i + 1);
            ys[i] = random_Fr();
        }

        // Lagrange interpolation
        {
            double us = bench_us([&]() {
                lagrange_interpolate(xs, ys);
            }, REPS);
            report("LagrangeInterp", param, us);
        }

        // Lagrange eval at zero (optimized)
        {
            double us = bench_us([&]() {
                lagrange_eval_at_zero(xs, ys);
            }, REPS);
            report("LagrangeEvalZero", param, us);
        }
    }

    csv.close();
    std::cout << std::string(60, '-') << std::endl;
    std::cout << "\nResults written to evaluation/results/micro.csv" << std::endl;
    return 0;
}
