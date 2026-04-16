// tests/bench_lagrange.cpp
// Benchmark: lagrange_interpolate+poly_eval(0) vs lagrange_eval_at_zero
// Usage: ./bench_lagrange
#include "kzg.h"
#include "utils.h"
#include <iostream>
#include <chrono>
#include <vector>

using Clock = std::chrono::high_resolution_clock;
using Ms    = std::chrono::duration<double, std::milli>;

// Returns elapsed milliseconds for REPS calls
template<typename Fn>
double bench(Fn fn, size_t reps) {
    auto t0 = Clock::now();
    for (size_t i = 0; i < reps; i++) fn();
    auto t1 = Clock::now();
    return Ms(t1 - t0).count();
}

int main() {
    mcl_init();

    // Threshold values to test (t+1 points used)
    std::vector<size_t> thresholds = {2, 4, 8, 16, 32};
    const size_t REPS = 200;

    std::cout << "Benchmark: lagrange_interpolate+poly_eval(0)  vs  lagrange_eval_at_zero\n";
    std::cout << "Repetitions per measurement: " << REPS << "\n\n";
    std::cout << std::string(72, '-') << "\n";
    std::cout << "  t   | points | interp+eval (ms) | eval_at_zero (ms) | speedup\n";
    std::cout << std::string(72, '-') << "\n";

    Fr zero = int_to_Fr(0);

    for (size_t t : thresholds) {
        size_t n = t + 1;  // minimum points needed

        // Build fixed xs, ys for this t
        Polynomial f = random_polynomial(t);
        std::vector<Fr> xs(n), ys(n);
        for (size_t i = 0; i < n; i++) {
            xs[i] = int_to_Fr((int64_t)(i + 1));
            ys[i] = poly_eval(f, xs[i]);
        }

        // Method A: full interpolation then eval at 0
        double ms_A = bench([&]() {
            Polynomial p = lagrange_interpolate(xs, ys);
            Fr s = poly_eval(p, zero);
            (void)s;
        }, REPS);

        // Method B: direct eval at zero
        double ms_B = bench([&]() {
            Fr s = lagrange_eval_at_zero(xs, ys);
            (void)s;
        }, REPS);

        // Verify both give same result
        Polynomial p_check = lagrange_interpolate(xs, ys);
        Fr sA = poly_eval(p_check, zero);
        Fr sB = lagrange_eval_at_zero(xs, ys);
        if (!(sA == sB)) {
            std::cerr << "MISMATCH at t=" << t << "\n";
            return 1;
        }

        double speedup = ms_A / ms_B;
        std::printf("  %-3zu | %-6zu | %16.3f | %17.3f | %.2fx\n",
                    t, n, ms_A, ms_B, speedup);
    }

    std::cout << std::string(72, '-') << "\n";
    std::cout << "\nAll results verified correct.\n";
    return 0;
}
