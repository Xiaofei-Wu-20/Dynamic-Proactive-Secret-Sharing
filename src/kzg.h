// kzg.h
#pragma once
#include "utils.h"

using Polynomial = std::vector<Fr>;

// ----------------------------------------------------------------
// KZG Structured Reference String
// ----------------------------------------------------------------
struct KZGPublicKey {
    std::vector<G1> g1Powers; // g1^{alpha^j}, j=0..D
    std::vector<G2> g2Powers; // g2^{alpha^j}, j=0..D
    size_t D;
};

struct KZGSecretKey {
    Fr alpha;
    // TODO(production): destroy after Setup
};

struct KZGParams {
    KZGPublicKey pk;
    KZGSecretKey sk;
};

// ----------------------------------------------------------------
// Setup / Commit / ProveDeg / VerifyDeg / Eval / VerifyEval
// ----------------------------------------------------------------
KZGParams   KZG_Setup(size_t D);
G1          KZG_Commit(const KZGPublicKey& pk, const Polynomial& f);
G1          KZG_ProveDeg(const KZGPublicKey& pk, const Polynomial& f, size_t d);
bool        KZG_VerifyDeg(const KZGPublicKey& pk, const G1& C, const G1& C_star, size_t d);
std::pair<Fr,G1> KZG_Eval(const KZGPublicKey& pk, const Polynomial& f, const Fr& zeta);
bool        KZG_VerifyEval(const KZGPublicKey& pk, const G1& C,
                           const Fr& zeta, const Fr& eta, const G1& w);

// ----------------------------------------------------------------
// Homomorphic helpers
// ----------------------------------------------------------------
// C(sum c_k * f_k) = prod C(f_k)^{c_k}
G1 KZG_CommitLinearComb(const std::vector<G1>& commits, const std::vector<Fr>& coeffs);
G1 KZG_WitnessLinearComb(const std::vector<G1>& witnesses, const std::vector<Fr>& coeffs);

// ----------------------------------------------------------------
// Polynomial arithmetic
// ----------------------------------------------------------------
Fr         poly_eval(const Polynomial& f, const Fr& x);
Polynomial poly_add(const Polynomial& f1, const Polynomial& f2);
Polynomial poly_sub(const Polynomial& f1, const Polynomial& f2);
Polynomial poly_scalar_mul(const Polynomial& f, const Fr& c);
Polynomial poly_divide_linear(const Polynomial& f, const Fr& zeta, const Fr& eta);
Polynomial lagrange_interpolate(const std::vector<Fr>& xs, const std::vector<Fr>& ys);
Polynomial random_polynomial(size_t degree);
size_t     poly_degree(const Polynomial& f);
bool       poly_equal(const Polynomial& f1, const Polynomial& f2);

// Evaluate the unique degree-(n-1) polynomial through (xs[i], ys[i]) at x=0
// without constructing the full coefficient vector.
// Cost: O(n^2) field multiplications (same asymptotic as full interpolation,
// but ~2x fewer operations and zero memory allocation for coefficients).
Fr lagrange_eval_at_zero(const std::vector<Fr>& xs, const std::vector<Fr>& ys);
