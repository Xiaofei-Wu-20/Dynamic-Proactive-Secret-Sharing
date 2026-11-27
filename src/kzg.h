#pragma once
#include "utils.h"
#include <utility>

using Polynomial = std::vector<Fr>;

// Public parameters of the KZG polynomial commitment scheme.
struct KZGPublicKey {
    std::vector<G1> g1Powers;  // g1^{alpha^j}, j = 0..D
    std::vector<G2> g2Powers;  // g2^{alpha^j}, j = 0..D
    size_t D;
};

// Samples the trapdoor alpha locally and discards it on return. A deployment
// would obtain the parameters from a setup ceremony instead.
KZGPublicKey KZG_Setup(size_t D);

G1   KZG_Commit(const KZGPublicKey& pk, const Polynomial& f);
G1   KZG_ProveDeg(const KZGPublicKey& pk, const Polynomial& f, size_t d);
bool KZG_VerifyDeg(const KZGPublicKey& pk, const G1& C, const G1& C_star, size_t d);
std::pair<Fr, G1> KZG_Eval(const KZGPublicKey& pk, const Polynomial& f, const Fr& zeta);
bool KZG_VerifyEval(const KZGPublicKey& pk, const G1& C,
                    const Fr& zeta, const Fr& eta, const G1& w);

// Commitment to sum_k c_k * f_k from the commitments to the f_k. The same
// combination applied to evaluation witnesses yields the combined witness.
G1 KZG_CommitLinearComb(const std::vector<G1>& commits, const std::vector<Fr>& coeffs);

Fr         poly_eval(const Polynomial& f, const Fr& x);
Polynomial poly_add(const Polynomial& f1, const Polynomial& f2);
Polynomial poly_sub(const Polynomial& f1, const Polynomial& f2);
Polynomial poly_scalar_mul(const Polynomial& f, const Fr& c);
// (f(X) - eta) / (X - zeta)
Polynomial poly_divide_linear(const Polynomial& f, const Fr& zeta, const Fr& eta);
Polynomial lagrange_interpolate(const std::vector<Fr>& xs, const std::vector<Fr>& ys);
Polynomial random_polynomial(size_t degree);
size_t     poly_degree(const Polynomial& f);
bool       poly_equal(const Polynomial& f1, const Polynomial& f2);

// Value at 0 of the polynomial through (xs[i], ys[i]), computed without
// building the coefficient vector.
Fr lagrange_eval_at_zero(const std::vector<Fr>& xs, const std::vector<Fr>& ys);
