// kzg.cpp
#include "kzg.h"
#include <stdexcept>
#include <cassert>

// ================================================================
// Setup
// ================================================================
KZGParams KZG_Setup(size_t D) {
    KZGParams params;
    params.pk.D = D;
    params.sk.alpha = random_nonzero_Fr();

    G1 g1; G2 g2;
    hashAndMapToG1(g1, "DPSS_KZG_G1", 11);
    hashAndMapToG2(g2, "DPSS_KZG_G2", 11);

    params.pk.g1Powers.resize(D + 1);
    params.pk.g2Powers.resize(D + 1);

    Fr alphaPow = int_to_Fr(1);
    for (size_t j = 0; j <= D; j++) {
        G1::mul(params.pk.g1Powers[j], g1, alphaPow);
        G2::mul(params.pk.g2Powers[j], g2, alphaPow);
        Fr::mul(alphaPow, alphaPow, params.sk.alpha);
    }
    // Destroy toxic waste: alpha must not persist after Setup.
    // Any party who learns alpha can forge arbitrary KZG proofs.
    params.sk.alpha = int_to_Fr(0);
    return params;
}

// ================================================================
// Commit
// ================================================================
G1 KZG_Commit(const KZGPublicKey& pk, const Polynomial& f) {
    G1 C; C.clear();
    if (f.empty()) return C;
    if (poly_degree(f) > pk.D)
        throw std::invalid_argument("KZG_Commit: degree exceeds D");
    for (size_t j = 0; j < f.size(); j++) {
        if (f[j].isZero()) continue;
        G1 term;
        G1::mul(term, pk.g1Powers[j], f[j]);
        G1::add(C, C, term);
    }
    return C;
}

// ================================================================
// ProveDeg
// ================================================================
G1 KZG_ProveDeg(const KZGPublicKey& pk, const Polynomial& f, size_t d) {
    if (d > pk.D)
        throw std::invalid_argument("KZG_ProveDeg: d > D");
    if (poly_degree(f) > d)
        throw std::invalid_argument("KZG_ProveDeg: actual degree > claimed d");

    size_t shift = pk.D - d;
    Polynomial f_star(shift + f.size(), int_to_Fr(0));
    for (size_t j = 0; j < f.size(); j++)
        f_star[j + shift] = f[j];

    return KZG_Commit(pk, f_star);
}

// ================================================================
// VerifyDeg
//
// Optimisation: merge two pairings into one millerLoop + finalExp.
// e(C, g2^shift) == e(C_star, g2^0)
// Equivalent to: finalExp(millerLoop(C, g2^shift) * millerLoop(-C_star, g2)) == 1
// ================================================================
bool KZG_VerifyDeg(const KZGPublicKey& pk, const G1& C, const G1& C_star, size_t d) {
    if (d > pk.D) return false;
    size_t shift = pk.D - d;

    G1 neg_C_star;
    G1::neg(neg_C_star, C_star);

    GT ml1, ml2, prod;
    millerLoop(ml1, C,          pk.g2Powers[shift]);
    millerLoop(ml2, neg_C_star, pk.g2Powers[0]);
    GT::mul(prod, ml1, ml2);

    GT result;
    finalExp(result, prod);
    return result.isOne();
}

// ================================================================
// Eval
// ================================================================
std::pair<Fr, G1> KZG_Eval(const KZGPublicKey& pk, const Polynomial& f, const Fr& zeta) {
    Fr eta = poly_eval(f, zeta);
    Polynomial q = poly_divide_linear(f, zeta, eta);
    G1 w = KZG_Commit(pk, q);
    return {eta, w};
}

// ================================================================
// VerifyEval
//
// Optimisation: merge two pairings into one millerLoop + finalExp.
// e(C - eta*g1, g2) == e(w, g2^alpha - zeta*g2)
// Equivalent to: finalExp(millerLoop(C-eta*g1, g2) * millerLoop(-w, g2^alpha-zeta*g2)) == 1
// Saves ~40% pairing time (only one finalExp required).
// ================================================================
bool KZG_VerifyEval(const KZGPublicKey& pk, const G1& C,
                    const Fr& zeta, const Fr& eta, const G1& w) {
    // lhs_base = C - eta*g1
    G1 eta_g1;
    G1::mul(eta_g1, pk.g1Powers[0], eta);
    G1 lhs_base;
    G1::sub(lhs_base, C, eta_g1);

    // rhs_base = g2^{alpha} - zeta*g2
    G2 zeta_g2;
    G2::mul(zeta_g2, pk.g2Powers[0], zeta);
    G2 rhs_base;
    G2::sub(rhs_base, pk.g2Powers[1], zeta_g2);

    // Negate w to combine into single finalExp
    G1 neg_w;
    G1::neg(neg_w, w);

    GT ml1, ml2, prod;
    millerLoop(ml1, lhs_base, pk.g2Powers[0]);
    millerLoop(ml2, neg_w,    rhs_base);
    GT::mul(prod, ml1, ml2);

    GT result;
    finalExp(result, prod);
    return result.isOne();
}

// ================================================================
// Homomorphic helpers
// ================================================================
G1 KZG_CommitLinearComb(const std::vector<G1>& commits, const std::vector<Fr>& coeffs) {
    if (commits.size() != coeffs.size())
        throw std::invalid_argument("KZG_CommitLinearComb: size mismatch");
    G1 result; result.clear();
    for (size_t k = 0; k < commits.size(); k++) {
        if (coeffs[k].isZero()) continue;
        G1 term;
        G1::mul(term, commits[k], coeffs[k]);
        G1::add(result, result, term);
    }
    return result;
}

G1 KZG_WitnessLinearComb(const std::vector<G1>& witnesses, const std::vector<Fr>& coeffs) {
    return KZG_CommitLinearComb(witnesses, coeffs);
}

// ================================================================
// Polynomial arithmetic
// ================================================================
Fr poly_eval(const Polynomial& f, const Fr& x) {
    if (f.empty()) return int_to_Fr(0);
    Fr result = f.back();
    for (int i = (int)f.size() - 2; i >= 0; i--) {
        Fr::mul(result, result, x);
        Fr::add(result, result, f[i]);
    }
    return result;
}

Polynomial poly_add(const Polynomial& f1, const Polynomial& f2) {
    size_t len = std::max(f1.size(), f2.size());
    Polynomial r(len, int_to_Fr(0));
    for (size_t i = 0; i < f1.size(); i++) Fr::add(r[i], r[i], f1[i]);
    for (size_t i = 0; i < f2.size(); i++) Fr::add(r[i], r[i], f2[i]);
    return r;
}

Polynomial poly_sub(const Polynomial& f1, const Polynomial& f2) {
    size_t len = std::max(f1.size(), f2.size());
    Polynomial r(len, int_to_Fr(0));
    for (size_t i = 0; i < f1.size(); i++) Fr::add(r[i], r[i], f1[i]);
    for (size_t i = 0; i < f2.size(); i++) Fr::sub(r[i], r[i], f2[i]);
    return r;
}

Polynomial poly_scalar_mul(const Polynomial& f, const Fr& c) {
    Polynomial r(f.size());
    for (size_t i = 0; i < f.size(); i++) Fr::mul(r[i], f[i], c);
    return r;
}

// Synthetic division: (f(X) - eta) / (X - zeta)
Polynomial poly_divide_linear(const Polynomial& f, const Fr& zeta, const Fr& eta) {
    if (f.empty()) return {};
    Polynomial h = f;
    Fr::sub(h[0], h[0], eta);

    int n = (int)h.size() - 1;
    if (n <= 0) return {};

    Polynomial q(n, int_to_Fr(0));
    q[n - 1] = h[n];
    for (int k = n - 2; k >= 0; k--) {
        Fr term;
        Fr::mul(term, zeta, q[k + 1]);
        Fr::add(q[k], h[k + 1], term);
    }
    return q;
}

Polynomial lagrange_interpolate(const std::vector<Fr>& xs, const std::vector<Fr>& ys) {
    size_t n = xs.size();
    if (n == 0) return {};
    if (n != ys.size())
        throw std::invalid_argument("lagrange_interpolate: size mismatch");

    Polynomial result(n, int_to_Fr(0));

    for (size_t i = 0; i < n; i++) {
        // Compute barycentric weight: denom = prod_{j!=i}(x_i - x_j)
        Fr denom = int_to_Fr(1);
        for (size_t j = 0; j < n; j++) {
            if (j == i) continue;
            Fr diff;
            Fr::sub(diff, xs[i], xs[j]);
            Fr::mul(denom, denom, diff);
        }
        Fr denom_inv;
        Fr::inv(denom_inv, denom);

        Fr coeff; // y_i / denom
        Fr::mul(coeff, ys[i], denom_inv);

        // Build numerator poly: prod_{j!=i} (X - x_j)
        Polynomial num = {int_to_Fr(1)}; // start with 1
        for (size_t j = 0; j < n; j++) {
            if (j == i) continue;
            // multiply by (X - x_j)
            Polynomial factor(2, int_to_Fr(0));
            Fr::neg(factor[0], xs[j]); // -x_j
            factor[1] = int_to_Fr(1);  // X
            // num = num * factor
            Polynomial tmp(num.size() + 1, int_to_Fr(0));
            for (size_t a = 0; a < num.size(); a++) {
                Fr t0, t1;
                Fr::mul(t0, num[a], factor[0]);
                Fr::mul(t1, num[a], factor[1]);
                Fr::add(tmp[a],   tmp[a],   t0);
                Fr::add(tmp[a+1], tmp[a+1], t1);
            }
            num = tmp;
        }

        // result += coeff * num
        for (size_t j = 0; j < num.size(); j++) {
            Fr term;
            Fr::mul(term, coeff, num[j]);
            Fr::add(result[j], result[j], term);
        }
    }
    return result;
}

Polynomial random_polynomial(size_t degree) {
    Polynomial f(degree + 1);
    for (size_t i = 0; i <= degree; i++)
        f[i].setByCSPRNG();
    // Ensure leading coefficient is non-zero
    while (f[degree].isZero())
        f[degree].setByCSPRNG();
    return f;
}

size_t poly_degree(const Polynomial& f) {
    if (f.empty()) return 0;
    size_t d = f.size() - 1;
    while (d > 0 && f[d].isZero()) d--;
    return d;
}

bool poly_equal(const Polynomial& f1, const Polynomial& f2) {
    size_t len = std::max(f1.size(), f2.size());
    Fr zero = int_to_Fr(0);
    for (size_t i = 0; i < len; i++) {
        const Fr& a = (i < f1.size()) ? f1[i] : zero;
        const Fr& b = (i < f2.size()) ? f2[i] : zero;
        if (a != b) return false;
    }
    return true;
}

// ================================================================
// lagrange_eval_at_zero
//
// Optimisation: Montgomery batch-inversion trick reduces n Fr::inv
// calls to 1 Fr::inv + 3(n-1) Fr::mul calls.
//
// Algorithm:
//   1. Compute denom_i = prod_{j!=i}(x_i - x_j) and
//      num_i = prod_{j!=i}(-x_j) for each i.
//   2. Use prefix/suffix products + one inversion to batch-invert
//      all denom_i values.
//   3. Accumulate y_i * num_i * denom_inv_i.
//
// Total cost: O(n^2) multiplications + 1 inversion (vs. n inversions).
// ================================================================
Fr lagrange_eval_at_zero(const std::vector<Fr>& xs, const std::vector<Fr>& ys) {
    size_t n = xs.size();
    if (n == 0) return int_to_Fr(0);
    if (n != ys.size())
        throw std::invalid_argument("lagrange_eval_at_zero: size mismatch");

    // Trivial case: single point
    if (n == 1) return ys[0];

    // Step 1: Compute num_i = prod_{j!=i}(-x_j) and denom_i = prod_{j!=i}(x_i - x_j)
    std::vector<Fr> nums(n), denoms(n);
    for (size_t i = 0; i < n; i++) {
        Fr num   = int_to_Fr(1);
        Fr denom = int_to_Fr(1);
        for (size_t j = 0; j < n; j++) {
            if (j == i) continue;
            Fr neg_xj;
            Fr::neg(neg_xj, xs[j]);
            Fr::mul(num, num, neg_xj);

            Fr diff;
            Fr::sub(diff, xs[i], xs[j]);
            Fr::mul(denom, denom, diff);
        }
        nums[i]   = num;
        denoms[i] = denom;
    }

    // Step 2: Montgomery batch inversion
    // prefix[i] = denom[0] * denom[1] * ... * denom[i]
    std::vector<Fr> prefix(n);
    prefix[0] = denoms[0];
    for (size_t i = 1; i < n; i++)
        Fr::mul(prefix[i], prefix[i-1], denoms[i]);

    // Single inversion: inv_all = 1 / (denom[0]*...*denom[n-1])
    Fr inv_all;
    Fr::inv(inv_all, prefix[n-1]);

    // Recover each denom_inv[i] right-to-left using the prefix products.
    std::vector<Fr> denom_invs(n);
    for (size_t i = n - 1; i > 0; i--) {
        // denom_invs[i] = inv_all * prefix[i-1]
        Fr::mul(denom_invs[i], inv_all, prefix[i-1]);
        // Shrink inv_all to the inverse of the first i denominators.
        Fr::mul(inv_all, inv_all, denoms[i]);
    }
    denom_invs[0] = inv_all;

    // Step 3: Accumulate
    Fr result = int_to_Fr(0);
    for (size_t i = 0; i < n; i++) {
        Fr Li0, term;
        Fr::mul(Li0, nums[i], denom_invs[i]);
        Fr::mul(term, ys[i], Li0);
        Fr::add(result, result, term);
    }

    return result;
}
// ====== END OF FILE: kzg.cpp ======
