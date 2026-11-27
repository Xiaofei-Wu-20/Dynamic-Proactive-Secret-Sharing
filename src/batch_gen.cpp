#include "batch_gen.h"
#include <stdexcept>

// sum_j M[k][j] * vals[j]
static Fr apply_vandermonde_row_Fr(
    const std::vector<std::vector<Fr>>& M,
    size_t k,
    const std::vector<Fr>& vals)
{
    size_t n = vals.size();
    Fr result = int_to_Fr(0);
    for (size_t j = 0; j < n; j++) {
        Fr term;
        Fr::mul(term, M[k][j], vals[j]);
        Fr::add(result, result, term);
    }
    return result;
}

// sum_j M[k][j] * elems[j] in G1
static G1 apply_vandermonde_row_G1(
    const std::vector<std::vector<Fr>>& M,
    size_t k,
    const std::vector<G1>& elems)
{
    size_t n = elems.size();
    G1 result; result.clear();
    for (size_t j = 0; j < n; j++) {
        if (M[k][j].isZero()) continue;
        G1 term;
        G1::mul(term, elems[j], M[k][j]);
        G1::add(result, result, term);
    }
    return result;
}

// ================================================================
// BatchGen_Old
// ================================================================
BatchOutput BatchGen_Old(const BatchInput& input) {
    size_t n_prime = input.n_prime;
    size_t t_prime = input.t_prime;

    if (input.U.size() != n_prime ||
        input.W.size() != n_prime ||
        input.C.size() != n_prime)
        throw std::invalid_argument("BatchGen_Old: input size mismatch");

    if (n_prime <= t_prime)
        throw std::invalid_argument("BatchGen_Old: n' must be > t'");

    size_t out_count = n_prime - t_prime;

    auto M = build_vandermonde(out_count, n_prime);

    BatchOutput out;
    out.count  = out_count;
    out.r.resize(out_count);
    out.w_r.resize(out_count);
    out.C_r.resize(out_count);

    for (size_t k = 0; k < out_count; k++) {
        // r^{(k)}_i = sum_j M[k][j] * u^{(j)}_i
        out.r[k] = apply_vandermonde_row_Fr(M, k, input.U);

        // w^{(k)}_i = prod_j (w^{(j)}_i)^{M[k][j]}
        out.w_r[k] = apply_vandermonde_row_G1(M, k, input.W);

        // C([r^{(k)}]_t) = prod_j C([u^{(j)}]_t)^{M[k][j]}
        out.C_r[k] = apply_vandermonde_row_G1(M, k, input.C);
    }

    return out;
}

// ================================================================
// BatchGen_New
// ================================================================
BatchOutput BatchGen_New(const BatchInput& input) {
    size_t n_prime = input.n_prime;
    size_t t_prime = input.t_prime;

    if (input.Uhat.size() != n_prime ||
        input.What.size() != n_prime ||
        input.Chat.size() != n_prime)
        throw std::invalid_argument("BatchGen_New: input size mismatch");

    if (n_prime <= t_prime)
        throw std::invalid_argument("BatchGen_New: n' must be > t'");

    size_t out_count = n_prime - t_prime;

    auto M = build_vandermonde(out_count, n_prime);

    BatchOutput out;
    out.count    = out_count;
    out.rhat.resize(out_count);
    out.what_r.resize(out_count);
    out.Chat_r.resize(out_count);

    for (size_t k = 0; k < out_count; k++) {
        out.rhat[k]   = apply_vandermonde_row_Fr(M, k, input.Uhat);
        out.what_r[k] = apply_vandermonde_row_G1(M, k, input.What);
        out.Chat_r[k] = apply_vandermonde_row_G1(M, k, input.Chat);
    }

    // The commitments C([u^{(j)}]_t) are public, so a party of the new
    // committee derives C_r without holding old-side shares.
    if (!input.C.empty()) {
        if (input.C.size() != n_prime)
            throw std::invalid_argument("BatchGen_New: C size mismatch");
        out.C_r.resize(out_count);
        for (size_t k = 0; k < out_count; k++)
            out.C_r[k] = apply_vandermonde_row_G1(M, k, input.C);
    }

    return out;
}
