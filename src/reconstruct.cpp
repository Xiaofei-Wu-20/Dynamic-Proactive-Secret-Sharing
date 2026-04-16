// reconstruct.cpp
#include "reconstruct.h"
#include <stdexcept>

// ================================================================
// Reconstructor
// ================================================================
Reconstructor::Reconstructor(const KZGPublicKey& kzg_pk,
                             size_t t_prime,
                             const G1& C_s)
    : kzg_pk_(kzg_pk), t_prime_(t_prime), C_s_(C_s) {}

void Reconstructor::receiveShare(const ReconRec& rec) {
    if (received_ids_.count(rec.party_id)) return;
    received_.push_back(rec);
    received_ids_.insert(rec.party_id);
}

std::optional<Fr> Reconstructor::optimisticReconstruct() {
    if (received_.size() < t_prime_ + 2) return std::nullopt;

    // Subset A: first t'+1 shares
    std::vector<Fr> xs_A, ys_A;
    for (size_t k = 0; k <= t_prime_; k++) {
        xs_A.push_back(int_to_Fr((int64_t)received_[k].party_id));
        ys_A.push_back(received_[k].share);
    }

    // Subset B: offset by 1 (overlapping with A by t' points)
    std::vector<Fr> xs_B, ys_B;
    for (size_t k = 1; k <= t_prime_ + 1; k++) {
        xs_B.push_back(int_to_Fr((int64_t)received_[k].party_id));
        ys_B.push_back(received_[k].share);
    }

    // Directly evaluate both subsets at x=0 without building full polynomials.
    // If both agree, all t'+2 shares lie on the same degree-t' polynomial,
    // so no corruption is present and the result is correct.
    Fr sA = lagrange_eval_at_zero(xs_A, ys_A);
    Fr sB = lagrange_eval_at_zero(xs_B, ys_B);

    if (sA == sB) return sA;
    return std::nullopt;
}

std::optional<Fr> Reconstructor::worstPathReconstruct() {
    std::vector<Fr> valid_xs, valid_ys;

    for (const auto& rec : received_) {
        Fr zeta = int_to_Fr((int64_t)rec.party_id);
        if (KZG_VerifyEval(kzg_pk_, C_s_,
                           zeta, rec.share, rec.witness)) {
            valid_xs.push_back(zeta);
            valid_ys.push_back(rec.share);
            if (valid_xs.size() == t_prime_ + 1) {
                // Directly evaluate at x=0; no need for the full polynomial.
                return lagrange_eval_at_zero(valid_xs, valid_ys);
            }
        }
    }
    return std::nullopt;
}

std::optional<ReconResult> Reconstructor::tryReconstruct() {
    // 11.8: Return cached result immediately on repeated calls.
    if (cached_result_.has_value()) return cached_result_;

    // Need at least t'+1 shares to attempt worst-path reconstruction.
    if (received_.size() < t_prime_ + 1) return std::nullopt;

    ReconResult result;

    // Try optimistic path first (requires t'+2 shares, O(t) cost).
    // In the common case (no corruptions), this succeeds quickly.
    auto s_opt = optimisticReconstruct();

    // Fall back to worst path (requires t'+1 valid shares, O(t^2) cost).
    // This handles the n=2t+1 minimum configuration where only t+1 honest
    // parties exist, as well as cases where corrupted shares cause the
    // optimistic check to fail.
    if (!s_opt.has_value()) {
        s_opt = worstPathReconstruct();
    }

    if (!s_opt.has_value()) {
        result.success = false;
        return result;
    }

    result.success = true;
    result.secret  = s_opt.value();

    // Cache so subsequent calls skip all interpolation work.
    cached_result_ = result;
    return cached_result_;
}
// ====== END OF FILE: reconstruct.cpp ======
