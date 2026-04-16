// refresh.cpp
#include "refresh.h"
#include <stdexcept>
#include <algorithm>

// ================================================================
// RefreshConstructor
// ================================================================
RefreshConstructor::RefreshConstructor(const KZGPublicKey& kzg_pk,
                                       size_t t,
                                       const G1& C_s_plus_r)
    : kzg_pk_(kzg_pk), t_(t), C_s_plus_r_(C_s_plus_r) {}

void RefreshConstructor::receiveRec(const RefreshRec& rec) {
    if (received_ids_.count(rec.party_id)) return; // duplicate
    received_.push_back(rec);
    received_ids_.insert(rec.party_id);
}

std::optional<Polynomial> RefreshConstructor::optimisticReconstruct() {
    if (received_.size() < t_ + 2) return std::nullopt;

    // Subset A: first t+1 received
    std::vector<Fr> xs_A, ys_A;
    for (size_t k = 0; k <= t_; k++) {
        xs_A.push_back(int_to_Fr((int64_t)received_[k].party_id));
        ys_A.push_back(received_[k].blinded_share);
    }

    // Subset B: offset by 1 (overlaps A by t points)
    std::vector<Fr> xs_B, ys_B;
    for (size_t k = 1; k <= t_ + 1; k++) {
        xs_B.push_back(int_to_Fr((int64_t)received_[k].party_id));
        ys_B.push_back(received_[k].blinded_share);
    }

    // Fast consistency check: compare f_A(0) vs f_B(0) without building
    // full coefficient vectors.  If they agree, all t+2 shares lie on the
    // same degree-t polynomial, so we do ONE full interpolation to get the
    // polynomial needed for KZG_Eval (witness computation).
    Fr sA = lagrange_eval_at_zero(xs_A, ys_A);
    Fr sB = lagrange_eval_at_zero(xs_B, ys_B);

    if (!(sA == sB)) return std::nullopt;

    // Consistent: interpolate once using subset A.
    return lagrange_interpolate(xs_A, ys_A);
}

std::optional<Polynomial> RefreshConstructor::worstPathReconstruct() {
    std::vector<Fr> valid_xs, valid_ys;

    for (const auto& rec : received_) {
        Fr zeta = int_to_Fr((int64_t)rec.party_id);
        if (KZG_VerifyEval(kzg_pk_, C_s_plus_r_,
                           zeta, rec.blinded_share,
                           rec.blinded_witness)) {
            valid_xs.push_back(zeta);
            valid_ys.push_back(rec.blinded_share);
            if (valid_xs.size() == t_ + 1) {
                return lagrange_interpolate(valid_xs, valid_ys);
            }
        }
    }
    return std::nullopt; // not enough valid shares
}

std::optional<RefreshRef> RefreshConstructor::tryReconstruct() {
    if (received_.size() < t_ + 2) return std::nullopt;

    // Try optimistic path first
    auto poly_opt = optimisticReconstruct();

    // Fall back to worst path
    if (!poly_opt.has_value()) {
        poly_opt = worstPathReconstruct();
    }

    if (!poly_opt.has_value()) return std::nullopt;

    const Polynomial& poly = poly_opt.value();

    // Compute s+r = poly(0) and witness at 0
    Fr zero = int_to_Fr(0);
    auto [s_plus_r, w0] = KZG_Eval(kzg_pk_, poly, zero);

    RefreshRef ref;
    ref.blinded_secret = s_plus_r;
    ref.witness_at_0   = w0;
    return ref;
}

// ================================================================
// RefreshParty
// ================================================================
RefreshParty::RefreshParty(const KZGPublicKey& kzg_pk,
                           size_t my_id,
                           bool is_old,
                           bool is_new)
    : kzg_pk_(kzg_pk), id_(my_id),
      is_old_(is_old), is_new_(is_new) {}

std::optional<RefreshRec> RefreshParty::computeBlindedShare(
    const Fr&  s_i,
    const G1&  w_s_i,
    const Fr&  r_i,
    const G1&  w_r_i)
{
    if (!is_old_) return std::nullopt;

    RefreshRec rec;
    rec.party_id = id_;

    // s'_i = s_i + r_i
    Fr::add(rec.blinded_share, s_i, r_i);

    // w_i([s+r]_t) = w_i([s]_t) * w_i([r]_t)
    G1::add(rec.blinded_witness, w_s_i, w_r_i);

    return rec;
}

RefreshResult RefreshParty::processRef(
    const RefreshRef& ref,
    const G1&  C_s,
    const G1&  C_r,
    const G1&  Chat_r,
    const Fr&  rhat_i,
    const G1&  what_r_i)
{
    RefreshResult result;

    // Derive C([s+r]_t) = C([s]_t) * C([r]_t)
    G1 C_s_plus_r;
    G1::add(C_s_plus_r, C_s, C_r);

    // Verify correctness of broadcasted s+r
    Fr zero = int_to_Fr(0);
    if (!KZG_VerifyEval(kzg_pk_, C_s_plus_r,
                        zero, ref.blinded_secret,
                        ref.witness_at_0)) {
        // Constructor is corrupted
        result.success = false;
        return result;
    }

    result.success = true;

    // New committee: unblind
    if (is_new_) {
        // hat_s_i = (s+r) - rhat_i
        Fr::sub(result.new_share, ref.blinded_secret, rhat_i);

        // C([s]_t') = C([s+r]_t) * C([rhat]_t')^{-1}
        // Note: [s]_t' is defined as the polynomial (s+r) - [rhat]_t'
        // where (s+r) is treated as a constant polynomial
        // C(const_{s+r}) = (s+r) * g1^1 = g1^{s+r}
        // So C([s]_t') = C(const_{s+r}) * C([rhat]_t')^{-1}
        
        // Compute C(const_{s+r}) = (s+r) * g1
        G1 C_const_sr;
        G1::mul(C_const_sr, kzg_pk_.g1Powers[0], ref.blinded_secret);
        
        // C([s]_t') = C(const_{s+r}) * Chat_r^{-1}
        G1 Chat_r_inv;
        G1::neg(Chat_r_inv, Chat_r);
        G1::add(result.C_new, C_const_sr, Chat_r_inv);

        // hat_w_i([s]_t') = w_i(const_{s+r}) * (what_r_i)^{-1}
        // For constant polynomial f(X) = c, the witness at point i is:
        // w_i = g1^{(c - c)/(alpha - i)} = g1^0 = identity
        // Therefore: hat_w_i([s]_t') = identity * what_r_i^{-1} = what_r_i^{-1}
        G1::neg(result.new_witness, what_r_i);
    }

    return result;
}
// ====== END OF FILE: refresh.cpp ======

