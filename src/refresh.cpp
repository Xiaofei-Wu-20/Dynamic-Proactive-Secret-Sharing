#include "refresh.h"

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

Polynomial RefreshConstructor::reconstructCandidate() const {
    std::vector<Fr> xs, ys;
    xs.reserve(t_ + 1);
    ys.reserve(t_ + 1);
    for (size_t k = 0; k <= t_; k++) {
        xs.push_back(int_to_Fr((int64_t)received_[k].party_id));
        ys.push_back(received_[k].blinded_share);
    }
    return lagrange_interpolate(xs, ys);
}

bool RefreshConstructor::pointsAgree(const Polynomial& a) const {
    // The counting argument needs at least 2t+1 examined points. With fewer,
    // the t corrupted shares could place all of them on a wrong degree-t curve.
    if (received_.size() < 2 * t_ + 1) return false;

    for (size_t k = t_ + 1; k < received_.size(); k++) {
        Fr x  = int_to_Fr((int64_t)received_[k].party_id);
        Fr ai = poly_eval(a, x);
        if (!(ai == received_[k].blinded_share)) return false;
    }
    return true;
}

bool RefreshConstructor::commitmentAgrees(const Polynomial& a) const {
    // Only used when fewer than 2t+1 shares have arrived. With 2t+1 or more,
    // a candidate that disagrees with an examined share fails the commitment
    // comparison as well.
    if (received_.size() >= 2 * t_ + 1) return false;

    G1 C_a = KZG_Commit(kzg_pk_, a);
    return C_a == C_s_plus_r_;
}

std::optional<Polynomial> RefreshConstructor::pessimisticReconstruct() {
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
    return std::nullopt; // fewer than t+1 valid shares
}

std::optional<RefreshRef> RefreshConstructor::tryReconstruct() {
    last_path_ = RefreshPath::None;
    if (received_.size() < t_ + 1) return std::nullopt;

    std::optional<Polynomial> poly_opt;

    // Candidate from the first t+1 received shares (A)
    Polynomial a = reconstructCandidate();

    if (pointsAgree(a)) {
        last_path_ = RefreshPath::Points;
        poly_opt   = a;
    } else if (commitmentAgrees(a)) {
        last_path_ = RefreshPath::Commitment;
        poly_opt   = a;
    } else {
        poly_opt = pessimisticReconstruct();
        if (poly_opt.has_value()) last_path_ = RefreshPath::Pessimistic;
    }

    if (!poly_opt.has_value()) return std::nullopt;

    // s+r and its evaluation witness at 0
    Fr zero = int_to_Fr(0);
    auto [s_plus_r, w0] = KZG_Eval(kzg_pk_, poly_opt.value(), zero);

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

    // Verify the broadcast s+r; a failure exposes a corrupted constructor
    Fr zero = int_to_Fr(0);
    if (!KZG_VerifyEval(kzg_pk_, C_s_plus_r,
                        zero, ref.blinded_secret,
                        ref.witness_at_0)) {
        result.success = false;
        return result;
    }

    result.success = true;

    // A member of the new committee removes the mask
    if (is_new_) {
        // hat_s_i = (s+r) - rhat_i
        Fr::sub(result.new_share, ref.blinded_secret, rhat_i);

        // [s]_t' is the constant polynomial s+r minus [rhat]_t', so
        // C([s]_t') = g1^{s+r} * C([rhat]_t')^{-1}
        G1 C_const_sr;
        G1::mul(C_const_sr, kzg_pk_.g1Powers[0], ref.blinded_secret);
        G1 Chat_r_inv;
        G1::neg(Chat_r_inv, Chat_r);
        G1::add(result.C_new, C_const_sr, Chat_r_inv);

        // The witness of a constant polynomial is the identity, so
        // hat_w_i([s]_t') = (what_r_i)^{-1}
        G1::neg(result.new_witness, what_r_i);
    }

    return result;
}
