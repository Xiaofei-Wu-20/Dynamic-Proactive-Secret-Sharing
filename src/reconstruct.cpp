#include "reconstruct.h"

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

Polynomial Reconstructor::reconstructCandidate() const {
    std::vector<Fr> xs, ys;
    xs.reserve(t_prime_ + 1);
    ys.reserve(t_prime_ + 1);
    for (size_t k = 0; k <= t_prime_; k++) {
        xs.push_back(int_to_Fr((int64_t)received_[k].party_id));
        ys.push_back(received_[k].share);
    }
    return lagrange_interpolate(xs, ys);
}

bool Reconstructor::pointsAgree(const Polynomial& a) const {
    // At least 2t'+1 examined points are needed: with fewer, the t' corrupted
    // shares could place all of them on a wrong degree-t' curve.
    if (received_.size() < 2 * t_prime_ + 1) return false;

    for (size_t k = t_prime_ + 1; k < received_.size(); k++) {
        Fr x  = int_to_Fr((int64_t)received_[k].party_id);
        Fr ai = poly_eval(a, x);
        if (!(ai == received_[k].share)) return false;
    }
    return true;
}

bool Reconstructor::commitmentAgrees(const Polynomial& a) const {
    // Only used when fewer than 2t'+1 shares have arrived; see refresh.cpp.
    if (received_.size() >= 2 * t_prime_ + 1) return false;

    G1 C_a = KZG_Commit(kzg_pk_, a);
    return C_a == C_s_;
}

std::optional<Fr> Reconstructor::pessimisticReconstruct() {
    std::vector<Fr> valid_xs, valid_ys;

    for (const auto& rec : received_) {
        Fr zeta = int_to_Fr((int64_t)rec.party_id);
        if (KZG_VerifyEval(kzg_pk_, C_s_,
                           zeta, rec.share, rec.witness)) {
            valid_xs.push_back(zeta);
            valid_ys.push_back(rec.share);
            if (valid_xs.size() == t_prime_ + 1) {
                // No witness is produced here, so evaluating at zero suffices.
                return lagrange_eval_at_zero(valid_xs, valid_ys);
            }
        }
    }
    return std::nullopt;
}

std::optional<ReconResult> Reconstructor::tryReconstruct() {
    if (cached_result_.has_value()) return cached_result_;

    last_path_ = ReconPath::None;
    if (received_.size() < t_prime_ + 1) return std::nullopt;

    ReconResult result;
    std::optional<Fr> s_opt;

    Polynomial a = reconstructCandidate();

    if (pointsAgree(a)) {
        last_path_ = ReconPath::Points;
        s_opt      = a.empty() ? int_to_Fr(0) : a[0];   // constant term a_0
    } else if (commitmentAgrees(a)) {
        last_path_ = ReconPath::Commitment;
        s_opt      = a.empty() ? int_to_Fr(0) : a[0];
    } else {
        s_opt = pessimisticReconstruct();
        if (s_opt.has_value()) last_path_ = ReconPath::Pessimistic;
    }

    if (!s_opt.has_value()) {
        result.success = false;
        return result;
    }

    result.success = true;
    result.secret  = s_opt.value();

    cached_result_ = result;
    return cached_result_;
}
