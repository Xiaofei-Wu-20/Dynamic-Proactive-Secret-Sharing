// coupled_sharing.cpp
#include "coupled_sharing.h"
#include <stdexcept>
#include <unordered_map>
#include <mutex>

// ================================================================
// CoupledDealer
// ================================================================
CoupledDealer::CoupledDealer(const KZGPublicKey& kzg_pk,
                             const BLSRegistry& registry,
                             size_t dealer_id,
                             const std::vector<size_t>& old_ids,
                             size_t t,
                             const std::vector<size_t>& new_ids,
                             size_t t_prime)
    : kzg_pk_(kzg_pk), registry_(registry),
      dealer_id_(dealer_id),
      old_ids_(old_ids), n_(old_ids.size()), t_(t),
      new_ids_(new_ids), n_prime_(new_ids.size()), t_prime_(t_prime) {}

void CoupledDealer::distribute(
    std::map<size_t, CoupledDisOld>& dis_old,
    std::map<size_t, CoupledDisNew>& dis_new)
{
    // Sample coupled polynomials with same constant term
    Fr secret = random_Fr();

    // [u]_t: degree-t poly with u(0) = secret
    poly_old_ = random_polynomial(t_);
    poly_old_[0] = secret;

    // [uhat]_t': degree-t' poly with uhat(0) = secret
    poly_new_ = random_polynomial(t_prime_);
    poly_new_[0] = secret;

    // Commitments and degree proofs
    lambda_.C         = KZG_Commit(kzg_pk_, poly_old_);
    lambda_.C_star    = KZG_ProveDeg(kzg_pk_, poly_old_, t_);
    lambda_.Chat      = KZG_Commit(kzg_pk_, poly_new_);
    lambda_.Chat_star = KZG_ProveDeg(kzg_pk_, poly_new_, t_prime_);

    // Coupling witness: eval of (poly_old - poly_new) at 0
    // Both evaluate to same secret, so difference evaluates to 0
    Polynomial diff = poly_sub(poly_old_, poly_new_);
    Fr zero_pt = int_to_Fr(0);
    auto [diff_val, W0] = KZG_Eval(kzg_pk_, diff, zero_pt);
    lambda_.W0 = W0;
    // diff_val should be 0 since poly_old_[0] == poly_new_[0]

    // Generate shares for old committee
    for (size_t id : old_ids_) {
        Fr zeta = int_to_Fr((int64_t)id);
        auto [eta, w] = KZG_Eval(kzg_pk_, poly_old_, zeta);
        shares_old_[id]   = eta;
        witnesses_old_[id] = w;

        CoupledDisOld dis;
        dis.lambda  = lambda_;
        dis.share   = eta;
        dis.witness = w;
        dis_old[id] = dis;
    }

    // Generate shares for new committee
    for (size_t id : new_ids_) {
        Fr zeta = int_to_Fr((int64_t)id);
        auto [eta, w] = KZG_Eval(kzg_pk_, poly_new_, zeta);
        shares_new_[id]   = eta;
        witnesses_new_[id] = w;

        CoupledDisNew dis;
        dis.lambda  = lambda_;
        dis.share   = eta;
        dis.witness = w;
        dis_new[id] = dis;
    }
}

void CoupledDealer::receiveAck(const CoupledAck& ack) {
    std::string msg = lambda_.to_string();

    if (ack.is_new_committee) {
        if (ack_new_set_.count(ack.party_id)) return;
        if (!registry_.isRegistered(ack.party_id)) return;
        const G2& pk = registry_.getPK(ack.party_id);
        if (BLS_Verify(pk, msg, ack.sigma)) {
            valid_sigs_new_[ack.party_id] = ack.sigma;
            ack_new_set_.insert(ack.party_id);
        }
    } else {
        if (ack_old_set_.count(ack.party_id)) return;
        if (!registry_.isRegistered(ack.party_id)) return;
        const G2& pk = registry_.getPK(ack.party_id);
        if (BLS_Verify(pk, msg, ack.sigma)) {
            valid_sigs_old_[ack.party_id] = ack.sigma;
            ack_old_set_.insert(ack.party_id);
        }
    }
}

std::optional<CoupledFin> CoupledDealer::buildFin() {
    // Need n-t ACKs from old and n'-t' ACKs from new
    if (ack_old_set_.size() < n_ - t_) return std::nullopt;
    if (ack_new_set_.size() < n_prime_ - t_prime_) return std::nullopt;

    CoupledFin fin;
    fin.lambda = lambda_;

    // Aggregate sigs for old committee
    {
        std::vector<G1> sigs;
        for (size_t id : ack_old_set_)
            sigs.push_back(valid_sigs_old_[id]);
        fin.sigma = BLS_Agg(sigs);
    }

    // Aggregate sigs for new committee
    {
        std::vector<G1> sigs;
        for (size_t id : ack_new_set_)
            sigs.push_back(valid_sigs_new_[id]);
        fin.sigma_hat = BLS_Agg(sigs);
    }

    // Missing sets
    for (size_t id : old_ids_) {
        if (!ack_old_set_.count(id)) {
            fin.I.push_back(id);
            fin.open_shares_old[id]    = shares_old_[id];
            fin.open_witnesses_old[id] = witnesses_old_[id];
        }
    }
    for (size_t id : new_ids_) {
        if (!ack_new_set_.count(id)) {
            fin.I_prime.push_back(id);
            fin.open_shares_new[id]    = shares_new_[id];
            fin.open_witnesses_new[id] = witnesses_new_[id];
        }
    }

    return fin;
}

// ================================================================
// CoupledParty
// ================================================================
CoupledParty::CoupledParty(const KZGPublicKey& kzg_pk,
                           const BLSRegistry& registry,
                           size_t my_id,
                           const Fr& my_sk,
                           bool is_old,
                           bool is_new,
                           const std::vector<size_t>& old_ids,
                           size_t t,
                           const std::vector<size_t>& new_ids,
                           size_t t_prime)
    : kzg_pk_(kzg_pk), registry_(registry),
      id_(my_id), sk_(my_sk),
      is_old_(is_old), is_new_(is_new),
      old_ids_(old_ids), n_(old_ids.size()), t_(t),
      new_ids_(new_ids), n_prime_(new_ids.size()), t_prime_(t_prime) {}

// Helper: verify all three global checks on lambda.
//
// Optimisation: cache verification results.
// Within generateBatchSlots, each dealer thread calls verifyCoupledLambda
// multiple times for the same lambda (once each in processDisOld,
// processDisNew, and processFin), while different dealer threads have
// distinct lambdas.  Caching by lambda.to_string() avoids repeating
// 3 pairing verifications per call.  The cache is global and protected
// by a mutex for concurrent writes.
static bool verifyCoupledLambda(const KZGPublicKey& kzg_pk,
                                 const CoupledLambda& lam,
                                 size_t t, size_t t_prime) {
    // Key: (lambda_str, t, t_prime)
    static std::unordered_map<std::string, bool> lambda_cache;
    static std::mutex lambda_cache_mtx;

    std::string key = lam.to_string()
                    + "|t=" + std::to_string(t)
                    + "|tp=" + std::to_string(t_prime);

    {
        std::lock_guard<std::mutex> lk(lambda_cache_mtx);
        auto it = lambda_cache.find(key);
        if (it != lambda_cache.end()) return it->second;
    }

    // 1. Degree check for old poly
    bool ok = true;
    if (!KZG_VerifyDeg(kzg_pk, lam.C, lam.C_star, t))
        ok = false;

    // 2. Degree check for new poly
    if (ok && !KZG_VerifyDeg(kzg_pk, lam.Chat, lam.Chat_star, t_prime))
        ok = false;

    // 3. Coupling check: VerifyEval(C * Chat^{-1}, 0, 0, W0)
    if (ok) {
        G1 Chat_inv;
        G1::neg(Chat_inv, lam.Chat);
        G1 diff_commit;
        G1::add(diff_commit, lam.C, Chat_inv);

        Fr zero = int_to_Fr(0);
        if (!KZG_VerifyEval(kzg_pk, diff_commit, zero, zero, lam.W0))
            ok = false;
    }

    {
        std::lock_guard<std::mutex> lk(lambda_cache_mtx);
        lambda_cache.emplace(key, ok);
    }
    return ok;
}

std::optional<CoupledAck> CoupledParty::processDisOld(
    size_t dealer_id, const CoupledDisOld& dis)
{
    if (!is_old_) return std::nullopt;

    // Verify lambda
    if (!verifyCoupledLambda(kzg_pk_, dis.lambda, t_, t_prime_))
        return std::nullopt;

    // Verify own share
    Fr zeta = int_to_Fr((int64_t)id_);
    if (!KZG_VerifyEval(kzg_pk_, dis.lambda.C, zeta,
                        dis.share, dis.witness))
        return std::nullopt;

    cached_dis_old_[dealer_id] = dis;

    CoupledAck ack;
    ack.party_id        = id_;
    ack.is_new_committee = false;
    ack.sigma           = BLS_Sign(sk_, dis.lambda.to_string());
    return ack;
}

std::optional<CoupledAck> CoupledParty::processDisNew(
    size_t dealer_id, const CoupledDisNew& dis)
{
    if (!is_new_) return std::nullopt;

    // Verify lambda
    if (!verifyCoupledLambda(kzg_pk_, dis.lambda, t_, t_prime_))
        return std::nullopt;

    // Verify own share
    Fr zeta = int_to_Fr((int64_t)id_);
    if (!KZG_VerifyEval(kzg_pk_, dis.lambda.Chat, zeta,
                        dis.share, dis.witness))
        return std::nullopt;

    cached_dis_new_[dealer_id] = dis;

    CoupledAck ack;
    ack.party_id        = id_;
    ack.is_new_committee = true;
    ack.sigma           = BLS_Sign(sk_, dis.lambda.to_string());
    return ack;
}

bool CoupledParty::processFin(
    size_t dealer_id,
    const CoupledFin& fin,
    std::map<size_t, Fr>& U_out,
    std::map<size_t, G1>& W_out,
    std::map<size_t, G1>& C_out,
    std::map<size_t, Fr>& Uhat_out,
    std::map<size_t, G1>& What_out,
    std::map<size_t, G1>& Chat_out)
{
    const CoupledLambda& lam = fin.lambda;

    // Recheck lambda
    if (!verifyCoupledLambda(kzg_pk_, lam, t_, t_prime_))
        return false;

    // Build C_set and C'_set
    std::set<size_t> I_set(fin.I.begin(), fin.I.end());
    std::set<size_t> I_prime_set(fin.I_prime.begin(), fin.I_prime.end());

    std::vector<size_t> C_set, C_prime_set;
    for (size_t id : old_ids_)
        if (!I_set.count(id)) C_set.push_back(id);
    for (size_t id : new_ids_)
        if (!I_prime_set.count(id)) C_prime_set.push_back(id);

    // Check quorum sizes
    if (C_set.size() < n_ - t_)       return false;
    if (C_prime_set.size() < n_prime_ - t_prime_) return false;

    // Verify aggregated sig from old committee
    {
        std::vector<G2> pks;
        for (size_t id : C_set) pks.push_back(registry_.getPK(id));
        if (!BLS_VerifyAgg(pks, lam.to_string(), fin.sigma))
            return false;
    }

    // Verify aggregated sig from new committee
    {
        std::vector<G2> pks;
        for (size_t id : C_prime_set) pks.push_back(registry_.getPK(id));
        if (!BLS_VerifyAgg(pks, lam.to_string(), fin.sigma_hat))
            return false;
    }

    // Verify open shares for missing old parties
    for (size_t j : fin.I) {
        Fr zeta_j = int_to_Fr((int64_t)j);
        auto it_s = fin.open_shares_old.find(j);
        auto it_w = fin.open_witnesses_old.find(j);
        if (it_s == fin.open_shares_old.end() ||
            it_w == fin.open_witnesses_old.end()) return false;
        if (!KZG_VerifyEval(kzg_pk_, lam.C, zeta_j,
                            it_s->second, it_w->second)) return false;
    }

    // Verify open shares for missing new parties
    for (size_t j : fin.I_prime) {
        Fr zeta_j = int_to_Fr((int64_t)j);
        auto it_s = fin.open_shares_new.find(j);
        auto it_w = fin.open_witnesses_new.find(j);
        if (it_s == fin.open_shares_new.end() ||
            it_w == fin.open_witnesses_new.end()) return false;
        if (!KZG_VerifyEval(kzg_pk_, lam.Chat, zeta_j,
                            it_s->second, it_w->second)) return false;
    }

    // All checks passed: store or replenish shares

    // Old committee side
    if (is_old_) {
        if (I_set.count(id_)) {
            // Replenish from open set
            U_out[dealer_id] = fin.open_shares_old.at(id_);
            W_out[dealer_id] = fin.open_witnesses_old.at(id_);
        } else {
            // Use cached DIS
            if (cached_dis_old_.count(dealer_id)) {
                U_out[dealer_id] = cached_dis_old_[dealer_id].share;
                W_out[dealer_id] = cached_dis_old_[dealer_id].witness;
            }
        }
        C_out[dealer_id] = lam.C;
    }

    // New committee side
    if (is_new_) {
        if (I_prime_set.count(id_)) {
            // Replenish from open set
            Uhat_out[dealer_id] = fin.open_shares_new.at(id_);
            What_out[dealer_id] = fin.open_witnesses_new.at(id_);
        } else {
            if (cached_dis_new_.count(dealer_id)) {
                Uhat_out[dealer_id] = cached_dis_new_[dealer_id].share;
                What_out[dealer_id] = cached_dis_new_[dealer_id].witness;
            }
        }
        Chat_out[dealer_id] = lam.Chat;
    }

    return true;
}
// ====== END OF FILE: coupled_sharing.cpp ======

