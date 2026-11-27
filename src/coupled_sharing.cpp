#include "coupled_sharing.h"
#include <atomic>

// ================================================================
// CoupledDealer
// ================================================================
CoupledDealer::CoupledDealer(const KZGPublicKey& kzg_pk,
                             const BLSRegistry& registry,
                             size_t dealer_id,
                             const std::vector<size_t>& old_ids,
                             size_t t,
                             const std::vector<size_t>& new_ids,
                             size_t t_prime,
                             size_t epoch,
                             size_t batch)
    : kzg_pk_(kzg_pk), registry_(registry),
      dealer_id_(dealer_id),
      old_ids_(old_ids), n_(old_ids.size()), t_(t),
      new_ids_(new_ids), n_prime_(new_ids.size()), t_prime_(t_prime),
      epoch_(epoch), batch_(batch) {}

void CoupledDealer::distribute(
    std::map<size_t, CoupledDisOld>& dis_old,
    std::map<size_t, CoupledDisNew>& dis_new)
{
    // Instance tag (e, b, i) of this statement
    lambda_.epoch     = epoch_;
    lambda_.batch     = batch_;
    lambda_.dealer_id = dealer_id_;

    // [u]_t and [uhat]_t' share the same random constant term
    Fr secret = random_Fr();

    poly_old_ = random_polynomial(t_);
    poly_old_[0] = secret;

    poly_new_ = random_polynomial(t_prime_);
    poly_new_[0] = secret;

    // Commitments and degree proofs
    lambda_.C         = KZG_Commit(kzg_pk_, poly_old_);
    lambda_.C_star    = KZG_ProveDeg(kzg_pk_, poly_old_, t_);
    lambda_.Chat      = KZG_Commit(kzg_pk_, poly_new_);
    lambda_.Chat_star = KZG_ProveDeg(kzg_pk_, poly_new_, t_prime_);

    // Coupling witness: [u]_t - [uhat]_t' evaluates to 0 at 0
    Polynomial diff = poly_sub(poly_old_, poly_new_);
    lambda_.W0 = KZG_Eval(kzg_pk_, diff, int_to_Fr(0)).second;

    // Shares for the old committee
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

    // Shares for the new committee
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
    // The acknowledged role is part of the signed message, so an old-role
    // signature of a party in both committees does not count as its new-role ACK.
    std::string msg = coupledAckMessage(lambda_, ack.is_new_committee);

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
    // n-t ACKs from the old committee and n'-t' from the new one
    if (ack_old_set_.size() < n_ - t_) return std::nullopt;
    if (ack_new_set_.size() < n_prime_ - t_prime_) return std::nullopt;

    CoupledFin fin;
    fin.lambda = lambda_;

    // Aggregate signature of the old committee
    {
        std::vector<G1> sigs;
        for (size_t id : ack_old_set_)
            sigs.push_back(valid_sigs_old_[id]);
        fin.sigma = BLS_Agg(sigs);
    }

    // Aggregate signature of the new committee
    {
        std::vector<G1> sigs;
        for (size_t id : ack_new_set_)
            sigs.push_back(valid_sigs_new_[id]);
        fin.sigma_hat = BLS_Agg(sigs);
    }

    // Shares of the parties without ACK are opened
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
                           size_t t_prime,
                           size_t epoch,
                           size_t batch)
    : kzg_pk_(kzg_pk), registry_(registry),
      id_(my_id), sk_(my_sk),
      is_old_(is_old), is_new_(is_new),
      old_ids_(old_ids), n_(old_ids.size()), t_(t),
      new_ids_(new_ids), n_prime_(new_ids.size()), t_prime_(t_prime),
      epoch_(epoch), batch_(batch),
      lambda_memo_mtx_(std::make_unique<std::mutex>()) {}

// Instance tag check: the statement must name the current epoch and batch
// and the dealer it was received from.
static bool tagMatches(const CoupledLambda& lam, size_t epoch, size_t batch,
                       size_t dealer_id) {
    return lam.epoch == epoch && lam.batch == batch && lam.dealer_id == dealer_id;
}

static std::atomic<size_t> g_lambda_verifications{0};

size_t coupledLambdaVerificationCount() {
    return g_lambda_verifications.load(std::memory_order_relaxed);
}
void resetCoupledLambdaVerificationCount() {
    g_lambda_verifications.store(0, std::memory_order_relaxed);
}

// Full public checks on a statement: both degree proofs and the coupling
// check. No caching; every call costs three pairing-based verifications.
static bool verifyLambdaChecks(const KZGPublicKey& kzg_pk,
                               const CoupledLambda& lam,
                               size_t t, size_t t_prime) {
    g_lambda_verifications.fetch_add(1, std::memory_order_relaxed);

    // 1. Degree check for [u]_t
    if (!KZG_VerifyDeg(kzg_pk, lam.C, lam.C_star, t))
        return false;

    // 2. Degree check for [uhat]_t'
    if (!KZG_VerifyDeg(kzg_pk, lam.Chat, lam.Chat_star, t_prime))
        return false;

    // 3. Coupling check: VerifyEval(C * Chat^{-1}, 0, 0, W0)
    G1 Chat_inv;
    G1::neg(Chat_inv, lam.Chat);
    G1 diff_commit;
    G1::add(diff_commit, lam.C, Chat_inv);
    Fr zero = int_to_Fr(0);
    return KZG_VerifyEval(kzg_pk, diff_commit, zero, zero, lam.W0);
}

// Per-party memo around verifyLambdaChecks. A party meets the same
// statement up to three times (DIS of each of its roles, FIN) and verifies
// it once; the thresholds t_ and t_prime_ and the public key are fixed for
// the instance, so the serialised statement is a complete key. Nothing is
// shared across parties.
bool CoupledParty::checkLambda(const CoupledLambda& lam) {
    const std::string key = lam.to_string();
    {
        std::lock_guard<std::mutex> lk(*lambda_memo_mtx_);
        auto it = lambda_memo_.find(key);
        if (it != lambda_memo_.end()) return it->second;
    }
    const bool ok = verifyLambdaChecks(kzg_pk_, lam, t_, t_prime_);
    std::lock_guard<std::mutex> lk(*lambda_memo_mtx_);
    lambda_memo_.emplace(key, ok);
    lambda_verifications_++;
    return ok;
}

std::optional<CoupledAck> CoupledParty::processDisOld(
    size_t dealer_id, const CoupledDisOld& dis)
{
    if (!is_old_) return std::nullopt;

    // Only the first DIS per (instance, dealer, role) is processed
    if (!seen_dis_old_.insert(dealer_id).second) return std::nullopt;

    // Instance tag and lambda checks
    if (!tagMatches(dis.lambda, epoch_, batch_, dealer_id)) return std::nullopt;
    if (!checkLambda(dis.lambda))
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
    ack.sigma           = BLS_Sign(sk_, coupledAckMessage(dis.lambda, false));
    return ack;
}

std::optional<CoupledAck> CoupledParty::processDisNew(
    size_t dealer_id, const CoupledDisNew& dis)
{
    if (!is_new_) return std::nullopt;

    // Only the first DIS per (instance, dealer, role) is processed
    if (!seen_dis_new_.insert(dealer_id).second) return std::nullopt;

    // Instance tag and lambda checks
    if (!tagMatches(dis.lambda, epoch_, batch_, dealer_id)) return std::nullopt;
    if (!checkLambda(dis.lambda))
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
    ack.sigma           = BLS_Sign(sk_, coupledAckMessage(dis.lambda, true));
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

    // Instance tag check, then recheck lambda
    if (!tagMatches(lam, epoch_, batch_, dealer_id)) return false;
    if (!checkLambda(lam))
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

    // Serialise the statement once; both role messages derive from it
    const std::string lam_str = lam.to_string();

    // Aggregated signature of the old committee on (Lambda, old)
    {
        std::vector<G2> pks;
        for (size_t id : C_set) pks.push_back(registry_.getPK(id));
        if (!BLS_VerifyAgg(pks, coupledAckMessage(lam_str, false), fin.sigma))
            return false;
    }

    // Aggregated signature of the new committee on (Lambda, new)
    {
        std::vector<G2> pks;
        for (size_t id : C_prime_set) pks.push_back(registry_.getPK(id));
        if (!BLS_VerifyAgg(pks, coupledAckMessage(lam_str, true), fin.sigma_hat))
            return false;
    }

    // Opened shares of the old committee
    for (size_t j : fin.I) {
        Fr zeta_j = int_to_Fr((int64_t)j);
        auto it_s = fin.open_shares_old.find(j);
        auto it_w = fin.open_witnesses_old.find(j);
        if (it_s == fin.open_shares_old.end() ||
            it_w == fin.open_witnesses_old.end()) return false;
        if (!KZG_VerifyEval(kzg_pk_, lam.C, zeta_j,
                            it_s->second, it_w->second)) return false;
    }

    // Opened shares of the new committee
    for (size_t j : fin.I_prime) {
        Fr zeta_j = int_to_Fr((int64_t)j);
        auto it_s = fin.open_shares_new.find(j);
        auto it_w = fin.open_witnesses_new.find(j);
        if (it_s == fin.open_shares_new.end() ||
            it_w == fin.open_witnesses_new.end()) return false;
        if (!KZG_VerifyEval(kzg_pk_, lam.Chat, zeta_j,
                            it_s->second, it_w->second)) return false;
    }

    // All checks passed: the share comes from the acknowledged state that
    // matches the certificate, or from the certificate's open set. A valid
    // certificate listing this party as signer of another statement would be
    // a forgery, so the match below can only fail under a forgery.

    // Old committee side
    if (is_old_) {
        if (I_set.count(id_)) {
            // Own share was opened in the certificate
            U_out[dealer_id] = fin.open_shares_old.at(id_);
            W_out[dealer_id] = fin.open_witnesses_old.at(id_);
        } else {
            auto it = cached_dis_old_.find(dealer_id);
            if (it == cached_dis_old_.end() ||
                it->second.lambda != lam) return false;
            U_out[dealer_id] = it->second.share;
            W_out[dealer_id] = it->second.witness;
        }
        C_out[dealer_id] = lam.C;
    }

    // New committee side
    if (is_new_) {
        if (I_prime_set.count(id_)) {
            // Own share was opened in the certificate
            Uhat_out[dealer_id] = fin.open_shares_new.at(id_);
            What_out[dealer_id] = fin.open_witnesses_new.at(id_);
        } else {
            auto it = cached_dis_new_.find(dealer_id);
            if (it == cached_dis_new_.end() ||
                it->second.lambda != lam) return false;
            Uhat_out[dealer_id] = it->second.share;
            What_out[dealer_id] = it->second.witness;
        }
        Chat_out[dealer_id] = lam.Chat;
    }

    return true;
}
