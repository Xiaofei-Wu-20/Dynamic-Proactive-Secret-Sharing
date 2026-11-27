#include "vss.h"
#include <stdexcept>
#include <algorithm>

// ================================================================
// VSSDealer
// ================================================================
VSSDealer::VSSDealer(const KZGPublicKey& kzg_pk,
                     const BLSRegistry& registry,
                     const std::vector<size_t>& committee_ids,
                     size_t threshold,
                     size_t sid,
                     size_t dealer_id)
    : kzg_pk_(kzg_pk), registry_(registry),
      committee_ids_(committee_ids),
      n_(committee_ids.size()), t_(threshold),
      sid_(sid), dealer_id_(dealer_id) {}

std::map<size_t, VSSDis> VSSDealer::distribute(const Polynomial& f) {
    poly_ = f;

    // Instance tag, commitment and degree proof
    lambda_.sid       = sid_;
    lambda_.dealer_id = dealer_id_;
    lambda_.C      = KZG_Commit(kzg_pk_, poly_);
    lambda_.C_star = KZG_ProveDeg(kzg_pk_, poly_, t_);

    std::map<size_t, VSSDis> dis_msgs;
    for (size_t id : committee_ids_) {
        Fr zeta = int_to_Fr((int64_t)id);
        auto [eta, w] = KZG_Eval(kzg_pk_, poly_, zeta);
        shares_[id]   = eta;
        witnesses_[id] = w;

        VSSDis dis;
        dis.lambda  = lambda_;
        dis.share   = eta;
        dis.witness = w;
        dis_msgs[id] = dis;
    }
    return dis_msgs;
}

void VSSDealer::receiveAck(const VSSAck& ack) {
    if (ack_set_.count(ack.party_id)) return; // duplicate
    if (!registry_.isRegistered(ack.party_id)) return;

    const G2& pk = registry_.getPK(ack.party_id);
    std::string msg = lambda_.to_string();
    if (BLS_Verify(pk, msg, ack.sigma)) {
        valid_sigs_[ack.party_id] = ack.sigma;
        ack_set_.insert(ack.party_id);
    }
}

std::optional<VSSFin> VSSDealer::buildFin() {
    // Need at least n - t ACKs
    if (ack_set_.size() < n_ - t_) return std::nullopt;

    VSSFin fin;
    fin.lambda = lambda_;

    std::vector<G1> sigs;
    for (size_t id : ack_set_)
        sigs.push_back(valid_sigs_[id]);
    fin.sigma = BLS_Agg(sigs);

    // Missing set I = committee \ ack_set
    for (size_t id : committee_ids_) {
        if (!ack_set_.count(id)) {
            fin.I.push_back(id);
            fin.open_shares[id]   = shares_[id];
            fin.open_witnesses[id] = witnesses_[id];
        }
    }
    return fin;
}

// ================================================================
// VSSParty
// ================================================================
VSSParty::VSSParty(const KZGPublicKey& kzg_pk,
                   const BLSRegistry& registry,
                   size_t my_id,
                   const Fr& my_sk,
                   const std::vector<size_t>& committee_ids,
                   size_t threshold)
    : kzg_pk_(kzg_pk), registry_(registry),
      id_(my_id), sk_(my_sk),
      committee_ids_(committee_ids),
      n_(committee_ids.size()), t_(threshold) {}

std::optional<VSSAck> VSSParty::processDis(const VSSDis& dis) {
    // Only the first DIS per instance (sid, dealer) is processed; a later
    // statement for the same instance is neither acknowledged nor stored
    const std::string tag = dis.lambda.tag();
    if (!seen_tags_.insert(tag).second) return std::nullopt;

    // Verify degree proof
    if (!KZG_VerifyDeg(kzg_pk_, dis.lambda.C, dis.lambda.C_star, t_))
        return std::nullopt;

    // Verify evaluation witness
    Fr zeta = int_to_Fr((int64_t)id_);
    if (!KZG_VerifyEval(kzg_pk_, dis.lambda.C, zeta, dis.share, dis.witness))
        return std::nullopt;

    // Record the acknowledged statement under its instance tag
    cached_dis_[tag] = dis;

    // Sign lambda
    VSSAck ack;
    ack.party_id = id_;
    ack.sigma    = BLS_Sign(sk_, dis.lambda.to_string());
    return ack;
}

VSSResult VSSParty::processFin(const VSSFin& fin) {
    VSSResult result;

    // Compute C_set = committee \ I
    std::set<size_t> I_set(fin.I.begin(), fin.I.end());
    std::vector<size_t> C_set;
    for (size_t id : committee_ids_) {
        if (!I_set.count(id)) C_set.push_back(id);
    }

    // Check quorum size
    if (C_set.size() < n_ - t_) return result;

    // Verify aggregated signature over C_set
    std::vector<G2> pks;
    for (size_t id : C_set) pks.push_back(registry_.getPK(id));
    if (!BLS_VerifyAgg(pks, fin.lambda.to_string(), fin.sigma)) return result;

    // Verify open shares for missing parties
    for (size_t j : fin.I) {
        Fr zeta_j = int_to_Fr((int64_t)j);
        auto it_s = fin.open_shares.find(j);
        auto it_w = fin.open_witnesses.find(j);
        if (it_s == fin.open_shares.end() || it_w == fin.open_witnesses.end())
            return result;
        if (!KZG_VerifyEval(kzg_pk_, fin.lambda.C, zeta_j,
                            it_s->second, it_w->second))
            return result;
    }

    // All checks passed - the share comes from the acknowledged state that
    // matches the certificate, or from the certificate's open set
    const std::string key = fin.lambda.tag();

    if (I_set.count(id_)) {
        // Our share was in the open set
        result.share   = fin.open_shares.at(id_);
        result.witness = fin.open_witnesses.at(id_);
    } else {
        // We acknowledged a statement of this instance during processDis; a
        // valid certificate naming us as signer of another statement would be
        // a forgery, so the match can only fail under a forgery
        auto it = cached_dis_.find(key);
        if (it == cached_dis_.end() ||
            it->second.lambda.to_string() != fin.lambda.to_string())
            return result;
        result.share   = it->second.share;
        result.witness = it->second.witness;
    }
    result.success = true;
    result.C = fin.lambda.C;

    // The acknowledged statement is no longer needed once the share is output.
    cached_dis_.erase(key);

    return result;
}
