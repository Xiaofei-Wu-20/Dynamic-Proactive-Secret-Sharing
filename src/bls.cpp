#include "bls.h"
#include <mutex>
#include <stdexcept>

// ================================================================
// Generator and hash functions
// ================================================================

// h is a constant obtained by hashing to G2, so it is derived once.
static const G2& get_cached_h() {
    static G2 h_cached;
    static std::once_flag flag;
    std::call_once(flag, []() {
        hashAndMapToG2(h_cached, "DPSS_BLS_H_GENERATOR", 20);
    });
    return h_cached;
}

G2 BLS_get_h() {
    return get_cached_h();
}

G1 BLS_H(const std::string& msg) {
    std::string tagged = "DPSS_BLS_H|" + msg;
    G1 result;
    hashAndMapToG1(result, tagged.c_str(), tagged.size());
    return result;
}

G1 BLS_H_pop(const G2& pk) {
    std::string pk_str = pk.getStr(16);
    std::string tagged = "DPSS_BLS_HPOP|" + pk_str;
    G1 result;
    hashAndMapToG1(result, tagged.c_str(), tagged.size());
    return result;
}

// ================================================================
// KeyGen
// ================================================================
BLSKeyPair BLS_KeyGen() {
    BLSKeyPair kp;
    kp.sk = random_nonzero_Fr();
    G2 h = BLS_get_h();
    G2::mul(kp.pk, h, kp.sk);
    return kp;
}

// ================================================================
// Sign: sigma = H(m)^sk
// ================================================================
G1 BLS_Sign(const Fr& sk, const std::string& msg) {
    G1 hm = BLS_H(msg);
    G1 sigma;
    G1::mul(sigma, hm, sk);
    return sigma;
}

// ================================================================
// Verify: e(sigma, h) == e(H(m), pk)
//
// Evaluated as e(sigma, h) * e(-H(m), pk) == 1 with two Miller loops and a
// single final exponentiation.
// ================================================================
bool BLS_Verify(const G2& pk, const std::string& msg, const G1& sigma) {
    const G2& h = get_cached_h();
    G1 hm = BLS_H(msg);

    G1 neg_hm;
    G1::neg(neg_hm, hm);

    GT ml1, ml2, prod;
    millerLoop(ml1, sigma,  h);
    millerLoop(ml2, neg_hm, pk);
    GT::mul(prod, ml1, ml2);

    GT result;
    finalExp(result, prod);
    return result.isOne();
}

// ================================================================
// PoP generation: proof = H_pop(pk)^sk
// ================================================================
BLSPoP BLS_GenPoP(const Fr& sk, const G2& pk) {
    BLSPoP pop;
    G1 h_pk = BLS_H_pop(pk);
    G1::mul(pop.proof, h_pk, sk);
    return pop;
}

// ================================================================
// PoP verification: e(proof, h) == e(H_pop(pk), pk)
// ================================================================
bool BLS_VerifyPoP(const G2& pk, const BLSPoP& pop) {
    G2 h = BLS_get_h();
    G1 h_pk = BLS_H_pop(pk);
    GT lhs, rhs;
    pairing(lhs, pop.proof, h);
    pairing(rhs, h_pk, pk);
    return lhs == rhs;
}

// ================================================================
// Aggregate signatures
// ================================================================
G1 BLS_Agg(const std::vector<G1>& sigs) {
    if (sigs.empty())
        throw std::invalid_argument("BLS_Agg: empty signature set");
    G1 agg; agg.clear();
    for (const auto& s : sigs)
        G1::add(agg, agg, s);
    return agg;
}

G2 BLS_AggPK(const std::vector<G2>& pks) {
    if (pks.empty())
        throw std::invalid_argument("BLS_AggPK: empty pk set");
    G2 apk; apk.clear();
    for (const auto& pk : pks)
        G2::add(apk, apk, pk);
    return apk;
}

// ================================================================
// VerifyAgg: e(sigma, h) == e(H(m), apk)
//
// Evaluated as e(sigma, h) * e(-H(m), apk) == 1 with two Miller loops and a
// single final exponentiation.
// ================================================================
bool BLS_VerifyAgg(const std::vector<G2>& pks,
                   const std::string& msg,
                   const G1& sigma) {
    if (pks.empty()) return false;
    const G2& h = get_cached_h();
    G1 hm  = BLS_H(msg);
    G2 apk = BLS_AggPK(pks);

    G1 neg_hm;
    G1::neg(neg_hm, hm);

    GT ml1, ml2, prod;
    millerLoop(ml1, sigma,  h);
    millerLoop(ml2, neg_hm, apk);
    GT::mul(prod, ml1, ml2);

    GT result;
    finalExp(result, prod);
    return result.isOne();
}

// ================================================================
// BLSRegistry
// ================================================================
bool BLSRegistry::registerParty(size_t id, const G2& pk, const BLSPoP& pop) {
    if (!BLS_VerifyPoP(pk, pop)) return false;
    registry_[id] = PartyInfo{id, pk, pop};
    return true;
}

const G2& BLSRegistry::getPK(size_t id) const {
    auto it = registry_.find(id);
    if (it == registry_.end())
        throw std::runtime_error("BLSRegistry::getPK: party not found: " +
                                 std::to_string(id));
    return it->second.pk;
}

bool BLSRegistry::isRegistered(size_t id) const {
    return registry_.find(id) != registry_.end();
}
