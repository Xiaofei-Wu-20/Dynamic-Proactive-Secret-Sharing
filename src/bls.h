#pragma once
#include "utils.h"
#include <unordered_map>

// ----------------------------------------------------------------
// BLS multi-signature with proof of possession (PoP)
//
//   sk_i  in Z_q*
//   pk_i  = h^{sk_i}            in G2
//   sig_i = H(m)^{sk_i}         in G1
//   pop_i = H_pop(pk_i)^{sk_i}  in G1
//
// H and H_pop are domain-separated by the tags "DPSS_BLS_H" and
// "DPSS_BLS_HPOP".
// ----------------------------------------------------------------

struct BLSKeyPair {
    Fr sk;
    G2 pk;  // h^sk
};

struct BLSPoP {
    G1 proof;  // H_pop(pk)^sk
};

// Fixed generator h of G2.
G2 BLS_get_h();

G1 BLS_H(const std::string& msg);
G1 BLS_H_pop(const G2& pk);

BLSKeyPair BLS_KeyGen();

// sigma = H(m)^sk
G1 BLS_Sign(const Fr& sk, const std::string& msg);

// e(sigma, h) == e(H(m), pk)
bool BLS_Verify(const G2& pk, const std::string& msg, const G1& sigma);

// proof = H_pop(pk)^sk
BLSPoP BLS_GenPoP(const Fr& sk, const G2& pk);

// e(proof, h) == e(H_pop(pk), pk)
bool BLS_VerifyPoP(const G2& pk, const BLSPoP& pop);

// sigma = prod sigma_i
G1 BLS_Agg(const std::vector<G1>& sigs);

// apk = prod pk_i
G2 BLS_AggPK(const std::vector<G2>& pks);

// e(sigma, h) == e(H(m), apk)
bool BLS_VerifyAgg(const std::vector<G2>& pks,
                   const std::string& msg,
                   const G1& sigma);

// ----------------------------------------------------------------
// Registry of public keys whose proof of possession has been verified
// ----------------------------------------------------------------
struct PartyInfo {
    size_t id;
    G2     pk;
    BLSPoP pop;
};

class BLSRegistry {
public:
    // Returns false and registers nothing if the proof of possession is invalid.
    bool registerParty(size_t id, const G2& pk, const BLSPoP& pop);

    // Throws if the party is not registered.
    const G2& getPK(size_t id) const;

    bool isRegistered(size_t id) const;

private:
    std::unordered_map<size_t, PartyInfo> registry_;
};
