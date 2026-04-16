// bls.h
#pragma once
#include "utils.h"
#include <unordered_set>

// ----------------------------------------------------------------
// BLS Multi-Signature with Proof-of-Possession (PoP)
//
// Key assignment:
//   sk_i in Z_q*
//   pk_i = h^{sk_i} in G2
//   sig_i = H(m)^{sk_i} in G1
//   pop_i = H_pop(pk_i)^{sk_i} in G1
//
// Domain separation:
//   H    uses tag "DPSS_BLS_H"
//   Hpop uses tag "DPSS_BLS_HPOP"
// ----------------------------------------------------------------

struct BLSKeyPair {
    Fr  sk;  // secret key
    G2  pk;  // public key = h^sk
};

struct BLSPoP {
    G1 proof; // H_pop(pk)^sk
};

// ----------------------------------------------------------------
// Infrastructure
// ----------------------------------------------------------------

// Fixed generator h in G2 (deterministic)
G2 BLS_get_h();

// Hash message to G1 (domain: signing)
G1 BLS_H(const std::string& msg);

// Hash pk to G1 (domain: PoP)
G1 BLS_H_pop(const G2& pk);

// ----------------------------------------------------------------
// Core algorithms
// ----------------------------------------------------------------

// KeyGen: sample sk, compute pk = h^sk
BLSKeyPair BLS_KeyGen();

// Sign: sigma = H(m)^sk
G1 BLS_Sign(const Fr& sk, const std::string& msg);

// Verify: e(sigma, h) == e(H(m), pk)
bool BLS_Verify(const G2& pk, const std::string& msg, const G1& sigma);

// PoP generation: proof = H_pop(pk)^sk
BLSPoP BLS_GenPoP(const Fr& sk, const G2& pk);

// PoP verification: e(proof, h) == e(H_pop(pk), pk)
bool BLS_VerifyPoP(const G2& pk, const BLSPoP& pop);

// Aggregate signatures: sigma = prod sigma_i
G1 BLS_Agg(const std::vector<G1>& sigs);

// Aggregate public keys: apk = prod pk_i
G2 BLS_AggPK(const std::vector<G2>& pks);

// Verify aggregated signature: e(sigma, h) == e(H(m), apk)
bool BLS_VerifyAgg(const std::vector<G2>& pks,
                   const std::string& msg,
                   const G1& sigma);

// ----------------------------------------------------------------
// Party registry: holds verified (pk, PoP) for all participants
// ----------------------------------------------------------------
struct PartyInfo {
    size_t id;
    G2     pk;
    BLSPoP pop;
};

class BLSRegistry {
public:
    // Register party; returns false if PoP invalid
    bool registerParty(size_t id, const G2& pk, const BLSPoP& pop);

    // Get pk by id; throws if not found
    const G2& getPK(size_t id) const;

    // Check if party is registered
    bool isRegistered(size_t id) const;

    // Get all registered ids
    std::vector<size_t> getAllIds() const;

private:
    std::unordered_map<size_t, PartyInfo> registry_;
};
// ====== END OF FILE: bls.h ======

