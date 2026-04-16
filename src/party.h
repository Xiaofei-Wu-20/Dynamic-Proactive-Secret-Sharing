// party.h
#pragma once
#include "kzg.h"
#include "bls.h"
#include <map>
#include <set>
#include <optional>

// ----------------------------------------------------------------
// ShareData: what a party stores for a given sharing instance
// ----------------------------------------------------------------
struct ShareData {
    G1 C;       // KZG commitment to the polynomial
    Fr  share;  // f(i), party's share value
    G1  witness;// w_i, evaluation witness
};

// ----------------------------------------------------------------
// CoupledShareData: used in Handoff preparation
// For old committee P: holds (C, u_i, w_i) for [u]_t
// For new committee P': holds (Chat, uhat_i, what_i) for [uhat]_t'
// ----------------------------------------------------------------
struct CoupledShareEntry {
    // old committee side
    G1 C;
    Fr  u;
    G1  w;
    bool hasOld = false;

    // new committee side
    G1 Chat;
    Fr  uhat;
    G1  what;
    bool hasNew = false;
};

// ----------------------------------------------------------------
// BatchStore: stores n'-t' coupled sharings for a specific
// (P, t, P', t') configuration, produced by BatchGeneration
// ----------------------------------------------------------------
struct BatchKey {
    std::vector<size_t> old_ids;  // sorted ids of old committee
    std::vector<size_t> new_ids;  // sorted ids of new committee
    size_t t;
    size_t t_prime;

    bool operator==(const BatchKey& o) const {
        return old_ids == o.old_ids && new_ids == o.new_ids
            && t == o.t && t_prime == o.t_prime;
    }
};

struct BatchKeyHash {
    size_t operator()(const BatchKey& k) const {
        size_t seed = 0;
        auto hash_combine = [&](size_t v) {
            seed ^= std::hash<size_t>{}(v) + 0x9e3779b9 + (seed << 6) + (seed >> 2);
        };
        for (auto id : k.old_ids) hash_combine(id);
        hash_combine(0xDEADBEEF); // separator
        for (auto id : k.new_ids) hash_combine(id);
        hash_combine(k.t);
        hash_combine(k.t_prime);
        return seed;
    }
};

// One slot in the batch: a single coupled sharing with witnesses/commitments
struct BatchSlot {
    // old committee side
    G1 C_r;     // commitment to [r]_t
    Fr  r;      // r_i share value
    G1  w_r;    // witness for r_i

    // new committee side
    G1 Chat_r;  // commitment to [rhat]_t'
    Fr  rhat;   // rhat_i share value
    G1  what_r; // witness for rhat_i
};

// ----------------------------------------------------------------
// Party: represents a single participant
// ----------------------------------------------------------------
class Party {
public:
    size_t id;
    BLSKeyPair bls_kp;
    BLSPoP     bls_pop;

    // Current share of the secret (set after Share or Handoff)
    std::optional<ShareData> secret_share;

    // Storage for coupled sharing preparation (per dealer index)
    // old side: indexed by dealer id
    std::map<size_t, Fr>  U;   // u^{(j)}_i
    std::map<size_t, G1>  W;   // w^{(j)}_i
    std::map<size_t, G1>  C_map; // C^{(j)}

    // new side
    std::map<size_t, Fr>  Uhat;
    std::map<size_t, G1>  What;
    std::map<size_t, G1>  Chat_map;

    // Batch storage: BatchKey -> list of unused BatchSlots
    std::unordered_map<BatchKey, std::vector<BatchSlot>, BatchKeyHash> batch_store;

    // Corrupted dealer set (marked during FIN verification)
    std::set<size_t> corrupted_dealers;

    Party() = default;
    explicit Party(size_t _id) : id(_id) {
        bls_kp  = BLS_KeyGen();
        bls_pop = BLS_GenPoP(bls_kp.sk, bls_kp.pk);
    }

    // Erase all old-epoch secrets (called after successful Handoff)
    void eraseOldSecrets() {
        U.clear(); W.clear(); C_map.clear();
        Uhat.clear(); What.clear(); Chat_map.clear();
        // secret_share will be overwritten by new share
    }
};
// ====== END OF FILE: party.h ======
