#pragma once
#include "kzg.h"
#include "bls.h"
#include <unordered_map>
#include <vector>

// What a party stores for one shared secret.
struct ShareData {
    G1 C;        // KZG commitment to the sharing polynomial
    Fr share;    // f(i)
    G1 witness;  // evaluation witness for f(i)
};

// Committee configuration (P, t, P', t') that a batch of coupled sharings
// was generated for.
struct BatchKey {
    std::vector<size_t> old_ids;  // sorted ids of the old committee
    std::vector<size_t> new_ids;  // sorted ids of the new committee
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
        hash_combine(0xDEADBEEF);  // separates the two id lists
        for (auto id : k.new_ids) hash_combine(id);
        hash_combine(k.t);
        hash_combine(k.t_prime);
        return seed;
    }
};

// One coupled sharing ([r]_t, [rhat]_t') produced by Batch Generation.
struct BatchSlot {
    // old committee side
    G1 C_r;     // commitment to [r]_t
    Fr r;       // share r_i
    G1 w_r;     // witness for r_i

    // new committee side
    G1 Chat_r;  // commitment to [rhat]_t'
    Fr rhat;    // share rhat_i
    G1 what_r;  // witness for rhat_i
};

// Unused batch slots of one party, keyed by committee configuration.
using BatchStore = std::unordered_map<BatchKey, std::vector<BatchSlot>, BatchKeyHash>;
// Batch stores of all parties, indexed by party id.
using BatchStoreMap = std::unordered_map<size_t, BatchStore>;

// A participant with its BLS key pair and proof of possession.
struct Party {
    size_t     id = 0;
    BLSKeyPair bls_kp;
    BLSPoP     bls_pop;

    Party() = default;
    explicit Party(size_t _id) : id(_id) {
        bls_kp  = BLS_KeyGen();
        bls_pop = BLS_GenPoP(bls_kp.sk, bls_kp.pk);
    }
};
