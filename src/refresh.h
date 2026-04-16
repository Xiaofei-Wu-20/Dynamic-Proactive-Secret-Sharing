// refresh.h
#pragma once
#include "party.h"
#include <optional>
#include <functional>

// ----------------------------------------------------------------
// Messages for Refresh (Algorithm 4)
// ----------------------------------------------------------------

// Sent by each P_i in P to constructor P^R
struct RefreshRec {
    size_t party_id;
    Fr     blinded_share;   // s'_i = s_i + r_i
    G1     blinded_witness; // w_i([s+r]_t) = w_i([s]_t) * w_i([r]_t)
};

// Broadcast by constructor P^R
struct RefreshRef {
    Fr blinded_secret;  // s + r
    G1 witness_at_0;    // w_0([s+r]_t)
};

// ----------------------------------------------------------------
// Result stored by new committee after refresh
// ----------------------------------------------------------------
struct RefreshResult {
    bool success = false;
    G1   C_new;       // C([s]_t')
    Fr   new_share;   // hat_s_i = (s+r) - rhat_i
    G1   new_witness; // hat_w_i([s]_t')
};

// ----------------------------------------------------------------
// Constructor P^R: collects blinded shares, reconstructs s+r
// ----------------------------------------------------------------
class RefreshConstructor {
public:
    RefreshConstructor(const KZGPublicKey& kzg_pk,
                       size_t t,
                       const G1& C_s_plus_r); // homomorphically derived

    // Receive blinded share from party i
    void receiveRec(const RefreshRec& rec);

    // Try to reconstruct and broadcast RefreshRef
    // Returns nullopt if not enough shares yet
    std::optional<RefreshRef> tryReconstruct();

private:
    const KZGPublicKey& kzg_pk_;
    size_t              t_;
    G1                  C_s_plus_r_;

    std::vector<RefreshRec> received_;
    std::set<size_t>        received_ids_;

    // Optimistic path: try two subsets
    std::optional<Polynomial> optimisticReconstruct();

    // Worst path: verify each share individually
    std::optional<Polynomial> worstPathReconstruct();
};

// ----------------------------------------------------------------
// RefreshParty: each member of P U P' processes RefreshRef
// ----------------------------------------------------------------
class RefreshParty {
public:
    RefreshParty(const KZGPublicKey& kzg_pk,
                 size_t my_id,
                 bool is_old,
                 bool is_new);

    // Compute blinded share to send to constructor (old committee)
    std::optional<RefreshRec> computeBlindedShare(
        const Fr&  s_i,
        const G1&  w_s_i,
        const Fr&  r_i,
        const G1&  w_r_i);

    // Process broadcast RefreshRef
    // C_s: commitment to [s]_t (from party storage)
    // C_r: commitment to [r]_t (from batch)
    // Chat_r: commitment to [rhat]_t' (from batch)
    // rhat_i: mask share for new committee
    // what_r_i: witness for rhat_i
    RefreshResult processRef(
        const RefreshRef& ref,
        const G1&  C_s,
        const G1&  C_r,
        const G1&  Chat_r,
        const Fr&  rhat_i,
        const G1&  what_r_i);

private:
    const KZGPublicKey& kzg_pk_;
    size_t              id_;
    bool                is_old_;
    bool                is_new_;
};
// ====== END OF FILE: refresh.h ======
