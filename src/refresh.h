#pragma once
#include "party.h"
#include <optional>
#include <set>

// ----------------------------------------------------------------
// Refresh (Algorithm 4)
// ----------------------------------------------------------------

// Sent by each P_i in P to the constructor P^R
struct RefreshRec {
    size_t party_id;
    Fr     blinded_share;   // s'_i = s_i + r_i
    G1     blinded_witness; // w_i([s+r]_t) = w_i([s]_t) * w_i([r]_t)
};

// Broadcast by the constructor P^R
struct RefreshRef {
    Fr blinded_secret;  // s + r
    G1 witness_at_0;    // w_0([s+r]_t)
};

// Output of a member of the new committee
struct RefreshResult {
    bool success = false;
    G1   C_new;       // C([s]_t')
    Fr   new_share;   // hat_s_i = (s+r) - rhat_i
    G1   new_witness; // hat_w_i([s]_t')
};

// Branch of the reconstruction that produced the result
enum class RefreshPath {
    None = 0,      // reconstruction failed
    Points,        // |U| >= 2t+1 and all remaining shares agree
    Commitment,    // C([a]_t) == C([s+r]_t)
    Pessimistic,   // per-share VerifyEval
};

// ----------------------------------------------------------------
// Constructor P^R: collects blinded shares and reconstructs s+r
//
// The optimistic path interpolates a single candidate [a]_t from t+1
// received shares and accepts it through one of two pairing-free checks.
// The pessimistic path verifies shares individually.
// ----------------------------------------------------------------
class RefreshConstructor {
public:
    RefreshConstructor(const KZGPublicKey& kzg_pk,
                       size_t t,
                       const G1& C_s_plus_r); // C([s]_t) * C([r]_t)

    void receiveRec(const RefreshRec& rec);

    // Returns nullopt with fewer than t+1 shares, or fewer than t+1 valid
    // shares on the pessimistic path.
    std::optional<RefreshRef> tryReconstruct();

    // Branch taken by the last call of tryReconstruct.
    RefreshPath lastPath() const { return last_path_; }

private:
    const KZGPublicKey& kzg_pk_;
    size_t              t_;
    G1                  C_s_plus_r_;

    std::vector<RefreshRec> received_;
    std::set<size_t>        received_ids_;
    RefreshPath             last_path_ = RefreshPath::None;

    // Interpolate the candidate [a]_t from the first t+1 received shares (A).
    Polynomial reconstructCandidate() const;

    // Optimistic path, first check: at least 2t+1 shares were received and
    // every share outside A lies on the candidate. At most t of the examined
    // points are corrupted, so the candidate agrees with [s+r]_t on at least
    // t+1 honest points and therefore equals it. Field operations only.
    bool pointsAgree(const Polynomial& a) const;

    // Optimistic path, second check: the candidate commits to the publicly
    // derived C([s+r]_t). Needs only t+1 shares and one commitment, no pairing.
    bool commitmentAgrees(const Polynomial& a) const;

    // Pessimistic path: verify each share individually.
    std::optional<Polynomial> pessimisticReconstruct();
};

// Party side, for a member of P, of P', or of both.
class RefreshParty {
public:
    RefreshParty(const KZGPublicKey& kzg_pk,
                 size_t my_id,
                 bool is_old,
                 bool is_new);

    // Blinded share of a member of the old committee for the constructor.
    std::optional<RefreshRec> computeBlindedShare(
        const Fr&  s_i,
        const G1&  w_s_i,
        const Fr&  r_i,
        const G1&  w_r_i);

    // Verifies the broadcast against C([s]_t) * C([r]_t). A member of the new
    // committee then derives its share of [s]_t' from its share rhat_i of
    // [rhat]_t', the witness what_r_i and the commitment Chat_r.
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
