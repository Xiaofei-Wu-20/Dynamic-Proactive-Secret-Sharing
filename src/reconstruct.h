// reconstruct.h
#pragma once
#include "party.h"
#include <optional>

// ----------------------------------------------------------------
// Messages for Reconstruction (Algorithm 5)
// ----------------------------------------------------------------
struct ReconRec {
    size_t party_id;
    Fr     share;    // hat_s_i
    G1     witness;  // hat_w_i([s]_t')
};

struct ReconResult {
    bool success = false;
    Fr   secret;
};

// ----------------------------------------------------------------
// Reconstructor P^C
// ----------------------------------------------------------------
class Reconstructor {
public:
    Reconstructor(const KZGPublicKey& kzg_pk,
                  size_t t_prime,
                  const G1& C_s); // commitment to [s]_t'

    // Receive share from party i
    void receiveShare(const ReconRec& rec);

    // Try to recover secret
    // Returns nullopt if not enough shares yet
    std::optional<ReconResult> tryReconstruct();

private:
    const KZGPublicKey& kzg_pk_;
    size_t              t_prime_;
    G1                  C_s_;

    std::vector<ReconRec> received_;
    std::set<size_t>      received_ids_;

    // 11.8: Cache the result once reconstruction succeeds so that repeated
    // calls to tryReconstruct() (e.g. once per incoming share) are O(1)
    // after the first success instead of re-running interpolation each time.
    std::optional<ReconResult> cached_result_;

    std::optional<Fr> optimisticReconstruct();
    std::optional<Fr> worstPathReconstruct();
};
// ====== END OF FILE: reconstruct.h ======
