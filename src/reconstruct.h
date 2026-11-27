#pragma once
#include "party.h"
#include <optional>
#include <set>

// ----------------------------------------------------------------
// Reconstruction (Algorithm 5)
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

// Branch of the reconstruction that produced the result
enum class ReconPath {
    None = 0,
    Points,
    Commitment,
    Pessimistic,
};

// ----------------------------------------------------------------
// Reconstructor P^C
//
// Runs the same optimistic and pessimistic paths as RefreshConstructor. P^C
// needs no witness for its output and therefore stops at the constant term
// a_0 of the candidate [a]_t'.
// ----------------------------------------------------------------
class Reconstructor {
public:
    Reconstructor(const KZGPublicKey& kzg_pk,
                  size_t t_prime,
                  const G1& C_s); // commitment to [s]_t'

    void receiveShare(const ReconRec& rec);

    // Returns nullopt with fewer than t'+1 shares, and an unsuccessful result
    // with fewer than t'+1 valid shares on the pessimistic path.
    std::optional<ReconResult> tryReconstruct();

    // Branch taken by the call of tryReconstruct that produced the result.
    ReconPath lastPath() const { return last_path_; }

private:
    const KZGPublicKey& kzg_pk_;
    size_t              t_prime_;
    G1                  C_s_;

    std::vector<ReconRec> received_;
    std::set<size_t>      received_ids_;

    // Set once reconstruction succeeds, so that later calls of
    // tryReconstruct return the secret without interpolating again.
    std::optional<ReconResult> cached_result_;

    ReconPath             last_path_ = ReconPath::None;

    Polynomial reconstructCandidate() const;
    bool pointsAgree(const Polynomial& a) const;
    bool commitmentAgrees(const Polynomial& a) const;
    std::optional<Fr> pessimisticReconstruct();
};
