#pragma once
#include "vss.h"
#include "coupled_sharing.h"
#include "batch_gen.h"
#include "refresh.h"
#include "reconstruct.h"

// ----------------------------------------------------------------
// Optional timing output of Handoff
//
// Wall-clock times of one Handoff in which every party of P and P' runs as
// a thread on one machine. Each window runs from the launch of its threads
// to the last join, so launch, waiting and synchronisation costs are
// included and the three windows do not overlap. Bookkeeping outside the
// windows (slot handling, merging dealer outputs) is the difference between
// the Handoff total and their sum.
// ----------------------------------------------------------------
struct HandoffTiming {
    double coupled_sharing_ms = 0.0;  // Algorithm 2: all dealers
    double batch_gen_ms       = 0.0;  // Algorithm 3: both committees
    double refresh_ms         = 0.0;  // Algorithm 4: all m secrets
};

struct PublicParams {
    KZGPublicKey kzg_pk;
    BLSRegistry  registry;
};

struct Committee {
    std::vector<size_t> ids;  // party ids, starting at 1; id i evaluates at x = i
    size_t              t;    // threshold
    size_t n() const { return ids.size(); }
};

// ----------------------------------------------------------------
// DPSS interface
//
// All algorithms take m secrets. Shares are returned as one map per secret
// from party id to the party's share data.
// ----------------------------------------------------------------
class DPSS {
public:
    // DPSS.Setup: KZG parameters for polynomials of degree at most D. Parties
    // are registered in pp.registry by the caller.
    static PublicParams Setup(size_t D);

    // DPSS.Share: a dealer shares the given secrets among the committee with
    // one instance of Algorithm 1 per secret.
    static std::vector<std::map<size_t, ShareData>> Share(
        const PublicParams& pp,
        const std::vector<Party>& parties,
        const Committee& committee,
        const std::vector<Fr>& secrets);

    // DPSS.Share with m random secrets, returned in secrets_out.
    static std::vector<std::map<size_t, ShareData>> Share(
        const PublicParams& pp,
        const std::vector<Party>& parties,
        const Committee& committee,
        size_t m,
        std::vector<Fr>& secrets_out);

    // DPSS.Handoff: transfers m secrets from the old to the new committee.
    // One run of Algorithms 2 and 3 yields n'-t' coupled sharings; further
    // batches are generated while m exceeds the available ones. Unused
    // sharings stay in batch_stores. The epoch index e of the new committee,
    // the batch index and the dealer index tag every coupled-sharing
    // statement.
    static std::vector<std::map<size_t, ShareData>> Handoff(
        const PublicParams& pp,
        const Committee& old_committee,
        const Committee& new_committee,
        const std::vector<std::map<size_t, ShareData>>& old_shares_batch,
        const std::vector<Party>& all_parties,
        BatchStoreMap& batch_stores,
        HandoffTiming* timing = nullptr,
        size_t epoch = 0);

    // DPSS.Reconstruct: recovers m secrets from the committee's shares.
    static std::vector<ReconResult> Reconstruct(
        const PublicParams& pp,
        const Committee& committee,
        const std::vector<std::map<size_t, ShareData>>& shares_batch);
};
