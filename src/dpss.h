// dpss.h
#pragma once
#include "vss.h"
#include "coupled_sharing.h"
#include "batch_gen.h"
#include "refresh.h"
#include "reconstruct.h"

// ----------------------------------------------------------------
// Optional timing output for Handoff benchmarking
//
// All times are WALL-CLOCK times measured with multi-threaded
// parallel execution. Each phase spawns threads for all parties
// and measures the elapsed time from thread launch to join.
// This reflects real-world parallel deployment latency.
// ----------------------------------------------------------------
struct HandoffTiming {
    // Wall-clock time for each phase (with parallel party execution)
    double coupled_sharing_ms = 0.0;  // Algorithm 2: wall-clock
    double batch_gen_ms       = 0.0;  // Algorithm 3: wall-clock
    double refresh_ms         = 0.0;  // Algorithm 4: wall-clock
    size_t batch_gen_rounds   = 0;    // number of Batch Gen rounds

    // Breakdown of Coupled Sharing (wall-clock per sub-phase)
    double dealer_distribute_ms = 0.0;  // all dealers distribute in parallel
    double dealer_buildfin_ms   = 0.0;  // dealer buildFin (sequential per dealer)
    double process_dis_ms       = 0.0;  // all parties process DIS in parallel
    double process_fin_ms       = 0.0;  // all parties process FIN in parallel
};

// ----------------------------------------------------------------
// Top-level public parameters
// ----------------------------------------------------------------
struct PublicParams {
    KZGPublicKey kzg_pk;
    BLSRegistry  registry;
};

// ----------------------------------------------------------------
// Committee descriptor
// ----------------------------------------------------------------
struct Committee {
    std::vector<size_t> ids;    // party ids (1-indexed, used as eval points)
    size_t              t;      // threshold
    size_t n() const { return ids.size(); }
};

// ----------------------------------------------------------------
// DPSS top-level interface
//
// Multi-secret design: Share distributes m secrets in parallel,
// Handoff refreshes up to n'-t' secrets per batch generation,
// Reconstruct recovers m secrets.
// ----------------------------------------------------------------
class DPSS {
public:
    // DPSS.Setup
    static PublicParams Setup(size_t D);

    // DPSS.Share — distribute m secrets to committee P_0
    // A dealer D holds secrets and runs m independent VSS instances.
    // Returns: vector of m share-maps (one per secret), indexed by party id.
    // secrets: the m secrets to share (input)
    static std::vector<std::map<size_t, ShareData>> Share(
        const PublicParams& pp,
        const std::vector<Party>& parties,
        const Committee& committee,
        const std::vector<Fr>& secrets);

    // DPSS.Share — dealer samples m random secrets
    // secrets_out receives the actual secret values
    static std::vector<std::map<size_t, ShareData>> Share(
        const PublicParams& pp,
        const std::vector<Party>& parties,
        const Committee& committee,
        size_t m,
        std::vector<Fr>& secrets_out);

    // DPSS.Handoff — batch refresh m secrets from old to new committee
    // old_shares_batch: vector of m share-maps (one per secret)
    // Returns: vector of m new share-maps for new committee
    // Batch generation produces n'-t' slots; if m > n'-t', multiple
    // rounds of Algorithm 2+3 are executed automatically.
    static std::vector<std::map<size_t, ShareData>> Handoff(
        const PublicParams& pp,
        const Committee& old_committee,
        const Committee& new_committee,
        const std::vector<std::map<size_t, ShareData>>& old_shares_batch,
        const std::vector<Party>& all_parties,
        // batch store per party (modified in place)
        std::unordered_map<size_t,
            std::unordered_map<BatchKey,
                std::vector<BatchSlot>,
                BatchKeyHash>>& batch_stores,
        // optional timing output for benchmarking
        HandoffTiming* timing = nullptr);

    // DPSS.Reconstruct — recover m secrets
    // shares_batch: vector of m share-maps
    // Returns: vector of m ReconResults
    static std::vector<ReconResult> Reconstruct(
        const PublicParams& pp,
        const Committee& committee,
        const std::vector<std::map<size_t, ShareData>>& shares_batch);
};
// ====== END OF FILE: dpss.h ======
