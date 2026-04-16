// dpss.cpp
#include "dpss.h"
#include <stdexcept>
#include <algorithm>
#include <chrono>
#include <thread>
#include <mutex>
#include <vector>
#include <unordered_set>
#include <deque>

// ================================================================
// Setup
// ================================================================
PublicParams DPSS::Setup(size_t D) {
    PublicParams pp;
    KZGParams kzg = KZG_Setup(D);
    pp.kzg_pk = kzg.pk;
    // registry populated externally when parties register
    return pp;
}

// ================================================================
// Share — distribute m secrets (given secrets)
//
// For each secret s^(ℓ), the dealer runs an independent instance of
// Algorithm 1 (VSS). Upon completion, each party P_i holds
// (s^(ℓ)_i, w^(ℓ)_i, C([s^(ℓ)]_t)) for each ℓ ∈ [m].
//
// Multi-threaded: party processing loops run in parallel.
// ================================================================
std::vector<std::map<size_t, ShareData>> DPSS::Share(
    const PublicParams& pp,
    const std::vector<Party>& parties,
    const Committee& committee,
    const std::vector<Fr>& secrets)
{
    size_t m = secrets.size();
    size_t t = committee.t;

    // Build party lookup
    std::map<size_t, const Party*> party_map;
    for (const auto& p : parties)
        party_map[p.id] = &p;

    std::vector<std::map<size_t, ShareData>> result(m);

    // Parallelise the m VSS instances: each secret runs its full
    // three-round pipeline in an independent thread.  Each thread owns
    // its own dealer/vss_parties objects (no shared mutable state);
    // the only lock guards writes to result[ell] (distinct indices,
    // so contention is zero in practice).
    std::vector<std::thread> secret_threads;
    secret_threads.reserve(m);
    std::exception_ptr first_exc = nullptr;
    std::mutex exc_mtx;

    for (size_t ell = 0; ell < m; ell++) {
        secret_threads.emplace_back([&, ell]() {
            try {
                // Sample polynomial with f(0) = secret
                Polynomial f = random_polynomial(t);
                f[0] = secrets[ell];

                // Dealer runs VSS (Algorithm 1)
                VSSDealer dealer(pp.kzg_pk, pp.registry, committee.ids, t);
                auto dis_msgs = dealer.distribute(f);

                // Build VSSParty for each committee member
                std::map<size_t, VSSParty> vss_parties;
                for (size_t id : committee.ids) {
                    vss_parties.emplace(id, VSSParty(
                        pp.kzg_pk, pp.registry,
                        id, party_map.at(id)->bls_kp.sk,
                        committee.ids, t));
                }

                // Round 1: DIS -> ACK (parallel within this secret)
                {
                    std::mutex ack_mtx;
                    std::vector<std::thread> threads;
                    threads.reserve(committee.ids.size());
                    for (size_t id : committee.ids) {
                        threads.emplace_back([&, id]() {
                            auto ack_opt = vss_parties.at(id).processDis(dis_msgs.at(id));
                            if (ack_opt.has_value()) {
                                std::lock_guard<std::mutex> lock(ack_mtx);
                                dealer.receiveAck(ack_opt.value());
                            }
                        });
                    }
                    for (auto& th : threads) th.join();
                }

                // Round 2: build FIN (certificate) — sequential (single dealer)
                auto fin_opt = dealer.buildFin();
                if (!fin_opt.has_value())
                    throw std::runtime_error(
                        "DPSS::Share: not enough ACKs for secret " +
                        std::to_string(ell));

                // Round 3: parties process FIN (parallel within this secret)
                {
                    std::mutex result_mtx;
                    std::vector<std::thread> threads;
                    threads.reserve(committee.ids.size());
                    for (size_t id : committee.ids) {
                        threads.emplace_back([&, id]() {
                            VSSResult vr = vss_parties.at(id).processFin(fin_opt.value());
                            if (!vr.success)
                                throw std::runtime_error(
                                    "DPSS::Share: party " + std::to_string(id) +
                                    " failed FIN for secret " + std::to_string(ell));
                            ShareData sd;
                            sd.C       = vr.C;
                            sd.share   = vr.share;
                            sd.witness = vr.witness;
                            std::lock_guard<std::mutex> lock(result_mtx);
                            result[ell][id] = sd;
                        });
                    }
                    for (auto& th : threads) th.join();
                }
            } catch (...) {
                std::lock_guard<std::mutex> lk(exc_mtx);
                if (!first_exc) first_exc = std::current_exception();
            }
        });
    }
    for (auto& th : secret_threads) th.join();
    if (first_exc) std::rethrow_exception(first_exc);

    return result;
}

// ================================================================
// Share — dealer samples m random secrets
// ================================================================
std::vector<std::map<size_t, ShareData>> DPSS::Share(
    const PublicParams& pp,
    const std::vector<Party>& parties,
    const Committee& committee,
    size_t m,
    std::vector<Fr>& secrets_out)
{
    secrets_out.resize(m);
    for (size_t ell = 0; ell < m; ell++)
        secrets_out[ell] = random_Fr();
    return Share(pp, parties, committee, secrets_out);
}

// ================================================================
// Internal: generate batch slots (Algorithm 2 + 3)
// Returns the number of slots generated (= n' - t')
//
// Fully parallelized: all n' dealer pipelines run concurrently.
// Each dealer has its own CoupledParty set to avoid data races.
// Timing measures wall-clock time of each parallel phase.
// ================================================================
static size_t generateBatchSlots(
    const PublicParams& pp,
    const Committee& old_committee,
    const Committee& new_committee,
    const std::vector<Party>& all_parties,
    const BatchKey& bkey,
    std::unordered_map<size_t,
        std::unordered_map<BatchKey,
            std::vector<BatchSlot>,
            BatchKeyHash>>& batch_stores,
    HandoffTiming* timing = nullptr)
{
    using Clock = std::chrono::high_resolution_clock;
    using Ms    = std::chrono::duration<double, std::milli>;
    size_t t       = old_committee.t;
    size_t n_prime = new_committee.n();
    size_t t_prime = new_committee.t;

    std::map<size_t, const Party*> party_map;
    for (const auto& p : all_parties)
        party_map[p.id] = &p;

    // Clear any partial/stale slots before regenerating
    for (size_t id : old_committee.ids)
        batch_stores[id][bkey].clear();
    for (size_t id : new_committee.ids)
        batch_stores[id][bkey].clear();

    // -------------------------------------------------------
    // Algorithm 2: Verifiable Coupled Sharing
    // All n' dealers run their full pipeline in parallel.
    // Each dealer has its own CoupledParty instances to avoid
    // data races on cached_dis_ maps.
    // -------------------------------------------------------

    // Use unordered_set for O(1) membership tests instead of O(n) std::count.
    std::unordered_set<size_t> old_ids_set(
        old_committee.ids.begin(), old_committee.ids.end());
    std::unordered_set<size_t> new_ids_set_fast(
        new_committee.ids.begin(), new_committee.ids.end());

    // Collect all unique party ids
    auto all_ids_set = std::set<size_t>(
        old_committee.ids.begin(), old_committee.ids.end());
    for (size_t id : new_committee.ids)
        all_ids_set.insert(id);

    // Per-dealer output: U_dealer[dealer_idx][party_id] = value
    // dealer_idx is index into new_committee.ids (0..n'-1)
    struct DealerOutput {
        std::map<size_t, Fr>  U, Uhat;
        std::map<size_t, G1>  W, What;
        std::map<size_t, G1>  C, Chat;
        bool success = false;
    };
    std::vector<DealerOutput> dealer_outputs(n_prime);

    // --- All dealers execute in parallel ---
    auto t_cs_start = Clock::now();
    {
        std::vector<std::thread> dealer_threads;
        dealer_threads.reserve(n_prime);

        for (size_t di = 0; di < n_prime; di++) {
            dealer_threads.emplace_back([&, di]() {
                size_t dealer_id = new_committee.ids[di];

                // Each dealer thread has its own CoupledParty instances
                std::map<size_t, CoupledParty> local_parties;
                for (size_t id : all_ids_set) {
                    bool is_old = old_ids_set.count(id) > 0;   // O(1)
                    bool is_new = new_ids_set_fast.count(id) > 0; // O(1)
                    local_parties.emplace(id, CoupledParty(
                        pp.kzg_pk, pp.registry,
                        id, party_map.at(id)->bls_kp.sk,
                        is_old, is_new,
                        old_committee.ids, t,
                        new_committee.ids, t_prime));
                }

                // Step 1: Dealer distributes
                CoupledDealer dealer(
                    pp.kzg_pk, pp.registry,
                    dealer_id,
                    old_committee.ids, t,
                    new_committee.ids, t_prime);

                std::map<size_t, CoupledDisOld> dis_old;
                std::map<size_t, CoupledDisNew> dis_new;
                dealer.distribute(dis_old, dis_new);

                // Step 2: All parties process DIS (sequential within this dealer thread)
                for (size_t id : old_committee.ids) {
                    auto ack = local_parties.at(id)
                                   .processDisOld(dealer_id, dis_old.at(id));
                    if (ack.has_value())
                        dealer.receiveAck(ack.value());
                }
                for (size_t id : new_committee.ids) {
                    auto ack = local_parties.at(id)
                                   .processDisNew(dealer_id, dis_new.at(id));
                    if (ack.has_value())
                        dealer.receiveAck(ack.value());
                }

                // Step 3: Build FIN
                auto fin_opt = dealer.buildFin();
                if (!fin_opt.has_value()) return;
                const CoupledFin& fin = fin_opt.value();

                // Step 4: All parties process FIN
                DealerOutput& out = dealer_outputs[di];
                out.success = true;

                for (size_t id : all_ids_set) {
                    bool is_old_m = old_ids_set.count(id) > 0;     // O(1)
                    bool is_new_m = new_ids_set_fast.count(id) > 0; // O(1)

                    std::map<size_t, Fr>  U_out, Uhat_out;
                    std::map<size_t, G1>  W_out, C_out, What_out, Chat_out;

                    bool ok = local_parties.at(id).processFin(
                        dealer_id, fin,
                        U_out, W_out, C_out,
                        Uhat_out, What_out, Chat_out);
                    if (!ok) continue;

                    if (is_old_m && U_out.count(dealer_id)) {
                        out.U[id] = U_out[dealer_id];
                        out.W[id] = W_out[dealer_id];
                        out.C[id] = C_out[dealer_id];
                    }
                    if (is_new_m && Uhat_out.count(dealer_id)) {
                        out.Uhat[id] = Uhat_out[dealer_id];
                        out.What[id] = What_out[dealer_id];
                        out.Chat[id] = Chat_out[dealer_id];
                    }
                }
            });
        }
        for (auto& th : dealer_threads) th.join();
    }
    auto t_cs_end = Clock::now();
    double wc_coupled_sharing = Ms(t_cs_end - t_cs_start).count();

    // Merge dealer outputs into U_raw/Uhat_raw format for Batch Gen
    // U_raw[party_id][dealer_id] = value
    std::map<size_t, std::map<size_t, Fr>>  U_raw, Uhat_raw;
    std::map<size_t, std::map<size_t, G1>>  W_raw, What_raw;
    std::map<size_t, std::map<size_t, G1>>  C_raw, Chat_raw;

    for (size_t id : old_committee.ids) {
        for (size_t did : new_committee.ids) {
            U_raw[id][did]  = int_to_Fr(0);
            W_raw[id][did].clear();
            C_raw[id][did].clear();
        }
    }
    for (size_t id : new_committee.ids) {
        for (size_t did : new_committee.ids) {
            Uhat_raw[id][did]  = int_to_Fr(0);
            What_raw[id][did].clear();
            Chat_raw[id][did].clear();
        }
    }

    for (size_t di = 0; di < n_prime; di++) {
        if (!dealer_outputs[di].success) continue;
        size_t dealer_id = new_committee.ids[di];
        const DealerOutput& out = dealer_outputs[di];

        for (const auto& kv : out.U) U_raw[kv.first][dealer_id] = kv.second;
        for (const auto& kv : out.W) W_raw[kv.first][dealer_id] = kv.second;
        for (const auto& kv : out.C) C_raw[kv.first][dealer_id] = kv.second;
        for (const auto& kv : out.Uhat) Uhat_raw[kv.first][dealer_id] = kv.second;
        for (const auto& kv : out.What) What_raw[kv.first][dealer_id] = kv.second;
        for (const auto& kv : out.Chat) Chat_raw[kv.first][dealer_id] = kv.second;
    }

    // -------------------------------------------------------
    // Algorithm 3: Batch Generation (parallel across parties)
    //
    // Two phases to avoid data races when old & new committees
    // overlap: old parties write r/w_r/C_r first, then new
    // parties write rhat/what_r/Chat_r.
    // -------------------------------------------------------
    auto t_batch_start = Clock::now();

    std::vector<size_t> new_ids_sorted = new_committee.ids;
    std::sort(new_ids_sorted.begin(), new_ids_sorted.end());

    // Phase 1: Old committee parties run BatchGen_Old (parallel)
    {
        std::vector<std::thread> threads;
        threads.reserve(old_committee.ids.size());

        for (size_t id : old_committee.ids) {
            threads.emplace_back([&, id]() {
                BatchInput bin;
                bin.n_prime = n_prime;
                bin.t_prime = t_prime;
                bin.U.resize(n_prime);
                bin.W.resize(n_prime);
                bin.C.resize(n_prime);

                for (size_t k = 0; k < n_prime; k++) {
                    size_t did = new_ids_sorted[k];
                    bin.U[k] = U_raw[id][did];
                    bin.W[k] = W_raw[id][did];
                    bin.C[k] = C_raw[id][did];
                }

                BatchOutput bout = BatchGen_Old(bin);

                auto& store = batch_stores[id][bkey];
                size_t existing = store.size();
                store.resize(existing + bout.count);
                for (size_t k = 0; k < bout.count; k++) {
                    store[existing + k].r    = bout.r[k];
                    store[existing + k].w_r  = bout.w_r[k];
                    store[existing + k].C_r  = bout.C_r[k];
                    store[existing + k].rhat.clear();
                    store[existing + k].what_r.clear();
                    store[existing + k].Chat_r.clear();
                }
            });
        }
        for (auto& th : threads) th.join();
    }

    // Phase 2: New committee parties run BatchGen_New (parallel)
    {
        std::vector<std::thread> threads;
        threads.reserve(new_committee.ids.size());

        for (size_t id : new_committee.ids) {
            threads.emplace_back([&, id]() {
                BatchInput bin;
                bin.n_prime = n_prime;
                bin.t_prime = t_prime;
                bin.Uhat.resize(n_prime);
                bin.What.resize(n_prime);
                bin.Chat.resize(n_prime);
                bin.C.resize(n_prime);

                for (size_t k = 0; k < n_prime; k++) {
                    size_t did = new_ids_sorted[k];
                    bin.Uhat[k] = Uhat_raw[id][did];
                    bin.What[k] = What_raw[id][did];
                    bin.Chat[k] = Chat_raw[id][did];
                    size_t ref_old = old_committee.ids[0];
                    bin.C[k] = C_raw[ref_old][did];
                }

                BatchOutput bout = BatchGen_New(bin);

                auto& store = batch_stores[id][bkey];
                if (store.size() < bout.count)
                    store.resize(bout.count);
                for (size_t k = 0; k < bout.count; k++) {
                    store[k].rhat   = bout.rhat[k];
                    store[k].what_r = bout.what_r[k];
                    store[k].Chat_r = bout.Chat_r[k];
                    if (store[k].C_r.isZero())
                        store[k].C_r = bout.C_r[k];
                }
            });
        }
        for (auto& th : threads) th.join();
    }

    auto t_batch_end = Clock::now();
    double wc_batch_gen = Ms(t_batch_end - t_batch_start).count();

    // Accumulate wall-clock timing
    if (timing) {
        timing->coupled_sharing_ms   += wc_coupled_sharing;
        timing->batch_gen_ms         += wc_batch_gen;
        // Breakdown not available in fully-parallel mode;
        // report coupled_sharing as the dominant phase
        timing->dealer_distribute_ms += 0;
        timing->dealer_buildfin_ms   += 0;
        timing->process_dis_ms       += 0;
        timing->process_fin_ms       += 0;
    }

    return n_prime - t_prime;
}

// ================================================================
// Internal: refresh a single secret using one batch slot
//
// Multi-threaded: party processing loops run in parallel.
// ================================================================
static std::map<size_t, ShareData> refreshOneSecret(
    const PublicParams& pp,
    const Committee& old_committee,
    const Committee& new_committee,
    const std::map<size_t, ShareData>& old_shares,
    const std::map<size_t, BatchSlot>& slots,
    double* wall_clock_refresh_ms = nullptr)
{
    using Clock = std::chrono::high_resolution_clock;
    using Ms    = std::chrono::duration<double, std::milli>;

    size_t t = old_committee.t;

    // Use unordered_set for O(1) membership tests instead of O(n) std::count.
    std::unordered_set<size_t> old_id_set(
        old_committee.ids.begin(), old_committee.ids.end());
    std::unordered_set<size_t> new_id_set(
        new_committee.ids.begin(), new_committee.ids.end());

    // Step 1: derive C([s+r]_t) homomorphically
    size_t ref_old_id = old_committee.ids[0];
    G1 C_s  = old_shares.at(ref_old_id).C;
    G1 C_r  = slots.at(ref_old_id).C_r;
    G1 C_s_plus_r;
    G1::add(C_s_plus_r, C_s, C_r);

    // Constructor is first old party (simplified election)
    RefreshConstructor constructor(pp.kzg_pk, t, C_s_plus_r);

    // Build RefreshParty for each participant
    std::set<size_t> all_ids_set(
        old_committee.ids.begin(), old_committee.ids.end());
    for (size_t id : new_committee.ids)
        all_ids_set.insert(id);

    std::map<size_t, RefreshParty> refresh_parties;
    for (size_t id : all_ids_set) {
        bool is_old = old_id_set.count(id) > 0;  // O(1)
        bool is_new = new_id_set.count(id) > 0;  // O(1)
        refresh_parties.emplace(id,
            RefreshParty(pp.kzg_pk, id, is_old, is_new));
    }

    auto t_refresh_start = Clock::now();

    // Step 2: old committee sends blinded shares to constructor (parallel)
    {
        std::mutex rec_mtx;
        std::vector<std::thread> threads;
        threads.reserve(old_committee.ids.size());

        for (size_t id : old_committee.ids) {
            threads.emplace_back([&, id]() {
                const ShareData& sd  = old_shares.at(id);
                const BatchSlot& slot = slots.at(id);

                auto rec_opt = refresh_parties.at(id).computeBlindedShare(
                    sd.share, sd.witness,
                    slot.r, slot.w_r);
                if (!rec_opt.has_value())
                    throw std::runtime_error(
                        "Handoff: party " + std::to_string(id) +
                        " failed to compute blinded share");
                std::lock_guard<std::mutex> lock(rec_mtx);
                constructor.receiveRec(rec_opt.value());
            });
        }
        for (auto& th : threads) th.join();
    }

    // Step 3: constructor reconstructs and broadcasts (sequential)
    auto ref_opt = constructor.tryReconstruct();
    if (!ref_opt.has_value())
        throw std::runtime_error(
            "Handoff: constructor failed to reconstruct blinded secret");

    const RefreshRef& ref = ref_opt.value();

    // Step 4: new committee unblind (parallel)
    std::map<size_t, ShareData> new_shares;
    {
        std::mutex shares_mtx;
        std::vector<std::thread> threads;
        threads.reserve(new_committee.ids.size());

        for (size_t id : new_committee.ids) {
            threads.emplace_back([&, id]() {
                const BatchSlot& slot = slots.at(id);
                G1 C_r_for_new = slot.C_r;

                RefreshResult rr = refresh_parties.at(id).processRef(
                    ref,
                    C_s,
                    C_r_for_new,
                    slot.Chat_r,
                    slot.rhat,
                    slot.what_r);

                if (!rr.success)
                    throw std::runtime_error(
                        "Handoff: party " + std::to_string(id) +
                        " failed to process RefreshRef");

                ShareData sd;
                sd.C       = rr.C_new;
                sd.share   = rr.new_share;
                sd.witness = rr.new_witness;
                std::lock_guard<std::mutex> lock(shares_mtx);
                new_shares[id] = sd;
            });
        }
        for (auto& th : threads) th.join();
    }

    auto t_refresh_end = Clock::now();

    if (wall_clock_refresh_ms)
        *wall_clock_refresh_ms = Ms(t_refresh_end - t_refresh_start).count();

    return new_shares;
}

// ================================================================
// Handoff — batch refresh m secrets
//
// Batch generation produces n'-t' slots per round. If m secrets
// need refreshing, ceil(m / (n'-t')) rounds of Algorithm 2+3 are
// executed. Each slot is consumed exactly once per secret.
//
// Multi-threaded: all party processing loops run in parallel.
// All n' dealer pipelines in Coupled Sharing run concurrently.
// Timing reports wall-clock time of each parallel phase.
// ================================================================
std::vector<std::map<size_t, ShareData>> DPSS::Handoff(
    const PublicParams& pp,
    const Committee& old_committee,
    const Committee& new_committee,
    const std::vector<std::map<size_t, ShareData>>& old_shares_batch,
    const std::vector<Party>& all_parties,
    std::unordered_map<size_t,
        std::unordered_map<BatchKey,
            std::vector<BatchSlot>,
            BatchKeyHash>>& batch_stores,
    HandoffTiming* timing)
{
    size_t m = old_shares_batch.size();
    if (m == 0) return {};

    if (timing) {
        timing->coupled_sharing_ms   = 0.0;
        timing->batch_gen_ms         = 0.0;
        timing->refresh_ms           = 0.0;
        timing->batch_gen_rounds     = 0;
        timing->dealer_distribute_ms = 0.0;
        timing->dealer_buildfin_ms   = 0.0;
        timing->process_dis_ms       = 0.0;
        timing->process_fin_ms       = 0.0;
    }

    size_t n_prime = new_committee.n();
    size_t t_prime = new_committee.t;
    size_t slots_per_batch = n_prime - t_prime;

    // Build BatchKey for this configuration
    BatchKey bkey;
    bkey.old_ids = old_committee.ids;
    bkey.new_ids = new_committee.ids;
    std::sort(bkey.old_ids.begin(), bkey.old_ids.end());
    std::sort(bkey.new_ids.begin(), bkey.new_ids.end());
    bkey.t       = old_committee.t;
    bkey.t_prime = t_prime;

    std::vector<std::map<size_t, ShareData>> result(m);

    // Use a consume-index instead of store.erase(begin()) to avoid O(n)
    // shift operations.  Track how many slots each party has consumed;
    // bulk-erase once all secrets have been assigned their slots.
    // key: party_id -> number of slots already consumed
    std::unordered_map<size_t, size_t> consume_idx;

    // Pre-collect all batch slots (serial, state-dependent), then run
    // all m refreshOneSecret calls in parallel (each secret is fully
    // independent with no shared mutable state).

    // --- Phase 1: serial batch generation; collect slots per secret ---
    // slots_per_secret[ell] = {party_id -> BatchSlot}
    std::vector<std::map<size_t, BatchSlot>> slots_per_secret(m);

    for (size_t ell = 0; ell < m; ell++) {
        // Check if we have batch slots available
        auto slots_available = [&]() -> bool {
            for (size_t id : old_committee.ids) {
                auto& store = batch_stores[id];
                if (store.find(bkey) == store.end()) return false;
                size_t avail = store.at(bkey).size();
                size_t used  = consume_idx.count(id) ? consume_idx[id] : 0;
                if (used >= avail) return false;
            }
            for (size_t id : new_committee.ids) {
                auto& store = batch_stores[id];
                if (store.find(bkey) == store.end()) return false;
                size_t avail = store.at(bkey).size();
                size_t used  = consume_idx.count(id) ? consume_idx[id] : 0;
                if (used >= avail) return false;
            }
            return true;
        };

        if (!slots_available()) {
            // Bulk-erase all consumed slots before generating a new batch.
            for (auto& kv : consume_idx) {
                auto& store = batch_stores[kv.first][bkey];
                if (kv.second > 0 && kv.second <= store.size()) {
                    store.erase(store.begin(),
                                store.begin() + (ptrdiff_t)kv.second);
                }
            }
            consume_idx.clear();

            generateBatchSlots(pp, old_committee, new_committee,
                               all_parties, bkey, batch_stores,
                               timing);
            if (timing) timing->batch_gen_rounds++;
        }

        // Consume one batch slot per party (via index, no erase)
        std::map<size_t, BatchSlot>& slots = slots_per_secret[ell];

        for (size_t id : old_committee.ids) {
            auto& store = batch_stores[id][bkey];
            size_t& idx = consume_idx[id];
            if (idx >= store.size())
                throw std::runtime_error(
                    "Handoff: no batch slots for old party " +
                    std::to_string(id));
            slots[id] = store[idx++];
        }
        for (size_t id : new_committee.ids) {
            if (!slots.count(id)) {
                auto& store = batch_stores[id][bkey];
                size_t& idx = consume_idx[id];
                if (idx >= store.size())
                    throw std::runtime_error(
                        "Handoff: no batch slots for new party " +
                        std::to_string(id));
                slots[id] = store[idx++];
            }
        }
    }

    // Bulk-erase all consumed slots after all secrets have been assigned.
    for (auto& kv : consume_idx) {
        auto& store = batch_stores[kv.first][bkey];
        if (kv.second > 0 && kv.second <= store.size()) {
            store.erase(store.begin(),
                        store.begin() + (ptrdiff_t)kv.second);
        }
    }

    // --- Phase 2: parallel refresh of all m secrets ---
    // Each refreshOneSecret call is fully independent; safe to parallelise.
    {
        std::vector<std::thread> refresh_threads;
        refresh_threads.reserve(m);
        std::vector<double> wc_ref_ms_vec(m, 0.0);
        std::exception_ptr first_exc = nullptr;
        std::mutex exc_mtx;

        for (size_t ell = 0; ell < m; ell++) {
            refresh_threads.emplace_back([&, ell]() {
                try {
                    result[ell] = refreshOneSecret(
                        pp, old_committee, new_committee,
                        old_shares_batch[ell], slots_per_secret[ell],
                        timing ? &wc_ref_ms_vec[ell] : nullptr);
                } catch (...) {
                    std::lock_guard<std::mutex> lk(exc_mtx);
                    if (!first_exc) first_exc = std::current_exception();
                }
            });
        }
        for (auto& th : refresh_threads) th.join();
        if (first_exc) std::rethrow_exception(first_exc);

        if (timing) {
            for (size_t ell = 0; ell < m; ell++)
                timing->refresh_ms += wc_ref_ms_vec[ell];
        }
    }

    return result;
}

// ================================================================
// Reconstruct — recover m secrets
//
// Parallelise reconstruction of all m secrets: each Reconstructor
// only reads pp.kzg_pk (no shared mutable state), so all m instances
// can run concurrently without synchronisation.
// ================================================================
std::vector<ReconResult> DPSS::Reconstruct(
    const PublicParams& pp,
    const Committee& committee,
    const std::vector<std::map<size_t, ShareData>>& shares_batch)
{
    size_t m = shares_batch.size();
    std::vector<ReconResult> results(m);

    std::vector<std::thread> threads;
    threads.reserve(m);

    for (size_t ell = 0; ell < m; ell++) {
        threads.emplace_back([&, ell]() {
            const auto& shares = shares_batch[ell];

            if (shares.empty()) {
                results[ell].success = false;
                return;
            }

            size_t t_prime = committee.t;
            G1 C_s = shares.begin()->second.C;

            Reconstructor recon(pp.kzg_pk, t_prime, C_s);

            for (const auto& kv : shares) {
                ReconRec rec;
                rec.party_id = kv.first;
                rec.share    = kv.second.share;
                rec.witness  = kv.second.witness;
                recon.receiveShare(rec);
            }

            auto result = recon.tryReconstruct();
            if (!result.has_value()) {
                results[ell].success = false;
            } else {
                results[ell] = result.value();
            }
        });
    }
    for (auto& th : threads) th.join();

    return results;
}
// ====== END OF FILE: dpss.cpp ======
