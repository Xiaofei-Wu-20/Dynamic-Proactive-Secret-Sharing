#include "dpss.h"
#include <algorithm>
#include <chrono>
#include <exception>
#include <mutex>
#include <stdexcept>
#include <thread>
#include <unordered_set>

// ================================================================
// Setup
// ================================================================
PublicParams DPSS::Setup(size_t D) {
    PublicParams pp;
    pp.kzg_pk = KZG_Setup(D);
    return pp;
}

// ================================================================
// Share
//
// The dealer runs one instance of Algorithm 1 per secret. On completion,
// each party P_i holds its share, the witness and the commitment of every
// secret. The m instances run in parallel, and within an instance the
// parties run in parallel.
// ================================================================
std::vector<std::map<size_t, ShareData>> DPSS::Share(
    const PublicParams& pp,
    const std::vector<Party>& parties,
    const Committee& committee,
    const std::vector<Fr>& secrets)
{
    size_t m = secrets.size();
    size_t t = committee.t;

    std::map<size_t, const Party*> party_map;
    for (const auto& p : parties)
        party_map[p.id] = &p;

    std::vector<std::map<size_t, ShareData>> result(m);

    // Each thread owns the dealer and party objects of its instance and
    // writes only to result[ell].
    std::vector<std::thread> secret_threads;
    secret_threads.reserve(m);
    std::exception_ptr first_exc = nullptr;
    std::mutex exc_mtx;

    for (size_t ell = 0; ell < m; ell++) {
        secret_threads.emplace_back([&, ell]() {
            try {
                Polynomial f = random_polynomial(t);
                f[0] = secrets[ell];

                // The instance tag is (sid = index of the secret in this
                // call, dealer = 0)
                VSSDealer dealer(pp.kzg_pk, pp.registry, committee.ids, t,
                                 /*sid*/ ell, /*dealer_id*/ 0);
                auto dis_msgs = dealer.distribute(f);

                std::map<size_t, VSSParty> vss_parties;
                for (size_t id : committee.ids) {
                    vss_parties.emplace(id, VSSParty(
                        pp.kzg_pk, pp.registry,
                        id, party_map.at(id)->bls_kp.sk,
                        committee.ids, t));
                }

                // Parties process DIS and return ACK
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

                // Dealer builds FIN
                auto fin_opt = dealer.buildFin();
                if (!fin_opt.has_value())
                    throw std::runtime_error(
                        "DPSS::Share: not enough ACKs for secret " +
                        std::to_string(ell));

                // Parties process FIN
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
// Share with m random secrets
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
// One batch of n'-t' coupled sharings (Algorithms 2 and 3)
//
// The n' dealers run in parallel. A party verifies the statements of
// different dealers independently, so every dealer thread works on its own
// set of CoupledParty objects.
// ================================================================
static void generateBatchSlots(
    const PublicParams& pp,
    const Committee& old_committee,
    const Committee& new_committee,
    const std::vector<Party>& all_parties,
    const BatchKey& bkey,
    BatchStoreMap& batch_stores,
    size_t epoch,          // e: epoch index of the new committee
    size_t batch_index,    // b: index of this batch within the handoff
    HandoffTiming* timing)
{
    using Clock = std::chrono::high_resolution_clock;
    using Ms    = std::chrono::duration<double, std::milli>;
    size_t t       = old_committee.t;
    size_t n_prime = new_committee.n();
    size_t t_prime = new_committee.t;

    std::map<size_t, const Party*> party_map;
    for (const auto& p : all_parties)
        party_map[p.id] = &p;

    // A batch is generated only after all earlier slots are consumed
    for (size_t id : old_committee.ids)
        batch_stores[id][bkey].clear();
    for (size_t id : new_committee.ids)
        batch_stores[id][bkey].clear();

    // -------------------------------------------------------
    // Algorithm 2: Verifiable Coupled Sharing
    // -------------------------------------------------------

    std::unordered_set<size_t> old_ids_set(
        old_committee.ids.begin(), old_committee.ids.end());
    std::unordered_set<size_t> new_ids_set(
        new_committee.ids.begin(), new_committee.ids.end());

    // P u P'
    std::set<size_t> all_ids_set(
        old_committee.ids.begin(), old_committee.ids.end());
    all_ids_set.insert(new_committee.ids.begin(), new_committee.ids.end());

    // Outputs of all parties for one dealer, keyed by party id
    struct DealerOutput {
        std::map<size_t, Fr>  U, Uhat;
        std::map<size_t, G1>  W, What;
        std::map<size_t, G1>  C, Chat;
        bool success = false;
    };
    std::vector<DealerOutput> dealer_outputs(n_prime);

    auto t_cs_start = Clock::now();
    {
        std::vector<std::thread> dealer_threads;
        dealer_threads.reserve(n_prime);

        for (size_t di = 0; di < n_prime; di++) {
            dealer_threads.emplace_back([&, di]() {
                size_t dealer_id = new_committee.ids[di];

                std::map<size_t, CoupledParty> local_parties;
                for (size_t id : all_ids_set) {
                    bool is_old = old_ids_set.count(id) > 0;
                    bool is_new = new_ids_set.count(id) > 0;
                    local_parties.emplace(id, CoupledParty(
                        pp.kzg_pk, pp.registry,
                        id, party_map.at(id)->bls_kp.sk,
                        is_old, is_new,
                        old_committee.ids, t,
                        new_committee.ids, t_prime,
                        epoch, batch_index));
                }

                // Dealer sends DIS
                CoupledDealer dealer(
                    pp.kzg_pk, pp.registry,
                    dealer_id,
                    old_committee.ids, t,
                    new_committee.ids, t_prime,
                    epoch, batch_index);

                std::map<size_t, CoupledDisOld> dis_old;
                std::map<size_t, CoupledDisNew> dis_new;
                dealer.distribute(dis_old, dis_new);

                // Parties process DIS and return ACK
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

                // Dealer builds FIN
                auto fin_opt = dealer.buildFin();
                if (!fin_opt.has_value()) return;
                const CoupledFin& fin = fin_opt.value();

                // Parties process FIN
                DealerOutput& out = dealer_outputs[di];
                out.success = true;

                for (size_t id : all_ids_set) {
                    bool is_old = old_ids_set.count(id) > 0;
                    bool is_new = new_ids_set.count(id) > 0;

                    std::map<size_t, Fr>  U_out, Uhat_out;
                    std::map<size_t, G1>  W_out, C_out, What_out, Chat_out;

                    bool ok = local_parties.at(id).processFin(
                        dealer_id, fin,
                        U_out, W_out, C_out,
                        Uhat_out, What_out, Chat_out);
                    if (!ok) continue;

                    if (is_old && U_out.count(dealer_id)) {
                        out.U[id] = U_out[dealer_id];
                        out.W[id] = W_out[dealer_id];
                        out.C[id] = C_out[dealer_id];
                    }
                    if (is_new && Uhat_out.count(dealer_id)) {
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

    // Regroup the outputs per party: U_raw[party_id][dealer_id]. A dealer
    // whose sharing failed contributes zero shares and identity elements.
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
    // Algorithm 3: Batch Generation
    //
    // A party in both committees owns one store, so the old-committee
    // outputs are written first and the new-committee outputs second.
    // -------------------------------------------------------
    auto t_batch_start = Clock::now();

    std::vector<size_t> new_ids_sorted = new_committee.ids;
    std::sort(new_ids_sorted.begin(), new_ids_sorted.end());

    // Old committee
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

    // New committee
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

    if (timing) {
        timing->coupled_sharing_ms += wc_coupled_sharing;
        timing->batch_gen_ms       += wc_batch_gen;
    }
}

// ================================================================
// Refresh of one secret with one coupled sharing (Algorithm 4)
//
// The parties of each committee run in parallel.
// ================================================================
static std::map<size_t, ShareData> refreshOneSecret(
    const PublicParams& pp,
    const Committee& old_committee,
    const Committee& new_committee,
    const std::map<size_t, ShareData>& old_shares,
    const std::map<size_t, BatchSlot>& slots)
{
    size_t t = old_committee.t;

    std::unordered_set<size_t> old_id_set(
        old_committee.ids.begin(), old_committee.ids.end());
    std::unordered_set<size_t> new_id_set(
        new_committee.ids.begin(), new_committee.ids.end());

    // C([s+r]_t) = C([s]_t) * C([r]_t); the commitments are public and
    // identical for all parties
    size_t ref_old_id = old_committee.ids[0];
    G1 C_s  = old_shares.at(ref_old_id).C;
    G1 C_r  = slots.at(ref_old_id).C_r;
    G1 C_s_plus_r;
    G1::add(C_s_plus_r, C_s, C_r);

    RefreshConstructor constructor(pp.kzg_pk, t, C_s_plus_r);

    std::set<size_t> all_ids_set(
        old_committee.ids.begin(), old_committee.ids.end());
    all_ids_set.insert(new_committee.ids.begin(), new_committee.ids.end());

    std::map<size_t, RefreshParty> refresh_parties;
    for (size_t id : all_ids_set) {
        bool is_old = old_id_set.count(id) > 0;
        bool is_new = new_id_set.count(id) > 0;
        refresh_parties.emplace(id,
            RefreshParty(pp.kzg_pk, id, is_old, is_new));
    }

    // Old committee sends blinded shares to the constructor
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

    // Constructor reconstructs s+r and broadcasts it
    auto ref_opt = constructor.tryReconstruct();
    if (!ref_opt.has_value())
        throw std::runtime_error(
            "Handoff: constructor failed to reconstruct blinded secret");

    const RefreshRef& ref = ref_opt.value();

    // New committee verifies the broadcast and removes the mask
    std::map<size_t, ShareData> new_shares;
    {
        std::mutex shares_mtx;
        std::vector<std::thread> threads;
        threads.reserve(new_committee.ids.size());

        for (size_t id : new_committee.ids) {
            threads.emplace_back([&, id]() {
                const BatchSlot& slot = slots.at(id);

                RefreshResult rr = refresh_parties.at(id).processRef(
                    ref,
                    C_s,
                    slot.C_r,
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

    return new_shares;
}

// ================================================================
// Handoff
//
// One batch yields n'-t' coupled sharings and every secret consumes one,
// so a store without leftovers needs ceil(m / (n'-t')) batches. The
// batches are generated one after another; the m refreshes then run in
// parallel.
// ================================================================
std::vector<std::map<size_t, ShareData>> DPSS::Handoff(
    const PublicParams& pp,
    const Committee& old_committee,
    const Committee& new_committee,
    const std::vector<std::map<size_t, ShareData>>& old_shares_batch,
    const std::vector<Party>& all_parties,
    BatchStoreMap& batch_stores,
    HandoffTiming* timing,
    size_t epoch)
{
    size_t m = old_shares_batch.size();
    if (m == 0) return {};

    if (timing) *timing = HandoffTiming{};

    BatchKey bkey;
    bkey.old_ids = old_committee.ids;
    bkey.new_ids = new_committee.ids;
    std::sort(bkey.old_ids.begin(), bkey.old_ids.end());
    std::sort(bkey.new_ids.begin(), bkey.new_ids.end());
    bkey.t       = old_committee.t;
    bkey.t_prime = new_committee.t;

    std::set<size_t> all_ids_set(
        old_committee.ids.begin(), old_committee.ids.end());
    all_ids_set.insert(new_committee.ids.begin(), new_committee.ids.end());

    std::vector<std::map<size_t, ShareData>> result(m);

    // Number of slots each party has consumed from its store. The consumed
    // prefix is erased before a new batch is generated and at the end.
    std::unordered_map<size_t, size_t> consumed;
    auto erase_consumed = [&]() {
        for (const auto& kv : consumed) {
            auto& store = batch_stores[kv.first][bkey];
            store.erase(store.begin(),
                        store.begin() + (ptrdiff_t)kv.second);
        }
        consumed.clear();
    };

    // b: index of the batch within this handoff, part of the instance tag
    // (e, b, i) of every coupled-sharing statement
    size_t batch_index = 0;

    // Assign one coupled sharing to every secret, generating batches as
    // needed: slots_per_secret[ell][party_id]
    std::vector<std::map<size_t, BatchSlot>> slots_per_secret(m);

    for (size_t ell = 0; ell < m; ell++) {
        auto slots_available = [&]() -> bool {
            for (size_t id : all_ids_set) {
                auto& store = batch_stores[id];
                auto it = store.find(bkey);
                if (it == store.end()) return false;
                if (consumed[id] >= it->second.size()) return false;
            }
            return true;
        };

        if (!slots_available()) {
            erase_consumed();
            generateBatchSlots(pp, old_committee, new_committee,
                               all_parties, bkey, batch_stores,
                               epoch, batch_index++, timing);
        }

        std::map<size_t, BatchSlot>& slots = slots_per_secret[ell];
        for (size_t id : all_ids_set) {
            auto& store = batch_stores[id][bkey];
            size_t& idx = consumed[id];
            if (idx >= store.size())
                throw std::runtime_error(
                    "Handoff: no batch slots for party " +
                    std::to_string(id));
            slots[id] = store[idx++];
        }
    }
    erase_consumed();

    // Refresh all m secrets in parallel
    {
        using Clock = std::chrono::high_resolution_clock;
        using Ms    = std::chrono::duration<double, std::milli>;

        std::vector<std::thread> refresh_threads;
        refresh_threads.reserve(m);
        std::exception_ptr first_exc = nullptr;
        std::mutex exc_mtx;

        auto t_ref_start = Clock::now();
        for (size_t ell = 0; ell < m; ell++) {
            refresh_threads.emplace_back([&, ell]() {
                try {
                    result[ell] = refreshOneSecret(
                        pp, old_committee, new_committee,
                        old_shares_batch[ell], slots_per_secret[ell]);
                } catch (...) {
                    std::lock_guard<std::mutex> lk(exc_mtx);
                    if (!first_exc) first_exc = std::current_exception();
                }
            });
        }
        for (auto& th : refresh_threads) th.join();
        auto t_ref_end = Clock::now();
        if (first_exc) std::rethrow_exception(first_exc);

        if (timing)
            timing->refresh_ms = Ms(t_ref_end - t_ref_start).count();
    }

    return result;
}

// ================================================================
// Reconstruct
//
// The m secrets are reconstructed in parallel.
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
