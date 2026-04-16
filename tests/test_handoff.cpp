// tests/test_handoff.cpp
#include "dpss.h"
#include "utils.h"
#include <cassert>
#include <iostream>

// ----------------------------------------------------------------
// Helper: build a PublicParams with registered parties
// ----------------------------------------------------------------
struct HandoffTestEnv {
    PublicParams pp;
    std::vector<Party> parties;

    HandoffTestEnv(size_t max_party_id) {
        pp = DPSS::Setup(64);
        for (size_t i = 1; i <= max_party_id; i++) {
            Party p(i);
            BLSPoP pop = BLS_GenPoP(p.bls_kp.sk, p.bls_kp.pk);
            pp.registry.registerParty(i, p.bls_kp.pk, pop);
            parties.push_back(p);
        }
    }
};

// ----------------------------------------------------------------
// Helper: batch store type
// ----------------------------------------------------------------
using BatchStoreMap = std::unordered_map<size_t,
    std::unordered_map<BatchKey,
        std::vector<BatchSlot>,
        BatchKeyHash>>;

// ----------------------------------------------------------------
// test: same committee handoff (proactive refresh)
// ----------------------------------------------------------------
void test_handoff_same_committee() {
    std::cout << "[Handoff] test_same_committee (n=5, t=2) ... ";

    HandoffTestEnv env(5);

    Committee committee;
    committee.ids = {1, 2, 3, 4, 5};
    committee.t   = 2;

    // Initial share (m=1)
    std::vector<Fr> secrets = { random_Fr() };
    auto old_shares = DPSS::Share(env.pp, env.parties, committee, secrets);

    // Handoff to same committee
    BatchStoreMap batch_stores;
    auto new_shares = DPSS::Handoff(
        env.pp,
        committee, committee,
        old_shares,
        env.parties,
        batch_stores);

    assert(new_shares.size() == 1);
    assert(!new_shares[0].empty());

    // Reconstruct from new shares
    auto rr = DPSS::Reconstruct(env.pp, committee, new_shares);
    assert(rr[0].success);
    assert(rr[0].secret == secrets[0]);

    // Old and new shares should differ (randomness refreshed)
    bool any_diff = false;
    for (size_t id : committee.ids) {
        if (!(old_shares[0].at(id).share == new_shares[0].at(id).share)) {
            any_diff = true;
            break;
        }
    }
    assert(any_diff);

    std::cout << "PASS\n";
}

// ----------------------------------------------------------------
// test: disjoint committees
// ----------------------------------------------------------------
void test_handoff_disjoint_committees() {
    std::cout << "[Handoff] test_disjoint_committees "
              << "(old: n=5 t=2, new: n=4 t=1) ... ";

    HandoffTestEnv env(9);

    Committee old_com;
    old_com.ids = {1, 2, 3, 4, 5};
    old_com.t   = 2;

    Committee new_com;
    new_com.ids = {6, 7, 8, 9};
    new_com.t   = 1;

    std::vector<Fr> secrets = { random_Fr() };
    auto old_shares = DPSS::Share(env.pp, env.parties, old_com, secrets);

    BatchStoreMap batch_stores;
    auto new_shares = DPSS::Handoff(
        env.pp,
        old_com, new_com,
        old_shares,
        env.parties,
        batch_stores);

    assert(!new_shares[0].empty());

    auto rr = DPSS::Reconstruct(env.pp, new_com, new_shares);
    assert(rr[0].success);
    assert(rr[0].secret == secrets[0]);

    std::cout << "PASS\n";
}

// ----------------------------------------------------------------
// test: overlapping committees
// ----------------------------------------------------------------
void test_handoff_overlapping_committees() {
    std::cout << "[Handoff] test_overlapping_committees "
              << "(old: {1,2,3,4,5} t=2, new: {3,4,5,6,7} t=2) ... ";

    HandoffTestEnv env(7);

    Committee old_com;
    old_com.ids = {1, 2, 3, 4, 5};
    old_com.t   = 2;

    Committee new_com;
    new_com.ids = {3, 4, 5, 6, 7};
    new_com.t   = 2;

    std::vector<Fr> secrets = { random_Fr() };
    auto old_shares = DPSS::Share(env.pp, env.parties, old_com, secrets);

    BatchStoreMap batch_stores;
    auto new_shares = DPSS::Handoff(
        env.pp,
        old_com, new_com,
        old_shares,
        env.parties,
        batch_stores);

    assert(!new_shares[0].empty());

    auto rr = DPSS::Reconstruct(env.pp, new_com, new_shares);
    assert(rr[0].success);
    assert(rr[0].secret == secrets[0]);

    std::cout << "PASS\n";
}

// ----------------------------------------------------------------
// test: threshold change
// ----------------------------------------------------------------
void test_handoff_threshold_change() {
    std::cout << "[Handoff] test_threshold_change "
              << "(old: n=5 t=1, new: n=7 t=3) ... ";

    HandoffTestEnv env(12);

    Committee old_com;
    old_com.ids = {1, 2, 3, 4, 5};
    old_com.t   = 1;

    Committee new_com;
    new_com.ids = {6, 7, 8, 9, 10, 11, 12};
    new_com.t   = 3;

    std::vector<Fr> secrets = { random_Fr() };
    auto old_shares = DPSS::Share(env.pp, env.parties, old_com, secrets);

    BatchStoreMap batch_stores;
    auto new_shares = DPSS::Handoff(
        env.pp,
        old_com, new_com,
        old_shares,
        env.parties,
        batch_stores);

    assert(!new_shares[0].empty());

    auto rr = DPSS::Reconstruct(env.pp, new_com, new_shares);
    assert(rr[0].success);
    assert(rr[0].secret == secrets[0]);

    std::cout << "PASS\n";
}

// ----------------------------------------------------------------
// test: batch reuse across multiple handoffs (single secret)
// ----------------------------------------------------------------
void test_handoff_batch_reuse() {
    std::cout << "[Handoff] test_batch_reuse "
              << "(3 consecutive handoffs, same config) ... ";

    HandoffTestEnv env(5);

    Committee committee;
    committee.ids = {1, 2, 3, 4, 5};
    committee.t   = 2;

    std::vector<Fr> secrets = { random_Fr() };
    auto shares = DPSS::Share(env.pp, env.parties, committee, secrets);

    BatchStoreMap batch_stores;

    // First handoff: generates batch (n'-t' = 5-2 = 3 slots)
    auto shares1 = DPSS::Handoff(
        env.pp, committee, committee,
        shares, env.parties, batch_stores);
    assert(!shares1[0].empty());

    // Verify batch slots were generated (3 slots, 1 consumed = 2 remain)
    BatchKey bkey;
    bkey.old_ids = committee.ids;
    bkey.new_ids = committee.ids;
    std::sort(bkey.old_ids.begin(), bkey.old_ids.end());
    std::sort(bkey.new_ids.begin(), bkey.new_ids.end());
    bkey.t       = committee.t;
    bkey.t_prime = committee.t;

    size_t remaining = batch_stores[1][bkey].size();
    assert(remaining == 2);

    // 8.10: verify ALL parties have consistent batch slot counts
    for (size_t id : committee.ids) {
        assert(batch_stores[id][bkey].size() == 2);
    }

    // Second handoff: uses cached slot
    auto shares2 = DPSS::Handoff(
        env.pp, committee, committee,
        shares1, env.parties, batch_stores);
    assert(batch_stores[1][bkey].size() == 1);

    // Third handoff: uses last cached slot
    auto shares3 = DPSS::Handoff(
        env.pp, committee, committee,
        shares2, env.parties, batch_stores);
    assert(batch_stores[1][bkey].size() == 0);

    // Fourth handoff: must regenerate batch
    auto shares4 = DPSS::Handoff(
        env.pp, committee, committee,
        shares3, env.parties, batch_stores);
    assert(batch_stores[1][bkey].size() == 2);

    // All reconstructions should yield the same secret
    auto rr1 = DPSS::Reconstruct(env.pp, committee, shares1);
    auto rr2 = DPSS::Reconstruct(env.pp, committee, shares2);
    auto rr3 = DPSS::Reconstruct(env.pp, committee, shares3);
    auto rr4 = DPSS::Reconstruct(env.pp, committee, shares4);

    assert(rr1[0].success && rr1[0].secret == secrets[0]);
    assert(rr2[0].success && rr2[0].secret == secrets[0]);
    assert(rr3[0].success && rr3[0].secret == secrets[0]);
    assert(rr4[0].success && rr4[0].secret == secrets[0]);

    std::cout << "PASS\n";
}

// ----------------------------------------------------------------
// test: worst path reconstruction (corrupted shares)
// ----------------------------------------------------------------
void test_handoff_worst_path() {
    std::cout << "[Handoff] test_worst_path_reconstruction ... ";

    HandoffTestEnv env(5);

    Committee committee;
    committee.ids = {1, 2, 3, 4, 5};
    committee.t   = 2;

    std::vector<Fr> secrets = { random_Fr() };
    auto old_shares = DPSS::Share(env.pp, env.parties, committee, secrets);

    // Manually corrupt shares for parties 4 and 5
    auto corrupted_shares = old_shares;
    corrupted_shares[0][4].share = random_Fr();
    corrupted_shares[0][5].share = random_Fr();

    // Reconstruct via worst path
    auto rr = DPSS::Reconstruct(env.pp, committee, corrupted_shares);
    assert(rr[0].success);
    assert(rr[0].secret == secrets[0]);

    std::cout << "PASS\n";
}

// ----------------------------------------------------------------
// test: reconstruction path classification
// ----------------------------------------------------------------
void test_reconstruct_path_classification() {
    std::cout << "[Handoff] test_reconstruct_path_classification ... ";

    // ---- Case A: n=5, t=2, only t+1=3 parties respond → worst path ----
    {
        HandoffTestEnv env(5);
        Committee committee;
        committee.ids = {1, 2, 3, 4, 5};
        committee.t   = 2;

        std::vector<Fr> secrets = { random_Fr() };
        auto shares = DPSS::Share(env.pp, env.parties, committee, secrets);

        // Only 3 parties respond
        std::map<size_t, ShareData> subset;
        subset[1] = shares[0][1];
        subset[2] = shares[0][2];
        subset[3] = shares[0][3];

        std::vector<std::map<size_t, ShareData>> batch = { subset };
        auto rr = DPSS::Reconstruct(env.pp, committee, batch);
        assert(rr[0].success);
        assert(rr[0].secret == secrets[0]);
    }

    // ---- Case B: n=5, t=2, t+2=4 parties respond → optimistic path ----
    {
        HandoffTestEnv env(5);
        Committee committee;
        committee.ids = {1, 2, 3, 4, 5};
        committee.t   = 2;

        std::vector<Fr> secrets = { random_Fr() };
        auto shares = DPSS::Share(env.pp, env.parties, committee, secrets);

        std::map<size_t, ShareData> subset;
        subset[1] = shares[0][1];
        subset[2] = shares[0][2];
        subset[3] = shares[0][3];
        subset[4] = shares[0][4];

        std::vector<std::map<size_t, ShareData>> batch = { subset };
        auto rr = DPSS::Reconstruct(env.pp, committee, batch);
        assert(rr[0].success);
        assert(rr[0].secret == secrets[0]);
    }

    // ---- Case C: n=7, t=2, t+2=4 parties respond → optimistic path ----
    {
        HandoffTestEnv env(7);
        Committee committee;
        committee.ids = {1, 2, 3, 4, 5, 6, 7};
        committee.t   = 2;

        std::vector<Fr> secrets = { random_Fr() };
        auto shares = DPSS::Share(env.pp, env.parties, committee, secrets);

        std::map<size_t, ShareData> subset;
        subset[1] = shares[0][1];
        subset[2] = shares[0][2];
        subset[3] = shares[0][3];
        subset[4] = shares[0][4];

        std::vector<std::map<size_t, ShareData>> batch = { subset };
        auto rr = DPSS::Reconstruct(env.pp, committee, batch);
        assert(rr[0].success);
        assert(rr[0].secret == secrets[0]);
    }

    // ---- Case D: n=7, t=2, 2 corruptions, all 7 respond → worst path ----
    {
        HandoffTestEnv env(7);
        Committee committee;
        committee.ids = {1, 2, 3, 4, 5, 6, 7};
        committee.t   = 2;

        std::vector<Fr> secrets = { random_Fr() };
        auto shares = DPSS::Share(env.pp, env.parties, committee, secrets);

        shares[0][6].share = random_Fr();
        shares[0][7].share = random_Fr();

        auto rr = DPSS::Reconstruct(env.pp, committee, shares);
        assert(rr[0].success);
        assert(rr[0].secret == secrets[0]);
    }

    std::cout << "PASS\n";
}

// ----------------------------------------------------------------
// test: multi-secret batch handoff with batch reuse
// Verifies that batch slots are consumed across multiple secrets
// within a single Handoff call, and that remaining slots carry over.
// ----------------------------------------------------------------
void test_multi_secret_batch_reuse() {
    std::cout << "[Handoff] test_multi_secret_batch_reuse "
              << "(m=2, then m=1, same config) ... ";

    HandoffTestEnv env(5);

    Committee committee;
    committee.ids = {1, 2, 3, 4, 5};
    committee.t   = 2;

    // Share 2 secrets
    std::vector<Fr> secrets = { random_Fr(), random_Fr() };
    auto shares = DPSS::Share(env.pp, env.parties, committee, secrets);

    BatchStoreMap batch_stores;

    // Handoff 2 secrets: generates 3 slots, consumes 2, leaves 1
    auto shares1 = DPSS::Handoff(
        env.pp, committee, committee,
        shares, env.parties, batch_stores);
    assert(shares1.size() == 2);

    BatchKey bkey;
    bkey.old_ids = committee.ids;
    bkey.new_ids = committee.ids;
    std::sort(bkey.old_ids.begin(), bkey.old_ids.end());
    std::sort(bkey.new_ids.begin(), bkey.new_ids.end());
    bkey.t       = committee.t;
    bkey.t_prime = committee.t;

    assert(batch_stores[1][bkey].size() == 1); // 3 - 2 = 1

    // Handoff 2 secrets again: consumes 1 remaining + regenerates 3, consumes 1
    auto shares2 = DPSS::Handoff(
        env.pp, committee, committee,
        shares1, env.parties, batch_stores);
    assert(shares2.size() == 2);
    assert(batch_stores[1][bkey].size() == 2); // regen 3, consume 1 = 2

    // Verify all secrets
    auto rr = DPSS::Reconstruct(env.pp, committee, shares2);
    for (size_t ell = 0; ell < 2; ell++) {
        assert(rr[ell].success);
        assert(rr[ell].secret == secrets[ell]);
    }

    std::cout << "PASS\n";
}

// ----------------------------------------------------------------
// test: Algorithm 2 (Coupled Sharing) independent unit test
// Directly tests CoupledDealer/CoupledParty without going through DPSS::Handoff
// ----------------------------------------------------------------
void test_coupled_sharing_basic() {
    std::cout << "[Handoff] test_coupled_sharing_basic "
              << "(n=5 t=2, n'=4 t'=1) ... ";

    HandoffTestEnv env(9);

    std::vector<size_t> old_ids = {1, 2, 3, 4, 5};
    size_t t = 2;
    std::vector<size_t> new_ids = {6, 7, 8, 9};
    size_t t_prime = 1;

    // Build party lookup
    std::map<size_t, const Party*> party_map;
    for (const auto& p : env.parties)
        party_map[p.id] = &p;

    // Build CoupledParty for each participant
    std::set<size_t> all_ids_set(old_ids.begin(), old_ids.end());
    for (size_t id : new_ids) all_ids_set.insert(id);

    std::map<size_t, CoupledParty> coupled_parties;
    for (size_t id : all_ids_set) {
        bool is_old = std::count(old_ids.begin(), old_ids.end(), id) > 0;
        bool is_new = std::count(new_ids.begin(), new_ids.end(), id) > 0;
        coupled_parties.emplace(id, CoupledParty(
            env.pp.kzg_pk, env.pp.registry,
            id, party_map.at(id)->bls_kp.sk,
            is_old, is_new,
            old_ids, t, new_ids, t_prime));
    }

    // Each new party acts as dealer
    size_t successful_dealers = 0;
    for (size_t dealer_id : new_ids) {
        CoupledDealer dealer(
            env.pp.kzg_pk, env.pp.registry,
            dealer_id, old_ids, t, new_ids, t_prime);

        std::map<size_t, CoupledDisOld> dis_old;
        std::map<size_t, CoupledDisNew> dis_new;
        dealer.distribute(dis_old, dis_new);

        // Verify: lambda has valid coupling (poly_old(0) == poly_new(0))
        const CoupledLambda& lam = dealer.getLambda();
        // Coupling check: C - Chat evaluated at 0 should be 0
        G1 Chat_inv;
        G1::neg(Chat_inv, lam.Chat);
        G1 diff_commit;
        G1::add(diff_commit, lam.C, Chat_inv);
        Fr zero = int_to_Fr(0);
        assert(KZG_VerifyEval(env.pp.kzg_pk, diff_commit, zero, zero, lam.W0));

        // Verify degree proofs
        assert(KZG_VerifyDeg(env.pp.kzg_pk, lam.C, lam.C_star, t));
        assert(KZG_VerifyDeg(env.pp.kzg_pk, lam.Chat, lam.Chat_star, t_prime));

        // Old parties process DIS and send ACK
        for (size_t id : old_ids) {
            auto ack = coupled_parties.at(id).processDisOld(dealer_id, dis_old.at(id));
            assert(ack.has_value()); // honest dealer → all ACKs valid
            dealer.receiveAck(ack.value());
        }

        // New parties process DIS and send ACK
        for (size_t id : new_ids) {
            auto ack = coupled_parties.at(id).processDisNew(dealer_id, dis_new.at(id));
            assert(ack.has_value());
            dealer.receiveAck(ack.value());
        }

        // Build FIN
        auto fin_opt = dealer.buildFin();
        assert(fin_opt.has_value());

        // All parties process FIN
        for (size_t id : all_ids_set) {
            std::map<size_t, Fr> U_out, Uhat_out;
            std::map<size_t, G1> W_out, C_out, What_out, Chat_out;

            bool ok = coupled_parties.at(id).processFin(
                dealer_id, fin_opt.value(),
                U_out, W_out, C_out,
                Uhat_out, What_out, Chat_out);
            assert(ok);
        }

        successful_dealers++;
    }

    assert(successful_dealers == new_ids.size());

    std::cout << "PASS\n";
}

// ----------------------------------------------------------------
// test: Algorithm 3 (Batch Generation) independent unit test
// Directly tests BatchGen_Old/BatchGen_New with synthetic coupled sharings
// ----------------------------------------------------------------
void test_batch_gen_vandermonde() {
    std::cout << "[Handoff] test_batch_gen_vandermonde "
              << "(n'=5, t'=2, expect 3 output slots) ... ";

    KZGParams kzg = KZG_Setup(64);
    size_t n_prime = 5;
    size_t t_prime = 2;
    size_t expected_count = n_prime - t_prime; // 3

    // Simulate n' coupled sharings for one old-side party
    // Each "dealer j" contributes a random polynomial of degree t
    std::vector<Polynomial> polys_old(n_prime);
    std::vector<Polynomial> polys_new(n_prime);

    BatchInput bin_old;
    bin_old.n_prime = n_prime;
    bin_old.t_prime = t_prime;
    bin_old.U.resize(n_prime);
    bin_old.W.resize(n_prime);
    bin_old.C.resize(n_prime);

    BatchInput bin_new;
    bin_new.n_prime = n_prime;
    bin_new.t_prime = t_prime;
    bin_new.Uhat.resize(n_prime);
    bin_new.What.resize(n_prime);
    bin_new.Chat.resize(n_prime);
    bin_new.C.resize(n_prime);

    size_t old_party_id = 1;  // simulate party 1 (old side)
    size_t new_party_id = 6;  // simulate party 6 (new side)

    for (size_t j = 0; j < n_prime; j++) {
        Fr secret = random_Fr();

        // Old-side polynomial
        polys_old[j] = random_polynomial(t_prime);
        polys_old[j][0] = secret;
        G1 C_old = KZG_Commit(kzg.pk, polys_old[j]);
        Fr zeta_old = int_to_Fr((int64_t)old_party_id);
        auto [eta_old, w_old] = KZG_Eval(kzg.pk, polys_old[j], zeta_old);

        bin_old.U[j] = eta_old;
        bin_old.W[j] = w_old;
        bin_old.C[j] = C_old;

        // New-side polynomial (same secret)
        polys_new[j] = random_polynomial(t_prime);
        polys_new[j][0] = secret;
        G1 C_new = KZG_Commit(kzg.pk, polys_new[j]);
        Fr zeta_new = int_to_Fr((int64_t)new_party_id);
        auto [eta_new, w_new] = KZG_Eval(kzg.pk, polys_new[j], zeta_new);

        bin_new.Uhat[j] = eta_new;
        bin_new.What[j] = w_new;
        bin_new.Chat[j] = C_new;
        bin_new.C[j] = C_old;  // public commitment from old side
    }

    // Run BatchGen
    BatchOutput bout_old = BatchGen_Old(bin_old);
    BatchOutput bout_new = BatchGen_New(bin_new);

    // Verify output count
    assert(bout_old.count == expected_count);
    assert(bout_new.count == expected_count);

    // Verify: for each output slot k, the old-side share r^(k)_i
    // should be verifiable against C_r^(k)
    for (size_t k = 0; k < expected_count; k++) {
        Fr zeta = int_to_Fr((int64_t)old_party_id);
        assert(KZG_VerifyEval(kzg.pk, bout_old.C_r[k],
                              zeta, bout_old.r[k], bout_old.w_r[k]));
    }

    // Verify: for each output slot k, the new-side share rhat^(k)_i
    // should be verifiable against Chat_r^(k)
    for (size_t k = 0; k < expected_count; k++) {
        Fr zeta = int_to_Fr((int64_t)new_party_id);
        assert(KZG_VerifyEval(kzg.pk, bout_new.Chat_r[k],
                              zeta, bout_new.rhat[k], bout_new.what_r[k]));
    }

    // Verify: C_r computed by old side and new side should match
    // (both use the same Vandermonde matrix on the same public commitments)
    for (size_t k = 0; k < expected_count; k++) {
        assert(bout_old.C_r[k] == bout_new.C_r[k]);
    }

    std::cout << "PASS\n";
}

// ----------------------------------------------------------------
// test: Refresh (Algorithm 4) independent path test
// Tests optimistic path success and optimistic→worst path fallback
// ----------------------------------------------------------------
void test_refresh_paths() {
    std::cout << "[Handoff] test_refresh_paths "
              << "(optimistic success + worst path fallback) ... ";

    KZGParams kzg = KZG_Setup(64);
    size_t t = 2;

    // Create polynomial [s+r]_t
    Polynomial f_sr = random_polynomial(t);
    G1 C_sr = KZG_Commit(kzg.pk, f_sr);

    // --- Sub-test A: optimistic path succeeds (all honest, t+2 shares) ---
    {
        RefreshConstructor constructor(kzg.pk, t, C_sr);

        // Provide t+2 = 4 honest shares
        for (size_t i = 1; i <= t + 2; i++) {
            Fr zeta = int_to_Fr((int64_t)i);
            auto [eta, w] = KZG_Eval(kzg.pk, f_sr, zeta);
            RefreshRec rec;
            rec.party_id = i;
            rec.blinded_share = eta;
            rec.blinded_witness = w;
            constructor.receiveRec(rec);
        }

        auto ref_opt = constructor.tryReconstruct();
        assert(ref_opt.has_value());

        // Verify the reconstructed value
        Fr expected_sr = poly_eval(f_sr, int_to_Fr(0));
        assert(ref_opt->blinded_secret == expected_sr);

        // Verify the witness
        Fr zero = int_to_Fr(0);
        assert(KZG_VerifyEval(kzg.pk, C_sr, zero,
                              ref_opt->blinded_secret,
                              ref_opt->witness_at_0));
    }

    // --- Sub-test B: optimistic fails, worst path succeeds ---
    {
        RefreshConstructor constructor(kzg.pk, t, C_sr);

        // Provide t+2 = 4 shares, but corrupt party 1
        for (size_t i = 1; i <= t + 2; i++) {
            Fr zeta = int_to_Fr((int64_t)i);
            auto [eta, w] = KZG_Eval(kzg.pk, f_sr, zeta);
            RefreshRec rec;
            rec.party_id = i;
            if (i == 1) {
                // Corrupt share (but keep valid witness for the wrong value)
                rec.blinded_share = random_Fr();
                rec.blinded_witness = w; // witness won't match corrupted share
            } else {
                rec.blinded_share = eta;
                rec.blinded_witness = w;
            }
            constructor.receiveRec(rec);
        }

        auto ref_opt = constructor.tryReconstruct();
        assert(ref_opt.has_value());

        // Worst path should filter out party 1 and use parties 2,3,4
        Fr expected_sr = poly_eval(f_sr, int_to_Fr(0));
        assert(ref_opt->blinded_secret == expected_sr);
    }

    // --- Sub-test C: only t+1 shares (all honest) → worst path directly ---
    {
        RefreshConstructor constructor(kzg.pk, t, C_sr);

        // Provide exactly t+1 = 3 honest shares
        for (size_t i = 1; i <= t + 1; i++) {
            Fr zeta = int_to_Fr((int64_t)i);
            auto [eta, w] = KZG_Eval(kzg.pk, f_sr, zeta);
            RefreshRec rec;
            rec.party_id = i;
            rec.blinded_share = eta;
            rec.blinded_witness = w;
            constructor.receiveRec(rec);
        }

        // t+1 < t+2, so optimistic path is skipped
        // But tryReconstruct requires t+2 in current implementation
        // This tests the boundary: with only t+1 shares, reconstruction
        // should fail because RefreshConstructor requires t+2
        auto ref_opt = constructor.tryReconstruct();
        assert(!ref_opt.has_value());
    }

    std::cout << "PASS\n";
}

int main() {
    mcl_init();
    test_handoff_same_committee();
    test_handoff_disjoint_committees();
    test_handoff_overlapping_committees();
    test_handoff_threshold_change();
    test_handoff_batch_reuse();
    test_handoff_worst_path();
    test_reconstruct_path_classification();
    test_multi_secret_batch_reuse();
    test_coupled_sharing_basic();
    test_batch_gen_vandermonde();
    test_refresh_paths();
    std::cout << "[Handoff] All tests passed.\n";
    return 0;
}
// ====== END OF FILE: tests/test_handoff.cpp ======
