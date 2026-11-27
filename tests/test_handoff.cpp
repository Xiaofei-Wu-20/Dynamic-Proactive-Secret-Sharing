#include "dpss.h"
#include "utils.h"
#include <algorithm>
#include <cassert>
#include <iostream>
#include <utility>

// ----------------------------------------------------------------
// Public parameters with registered parties 1..max_party_id
// ----------------------------------------------------------------
struct HandoffTestEnv {
    PublicParams pp;
    std::vector<Party> parties;

    HandoffTestEnv(size_t max_party_id) {
        pp = DPSS::Setup(64);
        for (size_t i = 1; i <= max_party_id; i++) {
            Party p(i);
            pp.registry.registerParty(i, p.bls_kp.pk, p.bls_pop);
            parties.push_back(p);
        }
    }
};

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

    // All parties hold the same number of unused slots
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
// test: DPSS.Reconstruct with corrupted shares
// ----------------------------------------------------------------
void test_reconstruct_corrupted_shares() {
    std::cout << "[Handoff] test_reconstruct_corrupted_shares ... ";

    HandoffTestEnv env(5);

    Committee committee;
    committee.ids = {1, 2, 3, 4, 5};
    committee.t   = 2;

    std::vector<Fr> secrets = { random_Fr() };
    auto old_shares = DPSS::Share(env.pp, env.parties, committee, secrets);

    // Parties 4 and 5 send wrong shares, which the pessimistic path filters
    // out
    auto corrupted_shares = old_shares;
    corrupted_shares[0][4].share = random_Fr();
    corrupted_shares[0][5].share = random_Fr();

    auto rr = DPSS::Reconstruct(env.pp, committee, corrupted_shares);
    assert(rr[0].success);
    assert(rr[0].secret == secrets[0]);

    std::cout << "PASS\n";
}

// ----------------------------------------------------------------
// test: branch taken by the reconstructor (Algorithm 5)
// ----------------------------------------------------------------
void test_reconstruct_paths() {
    std::cout << "[Handoff] test_reconstruct_paths ... ";

    KZGPublicKey kzg_pk = KZG_Setup(64);
    size_t t = 2;

    Polynomial f = random_polynomial(t);
    G1 C = KZG_Commit(kzg_pk, f);
    Fr secret = poly_eval(f, int_to_Fr(0));

    // Parties 1..count send their shares; those in corrupted send a wrong
    // one. Returns whether the secret was recovered and the branch taken.
    auto run = [&](size_t count, const std::set<size_t>& corrupted) {
        Reconstructor recon(kzg_pk, t, C);
        for (size_t i = 1; i <= count; i++) {
            auto [eta, w] = KZG_Eval(kzg_pk, f, int_to_Fr((int64_t)i));
            ReconRec rec;
            rec.party_id = i;
            rec.share    = corrupted.count(i) ? random_Fr() : eta;
            rec.witness  = w;
            recon.receiveShare(rec);
        }
        auto rr = recon.tryReconstruct();
        bool recovered = rr.has_value() && rr->success && rr->secret == secret;
        return std::make_pair(recovered, recon.lastPath());
    };

    // 2t+1 honest shares: points check
    assert(run(2 * t + 1, {}) == std::make_pair(true, ReconPath::Points));

    // t+1 and t+2 honest shares: commitment check
    assert(run(t + 1, {}) == std::make_pair(true, ReconPath::Commitment));
    assert(run(t + 2, {}) == std::make_pair(true, ReconPath::Commitment));

    // Corrupted shares inside or outside the candidate: pessimistic path
    assert(run(7, {6, 7}) == std::make_pair(true, ReconPath::Pessimistic));
    assert(run(7, {1, 2}) == std::make_pair(true, ReconPath::Pessimistic));
    assert(run(t + 2, {1}) == std::make_pair(true, ReconPath::Pessimistic));

    // Fewer than t+1 valid shares: no output
    assert(run(t + 1, {1}) == std::make_pair(false, ReconPath::None));
    assert(run(t, {}) == std::make_pair(false, ReconPath::None));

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
            assert(ack.has_value()); // the dealer is honest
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

    KZGPublicKey kzg_pk = KZG_Setup(64);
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
        G1 C_old = KZG_Commit(kzg_pk, polys_old[j]);
        Fr zeta_old = int_to_Fr((int64_t)old_party_id);
        auto [eta_old, w_old] = KZG_Eval(kzg_pk, polys_old[j], zeta_old);

        bin_old.U[j] = eta_old;
        bin_old.W[j] = w_old;
        bin_old.C[j] = C_old;

        // New-side polynomial (same secret)
        polys_new[j] = random_polynomial(t_prime);
        polys_new[j][0] = secret;
        G1 C_new = KZG_Commit(kzg_pk, polys_new[j]);
        Fr zeta_new = int_to_Fr((int64_t)new_party_id);
        auto [eta_new, w_new] = KZG_Eval(kzg_pk, polys_new[j], zeta_new);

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
        assert(KZG_VerifyEval(kzg_pk, bout_old.C_r[k],
                              zeta, bout_old.r[k], bout_old.w_r[k]));
    }

    // Verify: for each output slot k, the new-side share rhat^(k)_i
    // should be verifiable against Chat_r^(k)
    for (size_t k = 0; k < expected_count; k++) {
        Fr zeta = int_to_Fr((int64_t)new_party_id);
        assert(KZG_VerifyEval(kzg_pk, bout_new.Chat_r[k],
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
// test: branch taken by the refresh constructor (Algorithm 4)
// ----------------------------------------------------------------
void test_refresh_paths() {
    std::cout << "[Handoff] test_refresh_paths ... ";

    KZGPublicKey kzg_pk = KZG_Setup(64);
    size_t t = 2;

    // Create polynomial [s+r]_t
    Polynomial f_sr = random_polynomial(t);
    G1 C_sr = KZG_Commit(kzg_pk, f_sr);

    // --- Sub-test A: 2t+1 honest shares, points check ---
    {
        RefreshConstructor constructor(kzg_pk, t, C_sr);

        for (size_t i = 1; i <= 2 * t + 1; i++) {
            Fr zeta = int_to_Fr((int64_t)i);
            auto [eta, w] = KZG_Eval(kzg_pk, f_sr, zeta);
            RefreshRec rec;
            rec.party_id = i;
            rec.blinded_share = eta;
            rec.blinded_witness = w;
            constructor.receiveRec(rec);
        }

        auto ref_opt = constructor.tryReconstruct();
        assert(ref_opt.has_value());
        assert(constructor.lastPath() == RefreshPath::Points);

        Fr expected_sr = poly_eval(f_sr, int_to_Fr(0));
        assert(ref_opt->blinded_secret == expected_sr);

        Fr zero = int_to_Fr(0);
        assert(KZG_VerifyEval(kzg_pk, C_sr, zero,
                              ref_opt->blinded_secret,
                              ref_opt->witness_at_0));
    }

    // --- Sub-test B: t+2 shares, party 1 corrupted, pessimistic path ---
    {
        RefreshConstructor constructor(kzg_pk, t, C_sr);

        for (size_t i = 1; i <= t + 2; i++) {
            Fr zeta = int_to_Fr((int64_t)i);
            auto [eta, w] = KZG_Eval(kzg_pk, f_sr, zeta);
            RefreshRec rec;
            rec.party_id = i;
            rec.blinded_share = (i == 1) ? random_Fr() : eta;
            rec.blinded_witness = w;
            constructor.receiveRec(rec);
        }

        auto ref_opt = constructor.tryReconstruct();
        assert(ref_opt.has_value());
        // The candidate from parties 1, 2, 3 does not match the commitment,
        // so the pessimistic path filters party 1 out and uses 2, 3, 4.
        assert(constructor.lastPath() == RefreshPath::Pessimistic);
        Fr expected_sr = poly_eval(f_sr, int_to_Fr(0));
        assert(ref_opt->blinded_secret == expected_sr);
    }

    // --- Sub-test C: t+1 honest shares, commitment check ---
    // With fewer than 2t+1 shares the candidate is accepted when its
    // commitment equals the publicly derived C([s+r]_t).
    {
        RefreshConstructor constructor(kzg_pk, t, C_sr);

        for (size_t i = 1; i <= t + 1; i++) {
            Fr zeta = int_to_Fr((int64_t)i);
            auto [eta, w] = KZG_Eval(kzg_pk, f_sr, zeta);
            RefreshRec rec;
            rec.party_id = i;
            rec.blinded_share = eta;
            rec.blinded_witness = w;
            constructor.receiveRec(rec);
        }

        auto ref_opt = constructor.tryReconstruct();
        assert(ref_opt.has_value());
        assert(constructor.lastPath() == RefreshPath::Commitment);
        Fr expected_sr = poly_eval(f_sr, int_to_Fr(0));
        assert(ref_opt->blinded_secret == expected_sr);
    }

    // --- Sub-test D: t+1 shares with one corrupted, no output ---
    // The commitment comparison rejects the candidate and the pessimistic
    // path finds only t valid shares.
    {
        RefreshConstructor constructor(kzg_pk, t, C_sr);

        for (size_t i = 1; i <= t + 1; i++) {
            Fr zeta = int_to_Fr((int64_t)i);
            auto [eta, w] = KZG_Eval(kzg_pk, f_sr, zeta);
            RefreshRec rec;
            rec.party_id = i;
            rec.blinded_share = (i == 1) ? random_Fr() : eta;
            rec.blinded_witness = w;
            constructor.receiveRec(rec);
        }

        auto ref_opt = constructor.tryReconstruct();
        assert(!ref_opt.has_value());
        assert(constructor.lastPath() == RefreshPath::None);
    }

    // --- Sub-test E: t shares, no output before any check ---
    {
        RefreshConstructor constructor(kzg_pk, t, C_sr);
        for (size_t i = 1; i <= t; i++) {
            Fr zeta = int_to_Fr((int64_t)i);
            auto [eta, w] = KZG_Eval(kzg_pk, f_sr, zeta);
            RefreshRec rec;
            rec.party_id = i;
            rec.blinded_share = eta;
            rec.blinded_witness = w;
            constructor.receiveRec(rec);
        }
        assert(!constructor.tryReconstruct().has_value());
    }

    std::cout << "PASS\n";
}

// ----------------------------------------------------------------
// test: Algorithm 2 certificate semantics
//   (a) cross-role replay: an old-role ACK of a party in both committees
//       is not accepted as its new-role ACK, and a certificate built on
//       such a replay is rejected;
//   (b) first-DIS lock: a second statement from the same dealer in the
//       same instance is neither acknowledged nor stored, and a
//       certificate for it is rejected;
//   (c) cross-batch replay: a certificate of batch 0 is rejected by the
//       parties of batch 1;
//   (d) a party outside the signer set replenishes from the open set.
// ----------------------------------------------------------------
void test_coupled_sharing_certificate_binding() {
    std::cout << "[Handoff] test_coupled_sharing_certificate_binding "
              << "(old {1..5} t=2, new {3..7} t'=2, overlap {3,4,5}) ... ";

    HandoffTestEnv env(7);

    std::vector<size_t> old_ids = {1, 2, 3, 4, 5};
    size_t t = 2;
    std::vector<size_t> new_ids = {3, 4, 5, 6, 7};
    size_t t_prime = 2;
    const size_t epoch     = 1;
    const size_t dealer_id = 6;

    std::map<size_t, const Party*> party_map;
    for (const auto& p : env.parties) party_map[p.id] = &p;

    std::set<size_t> all_ids_set(old_ids.begin(), old_ids.end());
    for (size_t id : new_ids) all_ids_set.insert(id);

    auto make_parties = [&](size_t batch) {
        std::map<size_t, CoupledParty> ps;
        for (size_t id : all_ids_set) {
            bool is_old = std::count(old_ids.begin(), old_ids.end(), id) > 0;
            bool is_new = std::count(new_ids.begin(), new_ids.end(), id) > 0;
            ps.emplace(id, CoupledParty(
                env.pp.kzg_pk, env.pp.registry,
                id, party_map.at(id)->bls_kp.sk,
                is_old, is_new,
                old_ids, t, new_ids, t_prime,
                epoch, batch));
        }
        return ps;
    };
    auto make_dealer = [&](size_t batch) {
        return CoupledDealer(env.pp.kzg_pk, env.pp.registry, dealer_id,
                             old_ids, t, new_ids, t_prime, epoch, batch);
    };

    std::map<size_t, Fr> U, Uh;
    std::map<size_t, G1> W, C, Wh, Ch;

    // ---- (a) cross-role replay and (d) open-set replenishment ----
    {
        auto parties = make_parties(0);
        CoupledDealer dealer = make_dealer(0);
        std::map<size_t, CoupledDisOld> dis_old;
        std::map<size_t, CoupledDisNew> dis_new;
        dealer.distribute(dis_old, dis_new);

        // Party 3 acknowledges only its old-role share
        auto ack3_old = parties.at(3).processDisOld(dealer_id, dis_old.at(3));
        assert(ack3_old.has_value());

        // The adversary replays it as a new-role ACK
        CoupledAck forged = ack3_old.value();
        forged.is_new_committee = true;
        dealer.receiveAck(forged);
        dealer.receiveAck(ack3_old.value());

        for (size_t id : old_ids) {
            if (id == 3) continue;
            auto a = parties.at(id).processDisOld(dealer_id, dis_old.at(id));
            assert(a.has_value());
            dealer.receiveAck(a.value());
        }
        for (size_t id : new_ids) {
            if (id == 3) continue;
            auto a = parties.at(id).processDisNew(dealer_id, dis_new.at(id));
            assert(a.has_value());
            dealer.receiveAck(a.value());
        }

        auto fin = dealer.buildFin();
        assert(fin.has_value());
        // Party 3 is a new-role signer only if its new-role ACK was accepted
        assert(std::count(fin->I_prime.begin(), fin->I_prime.end(), 3) == 1);
        assert(std::count(fin->I.begin(), fin->I.end(), 3) == 0);

        // A certificate listing 3 as new-role signer on the strength of its
        // old-role signature is rejected by every party
        CoupledFin forged_fin = fin.value();
        forged_fin.I_prime.erase(
            std::remove(forged_fin.I_prime.begin(), forged_fin.I_prime.end(), 3),
            forged_fin.I_prime.end());
        forged_fin.open_shares_new.erase(3);
        forged_fin.open_witnesses_new.erase(3);
        {
            std::vector<G1> sigs = { forged_fin.sigma_hat, ack3_old->sigma };
            forged_fin.sigma_hat = BLS_Agg(sigs);
        }
        assert(!parties.at(4).processFin(dealer_id, forged_fin,
                                         U, W, C, Uh, Wh, Ch));

        // The genuine certificate is accepted; party 3 keeps its acknowledged
        // old-role share and replenishes its new-role share from the open set
        U.clear(); Uh.clear(); W.clear(); C.clear(); Wh.clear(); Ch.clear();
        assert(parties.at(3).processFin(dealer_id, fin.value(),
                                        U, W, C, Uh, Wh, Ch));
        assert(U.at(dealer_id) == dis_old.at(3).share);
        assert(Uh.at(dealer_id) == fin->open_shares_new.at(3));
        assert(KZG_VerifyEval(env.pp.kzg_pk, fin->lambda.Chat, int_to_Fr(3),
                              Uh.at(dealer_id), Wh.at(dealer_id)));
    }

    // ---- (b) first-DIS lock ----
    {
        auto parties = make_parties(0);
        CoupledDealer d1 = make_dealer(0);
        CoupledDealer d2 = make_dealer(0);   // second statement, same instance
        std::map<size_t, CoupledDisOld> dis_old1, dis_old2;
        std::map<size_t, CoupledDisNew> dis_new1, dis_new2;
        d1.distribute(dis_old1, dis_new1);
        d2.distribute(dis_old2, dis_new2);

        for (size_t id : old_ids) {
            auto a = parties.at(id).processDisOld(dealer_id, dis_old1.at(id));
            assert(a.has_value());
            d1.receiveAck(a.value());
        }
        for (size_t id : new_ids) {
            auto a = parties.at(id).processDisNew(dealer_id, dis_new1.at(id));
            assert(a.has_value());
            d1.receiveAck(a.value());
        }
        // The second statement is ignored in both roles
        for (size_t id : old_ids)
            assert(!parties.at(id).processDisOld(dealer_id, dis_old2.at(id)).has_value());
        for (size_t id : new_ids)
            assert(!parties.at(id).processDisNew(dealer_id, dis_new2.at(id)).has_value());
        assert(!d2.buildFin().has_value());

        auto fin1 = d1.buildFin();
        assert(fin1.has_value());

        // A certificate for the second statement does not verify
        CoupledFin fin2 = fin1.value();
        fin2.lambda = d2.getLambda();
        U.clear(); Uh.clear(); W.clear(); C.clear(); Wh.clear(); Ch.clear();
        assert(!parties.at(1).processFin(dealer_id, fin2, U, W, C, Uh, Wh, Ch));

        // The stored share is the acknowledged one
        assert(parties.at(1).processFin(dealer_id, fin1.value(),
                                        U, W, C, Uh, Wh, Ch));
        assert(U.at(dealer_id) == dis_old1.at(1).share);
    }

    // ---- (c) cross-batch replay ----
    {
        auto parties_b0 = make_parties(0);
        auto parties_b1 = make_parties(1);
        CoupledDealer dealer = make_dealer(0);
        std::map<size_t, CoupledDisOld> dis_old;
        std::map<size_t, CoupledDisNew> dis_new;
        dealer.distribute(dis_old, dis_new);

        for (size_t id : old_ids) {
            assert(!parties_b1.at(id).processDisOld(dealer_id, dis_old.at(id)).has_value());
            auto a = parties_b0.at(id).processDisOld(dealer_id, dis_old.at(id));
            assert(a.has_value());
            dealer.receiveAck(a.value());
        }
        for (size_t id : new_ids) {
            assert(!parties_b1.at(id).processDisNew(dealer_id, dis_new.at(id)).has_value());
            auto a = parties_b0.at(id).processDisNew(dealer_id, dis_new.at(id));
            assert(a.has_value());
            dealer.receiveAck(a.value());
        }
        auto fin0 = dealer.buildFin();
        assert(fin0.has_value());

        U.clear(); Uh.clear(); W.clear(); C.clear(); Wh.clear(); Ch.clear();
        assert(!parties_b1.at(4).processFin(dealer_id, fin0.value(),
                                            U, W, C, Uh, Wh, Ch));
        assert(parties_b0.at(4).processFin(dealer_id, fin0.value(),
                                           U, W, C, Uh, Wh, Ch));
    }

    std::cout << "PASS\n";
}

// ----------------------------------------------------------------
// test: every party verifies a statement itself, exactly once
//   The same statement handed to several parties is verified by each of
//   them. A party that meets the statement again, in the DIS of its other
//   role or in the FIN, reuses only its own result. Verification results
//   are never shared between parties.
// ----------------------------------------------------------------
void test_coupled_sharing_verification_scope() {
    std::cout << "[Handoff] test_coupled_sharing_verification_scope "
              << "(old {1..5} t=2, new {3..7} t'=2, overlap {3,4,5}) ... ";

    HandoffTestEnv env(7);

    std::vector<size_t> old_ids = {1, 2, 3, 4, 5};
    size_t t = 2;
    std::vector<size_t> new_ids = {3, 4, 5, 6, 7};
    size_t t_prime = 2;
    const size_t epoch     = 1;
    const size_t dealer_id = 6;

    std::map<size_t, const Party*> party_map;
    for (const auto& p : env.parties) party_map[p.id] = &p;

    std::set<size_t> all_ids_set(old_ids.begin(), old_ids.end());
    for (size_t id : new_ids) all_ids_set.insert(id);

    std::map<size_t, CoupledParty> parties;
    for (size_t id : all_ids_set) {
        bool is_old = std::count(old_ids.begin(), old_ids.end(), id) > 0;
        bool is_new = std::count(new_ids.begin(), new_ids.end(), id) > 0;
        parties.emplace(id, CoupledParty(
            env.pp.kzg_pk, env.pp.registry,
            id, party_map.at(id)->bls_kp.sk,
            is_old, is_new,
            old_ids, t, new_ids, t_prime,
            epoch, 0));
    }
    CoupledDealer dealer(env.pp.kzg_pk, env.pp.registry, dealer_id,
                         old_ids, t, new_ids, t_prime, epoch, 0);

    std::map<size_t, CoupledDisOld> dis_old;
    std::map<size_t, CoupledDisNew> dis_new;
    dealer.distribute(dis_old, dis_new);

    resetCoupledLambdaVerificationCount();

    // Every party processes its DIS; parties 3, 4, 5 process one per role.
    for (size_t id : old_ids) {
        auto a = parties.at(id).processDisOld(dealer_id, dis_old.at(id));
        assert(a.has_value());
        dealer.receiveAck(a.value());
    }
    for (size_t id : new_ids) {
        auto a = parties.at(id).processDisNew(dealer_id, dis_new.at(id));
        assert(a.has_value());
        dealer.receiveAck(a.value());
    }

    // Each of the 7 parties verified the statement exactly once. The second
    // role of an overlapping party hit that party's own memo.
    for (size_t id : all_ids_set)
        assert(parties.at(id).lambdaVerifications() == 1);
    assert(coupledLambdaVerificationCount() == all_ids_set.size());

    // The FIN carries the same statement; nobody verifies it again.
    auto fin = dealer.buildFin();
    assert(fin.has_value());
    std::map<size_t, Fr> U, Uh;
    std::map<size_t, G1> W, C, Wh, Ch;
    for (size_t id : all_ids_set) {
        U.clear(); Uh.clear(); W.clear(); C.clear(); Wh.clear(); Ch.clear();
        assert(parties.at(id).processFin(dealer_id, fin.value(),
                                         U, W, C, Uh, Wh, Ch));
        assert(parties.at(id).lambdaVerifications() == 1);
    }
    assert(coupledLambdaVerificationCount() == all_ids_set.size());

    // A fresh instance of party 2 has no memo and verifies the statement
    // itself, although six other parties already did.
    CoupledParty late(env.pp.kzg_pk, env.pp.registry,
                      2, party_map.at(2)->bls_kp.sk,
                      true, false, old_ids, t, new_ids, t_prime, epoch, 0);
    assert(late.processDisOld(dealer_id, dis_old.at(2)).has_value());
    assert(late.lambdaVerifications() == 1);
    assert(coupledLambdaVerificationCount() == all_ids_set.size() + 1);

    std::cout << "PASS\n";
}

int main() {
    mcl_init();
    test_handoff_same_committee();
    test_handoff_disjoint_committees();
    test_handoff_overlapping_committees();
    test_handoff_threshold_change();
    test_handoff_batch_reuse();
    test_reconstruct_corrupted_shares();
    test_reconstruct_paths();
    test_multi_secret_batch_reuse();
    test_coupled_sharing_basic();
    test_coupled_sharing_certificate_binding();
    test_coupled_sharing_verification_scope();
    test_batch_gen_vandermonde();
    test_refresh_paths();
    std::cout << "[Handoff] All tests passed.\n";
    return 0;
}
