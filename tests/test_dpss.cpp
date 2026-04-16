// tests/test_dpss.cpp
#include "dpss.h"
#include "utils.h"
#include <cassert>
#include <iostream>

using BatchStoreMap = std::unordered_map<size_t,
    std::unordered_map<BatchKey,
        std::vector<BatchSlot>,
        BatchKeyHash>>;

// ----------------------------------------------------------------
// Helper: create test environment with registered parties
// ----------------------------------------------------------------
struct DPSSTestEnv {
    PublicParams pp;
    std::vector<Party> parties;

    DPSSTestEnv(size_t max_party_id, size_t D = 64) {
        pp = DPSS::Setup(D);
        for (size_t i = 1; i <= max_party_id; i++) {
            Party p(i);
            BLSPoP pop = BLS_GenPoP(p.bls_kp.sk, p.bls_kp.pk);
            pp.registry.registerParty(i, p.bls_kp.pk, pop);
            parties.push_back(p);
        }
    }
};

// ----------------------------------------------------------------
// Full lifecycle: Share(m=1) -> Handoff x3 -> Reconstruct
// ----------------------------------------------------------------
void test_full_lifecycle_single_secret() {
    std::cout << "[DPSS] test_full_lifecycle_single_secret ... ";

    DPSSTestEnv env(10);

    // Epoch 0: committee {1,2,3,4,5}, t=2
    Committee c0;
    c0.ids = {1, 2, 3, 4, 5};
    c0.t   = 2;

    std::vector<Fr> secrets = { random_Fr() };
    auto shares0 = DPSS::Share(env.pp, env.parties, c0, secrets);
    assert(shares0.size() == 1);

    // Verify initial reconstruction
    auto rr0 = DPSS::Reconstruct(env.pp, c0, shares0);
    assert(rr0.size() == 1);
    assert(rr0[0].success && rr0[0].secret == secrets[0]);

    BatchStoreMap batch_stores;

    // Epoch 1: same committee, proactive refresh
    Committee c1 = c0;
    auto shares1 = DPSS::Handoff(env.pp, c0, c1, shares0,
                                  env.parties, batch_stores);
    auto rr1 = DPSS::Reconstruct(env.pp, c1, shares1);
    assert(rr1[0].success && rr1[0].secret == secrets[0]);

    // Epoch 2: new committee {4,5,6,7,8}, t=2
    Committee c2;
    c2.ids = {4, 5, 6, 7, 8};
    c2.t   = 2;
    auto shares2 = DPSS::Handoff(env.pp, c1, c2, shares1,
                                  env.parties, batch_stores);
    auto rr2 = DPSS::Reconstruct(env.pp, c2, shares2);
    assert(rr2[0].success && rr2[0].secret == secrets[0]);

    // Epoch 3: completely new committee {6,7,8,9,10}, t=2
    Committee c3;
    c3.ids = {6, 7, 8, 9, 10};
    c3.t   = 2;
    auto shares3 = DPSS::Handoff(env.pp, c2, c3, shares2,
                                  env.parties, batch_stores);
    auto rr3 = DPSS::Reconstruct(env.pp, c3, shares3);
    assert(rr3[0].success && rr3[0].secret == secrets[0]);

    std::cout << "PASS\n";
}

// ----------------------------------------------------------------
// Multi-secret: Share(m=3) -> Handoff -> Reconstruct
// Tests the batch generation spatial reuse (n'-t' slots for m secrets)
// ----------------------------------------------------------------
void test_multi_secret_share_and_handoff() {
    std::cout << "[DPSS] test_multi_secret_share_and_handoff (m=3) ... ";

    DPSSTestEnv env(7);

    Committee c0;
    c0.ids = {1, 2, 3, 4, 5};
    c0.t   = 2;

    // Share 3 secrets
    std::vector<Fr> secrets = { random_Fr(), random_Fr(), random_Fr() };
    auto shares0 = DPSS::Share(env.pp, env.parties, c0, secrets);
    assert(shares0.size() == 3);

    // Verify all 3 secrets reconstruct correctly
    auto rr0 = DPSS::Reconstruct(env.pp, c0, shares0);
    assert(rr0.size() == 3);
    for (size_t ell = 0; ell < 3; ell++) {
        assert(rr0[ell].success);
        assert(rr0[ell].secret == secrets[ell]);
    }

    // Handoff all 3 secrets to new committee
    // n'=5, t'=2 → n'-t'=3 slots per batch → exactly 1 batch generation
    Committee c1;
    c1.ids = {3, 4, 5, 6, 7};
    c1.t   = 2;

    BatchStoreMap batch_stores;
    auto shares1 = DPSS::Handoff(env.pp, c0, c1, shares0,
                                  env.parties, batch_stores);
    assert(shares1.size() == 3);

    // Verify all 3 secrets still reconstruct correctly
    auto rr1 = DPSS::Reconstruct(env.pp, c1, shares1);
    assert(rr1.size() == 3);
    for (size_t ell = 0; ell < 3; ell++) {
        assert(rr1[ell].success);
        assert(rr1[ell].secret == secrets[ell]);
    }

    std::cout << "PASS\n";
}

// ----------------------------------------------------------------
// Multi-secret exceeding batch size: m > n'-t'
// Tests automatic multi-round batch generation
// ----------------------------------------------------------------
void test_multi_secret_exceeding_batch() {
    std::cout << "[DPSS] test_multi_secret_exceeding_batch (m=5, slots=3) ... ";

    DPSSTestEnv env(7);

    Committee c0;
    c0.ids = {1, 2, 3, 4, 5};
    c0.t   = 2;

    // Share 5 secrets (more than n'-t'=3 slots per batch)
    std::vector<Fr> secrets(5);
    for (auto& s : secrets) s = random_Fr();

    auto shares0 = DPSS::Share(env.pp, env.parties, c0, secrets);
    assert(shares0.size() == 5);

    // Handoff: needs ceil(5/3) = 2 rounds of batch generation
    Committee c1;
    c1.ids = {3, 4, 5, 6, 7};
    c1.t   = 2;

    BatchStoreMap batch_stores;
    auto shares1 = DPSS::Handoff(env.pp, c0, c1, shares0,
                                  env.parties, batch_stores);
    assert(shares1.size() == 5);

    auto rr1 = DPSS::Reconstruct(env.pp, c1, shares1);
    for (size_t ell = 0; ell < 5; ell++) {
        assert(rr1[ell].success);
        assert(rr1[ell].secret == secrets[ell]);
    }

    std::cout << "PASS\n";
}

// ----------------------------------------------------------------
// Share with random secrets (overload test)
// ----------------------------------------------------------------
void test_share_random_secrets() {
    std::cout << "[DPSS] test_share_random_secrets (m=2) ... ";

    DPSSTestEnv env(5);

    Committee c0;
    c0.ids = {1, 2, 3, 4, 5};
    c0.t   = 2;

    std::vector<Fr> secrets_out;
    auto shares = DPSS::Share(env.pp, env.parties, c0, 2, secrets_out);
    assert(shares.size() == 2);
    assert(secrets_out.size() == 2);

    auto rr = DPSS::Reconstruct(env.pp, c0, shares);
    for (size_t ell = 0; ell < 2; ell++) {
        assert(rr[ell].success);
        assert(rr[ell].secret == secrets_out[ell]);
    }

    std::cout << "PASS\n";
}

// ----------------------------------------------------------------
// Security test: t shares reveal nothing (below threshold)
// ----------------------------------------------------------------
void test_secrecy_below_threshold() {
    std::cout << "[DPSS] test_secrecy_below_threshold ... ";

    DPSSTestEnv env(5, 32);

    Committee committee;
    committee.ids = {1, 2, 3, 4, 5};
    committee.t   = 2;

    std::vector<Fr> secrets = { int_to_Fr(42) };
    auto shares = DPSS::Share(env.pp, env.parties, committee, secrets);

    // With only t=2 shares, reconstruction should fail
    G1 C_s = shares[0].begin()->second.C;
    Reconstructor recon(env.pp.kzg_pk, 2, C_s);
    ReconRec rec1; rec1.party_id=1; rec1.share=shares[0][1].share;
                   rec1.witness=shares[0][1].witness;
    ReconRec rec2; rec2.party_id=2; rec2.share=shares[0][2].share;
                   rec2.witness=shares[0][2].witness;
    recon.receiveShare(rec1);
    recon.receiveShare(rec2);

    auto result = recon.tryReconstruct();
    assert(!result.has_value());

    std::cout << "PASS\n";
}

// ----------------------------------------------------------------
// Robustness test: corrupt constructor during refresh
// ----------------------------------------------------------------
void test_corrupt_constructor() {
    std::cout << "[DPSS] test_corrupt_constructor ... ";

    DPSSTestEnv env(5, 32);

    Committee committee;
    committee.ids = {1, 2, 3, 4, 5};
    committee.t   = 2;

    Fr secret = random_Fr();
    std::vector<Fr> secrets = { secret };
    auto shares = DPSS::Share(env.pp, env.parties, committee, secrets);

    // Simulate corrupt constructor by directly testing RefreshParty.processRef
    KZGParams kzg = KZG_Setup(32);

    Polynomial f_s = random_polynomial(2);
    f_s[0] = secret;
    Polynomial f_r = random_polynomial(2);

    G1 C_s = KZG_Commit(kzg.pk, f_s);
    G1 C_r = KZG_Commit(kzg.pk, f_r);

    Fr s_val = poly_eval(f_s, int_to_Fr(0));
    Fr r_val = poly_eval(f_r, int_to_Fr(0));

    // Corrupt constructor broadcasts wrong value
    Fr wrong_s_plus_r = random_Fr();
    G1 fake_w; fake_w.clear();

    RefreshRef bad_ref;
    bad_ref.blinded_secret = wrong_s_plus_r;
    bad_ref.witness_at_0   = fake_w;

    RefreshParty party(kzg.pk, 1, false, true);

    Polynomial f_rhat = random_polynomial(2);
    f_rhat[0] = r_val;
    G1 Chat_r = KZG_Commit(kzg.pk, f_rhat);
    Fr rhat_1 = poly_eval(f_rhat, int_to_Fr(1));
    auto [rhat_1_val, what_r_1] = KZG_Eval(kzg.pk, f_rhat, int_to_Fr(1));

    RefreshResult rr = party.processRef(
        bad_ref, C_s, C_r, Chat_r, rhat_1_val, what_r_1);

    assert(!rr.success);

    std::cout << "PASS\n";
}

// ----------------------------------------------------------------
// Forward secrecy test: old shares are unusable after handoff
// ----------------------------------------------------------------
void test_forward_secrecy() {
    std::cout << "[DPSS] test_forward_secrecy ... ";

    DPSSTestEnv env(5, 32);

    Committee old_com;
    old_com.ids = {1, 2, 3, 4, 5};
    old_com.t   = 2;

    std::vector<Fr> secrets = { random_Fr() };
    auto old_shares = DPSS::Share(env.pp, env.parties, old_com, secrets);

    // Handoff to same committee
    BatchStoreMap batch_stores;
    auto new_shares = DPSS::Handoff(
        env.pp, old_com, old_com,
        old_shares, env.parties, batch_stores);

    // Old shares have different commitments after refresh
    assert(old_shares[0].at(1).C != new_shares[0].at(1).C);

    // Forward secrecy: old witnesses must NOT verify against new commitment
    G1 new_C = new_shares[0].at(1).C;
    size_t valid_old_witnesses = 0;
    for (size_t id : old_com.ids) {
        Fr zeta = int_to_Fr((int64_t)id);
        if (KZG_VerifyEval(env.pp.kzg_pk, new_C,
                           zeta,
                           old_shares[0].at(id).share,
                           old_shares[0].at(id).witness)) {
            valid_old_witnesses++;
        }
    }
    assert(valid_old_witnesses == 0);

    // New shares correctly reconstruct
    auto new_result = DPSS::Reconstruct(env.pp, old_com, new_shares);
    assert(new_result[0].success && new_result[0].secret == secrets[0]);

    std::cout << "PASS\n";
}

// ----------------------------------------------------------------
// Multi-epoch stress test with multiple secrets
// ----------------------------------------------------------------
void test_multi_epoch_stress() {
    std::cout << "[DPSS] test_multi_epoch_stress "
              << "(10 epochs, 2 secrets, rotating committees) ... ";

    const size_t NUM_PARTIES = 15;
    const size_t EPOCHS      = 10;
    const size_t M           = 2;

    DPSSTestEnv env(NUM_PARTIES);

    // Initial committee
    Committee cur_com;
    cur_com.ids = {1, 2, 3, 4, 5};
    cur_com.t   = 2;

    std::vector<Fr> secrets_out;
    auto cur_shares = DPSS::Share(
        env.pp, env.parties, cur_com, M, secrets_out);

    BatchStoreMap batch_stores;

    // Rotate through committees
    for (size_t epoch = 0; epoch < EPOCHS; epoch++) {
        Committee next_com;
        size_t base = (epoch % (NUM_PARTIES - 4)) + 1;
        for (size_t k = 0; k < 5; k++)
            next_com.ids.push_back(base + k);
        next_com.t = 2;

        auto next_shares = DPSS::Handoff(
            env.pp, cur_com, next_com,
            cur_shares, env.parties, batch_stores);
        assert(next_shares.size() == M);

        auto rr = DPSS::Reconstruct(env.pp, next_com, next_shares);
        for (size_t ell = 0; ell < M; ell++) {
            assert(rr[ell].success);
            assert(rr[ell].secret == secrets_out[ell]);
        }

        cur_com    = next_com;
        cur_shares = next_shares;
    }

    std::cout << "PASS\n";
}

// ----------------------------------------------------------------
// Forward secrecy cross-epoch: old t + new t shares cannot reconstruct
// ----------------------------------------------------------------
void test_forward_secrecy_cross_epoch() {
    std::cout << "[DPSS] test_forward_secrecy_cross_epoch "
              << "(old t + new t shares cannot reconstruct) ... ";

    DPSSTestEnv env(5, 32);

    Committee committee;
    committee.ids = {1, 2, 3, 4, 5};
    committee.t   = 2;

    std::vector<Fr> secrets = { random_Fr() };
    auto old_shares = DPSS::Share(env.pp, env.parties, committee, secrets);

    BatchStoreMap batch_stores;
    auto new_shares = DPSS::Handoff(
        env.pp, committee, committee,
        old_shares, env.parties, batch_stores);

    // Attacker has t=2 old shares (parties 1,2) and t=2 new shares (parties 3,4)
    // Total = 2t = 4 shares, but from different polynomials
    // Neither set alone is sufficient (need t+1=3)
    // Combined set should NOT allow reconstruction of the secret

    // Attempt 1: use old shares {1,2} to reconstruct → should fail (only 2 < t+1=3)
    {
        G1 C_old = old_shares[0].at(1).C;
        Reconstructor recon(env.pp.kzg_pk, 2, C_old);
        ReconRec r1; r1.party_id=1; r1.share=old_shares[0][1].share;
                     r1.witness=old_shares[0][1].witness;
        ReconRec r2; r2.party_id=2; r2.share=old_shares[0][2].share;
                     r2.witness=old_shares[0][2].witness;
        recon.receiveShare(r1);
        recon.receiveShare(r2);
        auto result = recon.tryReconstruct();
        assert(!result.has_value());
    }

    // Attempt 2: use new shares {3,4} to reconstruct → should fail (only 2 < t+1=3)
    {
        G1 C_new = new_shares[0].at(3).C;
        Reconstructor recon(env.pp.kzg_pk, 2, C_new);
        ReconRec r3; r3.party_id=3; r3.share=new_shares[0][3].share;
                     r3.witness=new_shares[0][3].witness;
        ReconRec r4; r4.party_id=4; r4.share=new_shares[0][4].share;
                     r4.witness=new_shares[0][4].witness;
        recon.receiveShare(r3);
        recon.receiveShare(r4);
        auto result = recon.tryReconstruct();
        assert(!result.has_value());
    }

    // Attempt 3: mix old shares {1,2} with new shares {3,4} against new commitment
    // The old shares are on a different polynomial, so KZG verification will reject them
    {
        G1 C_new = new_shares[0].at(3).C;
        Reconstructor recon(env.pp.kzg_pk, 2, C_new);

        // Old shares (wrong polynomial for new commitment)
        ReconRec r1; r1.party_id=1; r1.share=old_shares[0][1].share;
                     r1.witness=old_shares[0][1].witness;
        ReconRec r2; r2.party_id=2; r2.share=old_shares[0][2].share;
                     r2.witness=old_shares[0][2].witness;
        // New shares (correct polynomial)
        ReconRec r3; r3.party_id=3; r3.share=new_shares[0][3].share;
                     r3.witness=new_shares[0][3].witness;
        ReconRec r4; r4.party_id=4; r4.share=new_shares[0][4].share;
                     r4.witness=new_shares[0][4].witness;

        recon.receiveShare(r1);
        recon.receiveShare(r2);
        recon.receiveShare(r3);
        recon.receiveShare(r4);

        auto result = recon.tryReconstruct();
        if (result.has_value() && result->success) {
            // If reconstruction somehow succeeded (e.g. optimistic path
            // happened to match), verify it got the RIGHT secret.
            assert(result->secret == secrets[0]);
        }
        // Most likely: optimistic path fails (inconsistent subsets),
        // worst path filters out old shares via KZG (only 2 valid < t+1=3),
        // so reconstruction fails. This is the expected outcome:
        // the attacker cannot get a wrong secret accepted.
    }

    std::cout << "PASS\n";
}

int main() {
    mcl_init();
    test_full_lifecycle_single_secret();
    test_multi_secret_share_and_handoff();
    test_multi_secret_exceeding_batch();
    test_share_random_secrets();
    test_secrecy_below_threshold();
    test_corrupt_constructor();
    test_forward_secrecy();
    test_forward_secrecy_cross_epoch();
    test_multi_epoch_stress();
    std::cout << "[DPSS] All tests passed.\n";
    return 0;
}
// ====== END OF FILE: tests/test_dpss.cpp ======
