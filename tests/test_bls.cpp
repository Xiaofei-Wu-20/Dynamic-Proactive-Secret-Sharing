#include "bls.h"
#include "utils.h"
#include <cassert>
#include <iostream>

void test_bls_sign_verify() {
    std::cout << "[BLS] test_sign_verify ... ";
    BLSKeyPair kp = BLS_KeyGen();
    std::string msg = "hello dpss";
    G1 sig = BLS_Sign(kp.sk, msg);
    assert(BLS_Verify(kp.pk, msg, sig));

    // Wrong message
    assert(!BLS_Verify(kp.pk, "wrong message", sig));

    std::cout << "PASS\n";
}

void test_bls_pop() {
    std::cout << "[BLS] test_proof_of_possession ... ";
    BLSKeyPair kp = BLS_KeyGen();
    BLSPoP pop = BLS_GenPoP(kp.sk, kp.pk);
    assert(BLS_VerifyPoP(kp.pk, pop));

    // Wrong key
    BLSKeyPair kp2 = BLS_KeyGen();
    assert(!BLS_VerifyPoP(kp2.pk, pop));

    std::cout << "PASS\n";
}

void test_bls_multisig() {
    std::cout << "[BLS] test_multisig ... ";
    std::string msg = "committee message";
    size_t n = 5;

    std::vector<BLSKeyPair> kps(n);
    std::vector<G1> sigs(n);
    std::vector<G2> pks(n);

    for (size_t i = 0; i < n; i++) {
        kps[i] = BLS_KeyGen();
        sigs[i] = BLS_Sign(kps[i].sk, msg);
        pks[i]  = kps[i].pk;
    }

    G1 agg_sig = BLS_Agg(sigs);
    assert(BLS_VerifyAgg(pks, msg, agg_sig));

    // Wrong message
    assert(!BLS_VerifyAgg(pks, "wrong", agg_sig));

    // Missing one signer: should fail
    std::vector<G2> pks_partial(pks.begin(), pks.begin() + n - 1);
    assert(!BLS_VerifyAgg(pks_partial, msg, agg_sig));

    std::cout << "PASS\n";
}

void test_bls_registry() {
    std::cout << "[BLS] test_registry ... ";
    BLSRegistry reg;

    BLSKeyPair kp1 = BLS_KeyGen();
    BLSPoP     pop1 = BLS_GenPoP(kp1.sk, kp1.pk);
    assert(reg.registerParty(1, kp1.pk, pop1));
    assert(reg.isRegistered(1));

    // Duplicate registration with same key should succeed
    assert(reg.registerParty(1, kp1.pk, pop1));

    // Invalid PoP should fail
    BLSKeyPair kp2 = BLS_KeyGen();
    BLSPoP     fake_pop = BLS_GenPoP(kp1.sk, kp1.pk); // proof for another key
    assert(!reg.registerParty(2, kp2.pk, fake_pop));
    assert(!reg.isRegistered(2));

    // Valid registration
    BLSPoP pop2 = BLS_GenPoP(kp2.sk, kp2.pk);
    assert(reg.registerParty(2, kp2.pk, pop2));
    assert(reg.isRegistered(2));

    // getPK
    const G2& pk1_ret = reg.getPK(1);
    assert(pk1_ret == kp1.pk);

    // getPK for unknown id throws
    bool threw = false;
    try { reg.getPK(999); }
    catch (const std::runtime_error&) { threw = true; }
    assert(threw);

    std::cout << "PASS\n";
}

void test_bls_rogue_key_resistance() {
    std::cout << "[BLS] test_rogue_key_resistance ... ";
    // Rogue key pk_rogue = h^x * pk_honest^{-1}: the aggregate of pk_honest
    // and pk_rogue is h^x for an x known to the adversary, who does not know
    // the secret key of pk_rogue.
    BLSKeyPair honest = BLS_KeyGen();
    BLSKeyPair adv = BLS_KeyGen();
    Fr x = random_nonzero_Fr();
    G2 h = BLS_get_h();
    G2 hx; G2::mul(hx, h, x);
    G2 pk_honest_inv; G2::neg(pk_honest_inv, honest.pk);
    G2 pk_rogue; G2::add(pk_rogue, hx, pk_honest_inv);

    // A proof computed with a different secret key is rejected, so the
    // rogue key cannot be registered.
    BLSPoP fake_pop = BLS_GenPoP(adv.sk, pk_rogue);
    assert(!BLS_VerifyPoP(pk_rogue, fake_pop));

    BLSRegistry reg;
    assert(!reg.registerParty(1, pk_rogue, fake_pop));

    std::cout << "PASS\n";
}

int main() {
    mcl_init();
    test_bls_sign_verify();
    test_bls_pop();
    test_bls_multisig();
    test_bls_registry();
    test_bls_rogue_key_resistance();
    std::cout << "[BLS] All tests passed.\n";
    return 0;
}
