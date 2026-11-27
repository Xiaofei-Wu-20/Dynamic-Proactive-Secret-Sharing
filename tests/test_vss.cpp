#include "dpss.h"
#include "utils.h"
#include <cassert>
#include <iostream>

// KZG parameters and a committee of n registered parties
struct VSSTestEnv {
    KZGPublicKey            kzg_pk;
    BLSRegistry             registry;
    std::vector<Party>      parties;
    Committee               committee;

    VSSTestEnv(size_t n, size_t t) {
        kzg_pk = KZG_Setup(32);
        committee.t = t;

        for (size_t i = 1; i <= n; i++) {
            Party p(i);
            registry.registerParty(i, p.bls_kp.pk, p.bls_pop);
            parties.push_back(p);
            committee.ids.push_back(i);
        }
    }
};

void test_vss_honest_dealer() {
    std::cout << "[VSS] test_honest_dealer (n=5, t=2) ... ";
    VSSTestEnv env(5, 2);

    Fr secret = random_Fr();
    Polynomial f = random_polynomial(2);
    f[0] = secret;

    VSSDealer dealer(env.kzg_pk, env.registry, env.committee.ids, 2);
    auto dis_msgs = dealer.distribute(f);

    std::map<size_t, VSSParty> vss_parties;
    for (size_t i = 1; i <= 5; i++) {
        vss_parties.emplace(i, VSSParty(
            env.kzg_pk, env.registry,
            i, env.parties[i-1].bls_kp.sk,
            env.committee.ids, 2));
    }

    // Round 1
    for (size_t i = 1; i <= 5; i++) {
        auto ack = vss_parties.at(i).processDis(dis_msgs.at(i));
        assert(ack.has_value());
        dealer.receiveAck(ack.value());
    }

    // Build FIN
    auto fin_opt = dealer.buildFin();
    assert(fin_opt.has_value());

    // All parties process FIN
    std::vector<Fr> shares;
    G1 common_C;
    for (size_t i = 1; i <= 5; i++) {
        VSSResult vr = vss_parties.at(i).processFin(fin_opt.value());
        assert(vr.success);
        shares.push_back(vr.share);
        if (i == 1) common_C = vr.C;
        else assert(vr.C == common_C);
    }

    // Reconstruct from t+1=3 shares
    std::vector<Fr> xs, ys;
    for (size_t i = 0; i < 3; i++) {
        xs.push_back(int_to_Fr((int64_t)(i + 1)));
        ys.push_back(shares[i]);
    }
    Polynomial recovered = lagrange_interpolate(xs, ys);
    Fr recovered_secret  = poly_eval(recovered, int_to_Fr(0));
    assert(recovered_secret == secret);

    std::cout << "PASS\n";
}

void test_vss_missing_parties() {
    std::cout << "[VSS] test_missing_parties (n=7, t=2, 2 non-responsive) ... ";
    VSSTestEnv env(7, 2);

    Polynomial f = random_polynomial(2);
    Fr secret = f[0];

    VSSDealer dealer(env.kzg_pk, env.registry, env.committee.ids, 2);
    auto dis_msgs = dealer.distribute(f);

    std::map<size_t, VSSParty> vss_parties;
    for (size_t i = 1; i <= 7; i++) {
        vss_parties.emplace(i, VSSParty(
            env.kzg_pk, env.registry,
            i, env.parties[i-1].bls_kp.sk,
            env.committee.ids, 2));
    }

    // Only parties 1..5 respond (parties 6,7 silent)
    for (size_t i = 1; i <= 5; i++) {
        auto ack = vss_parties.at(i).processDis(dis_msgs.at(i));
        assert(ack.has_value());
        dealer.receiveAck(ack.value());
    }

    // Need n-t = 5 ACKs, we have 5: should succeed
    auto fin_opt = dealer.buildFin();
    assert(fin_opt.has_value());
    // Missing set should contain 6 and 7
    const VSSFin& fin = fin_opt.value();
    assert(fin.I.size() == 2);

    // All parties process FIN (including 6 and 7 who get shares from OpenSet)
    for (size_t i = 1; i <= 7; i++) {
        VSSResult vr = vss_parties.at(i).processFin(fin);
        assert(vr.success);
    }

    std::cout << "PASS\n";
}

void test_vss_malicious_dealer() {
    std::cout << "[VSS] test_malicious_dealer (invalid share) ... ";
    VSSTestEnv env(5, 2);

    Polynomial f = random_polynomial(2);
    VSSDealer dealer(env.kzg_pk, env.registry, env.committee.ids, 2);
    auto dis_msgs = dealer.distribute(f);

    // Corrupt share for party 1
    dis_msgs[1].share = random_Fr(); // wrong value

    std::map<size_t, VSSParty> vss_parties;
    for (size_t i = 1; i <= 5; i++) {
        vss_parties.emplace(i, VSSParty(
            env.kzg_pk, env.registry,
            i, env.parties[i-1].bls_kp.sk,
            env.committee.ids, 2));
    }

    // Party 1 should reject and not ACK
    auto ack1 = vss_parties.at(1).processDis(dis_msgs.at(1));
    assert(!ack1.has_value());

    // Others ACK normally
    for (size_t i = 2; i <= 5; i++) {
        auto ack = vss_parties.at(i).processDis(dis_msgs.at(i));
        assert(ack.has_value());
        dealer.receiveAck(ack.value());
    }

    // 4 ACKs >= n-t=3, FIN should still be buildable
    auto fin_opt = dealer.buildFin();
    assert(fin_opt.has_value());

    // Party 1 is in missing set, gets share from OpenSet
    VSSResult vr1 = vss_parties.at(1).processFin(fin_opt.value());
    assert(vr1.success);

    std::cout << "PASS\n";
}

void test_vss_dkg_mode() {
    std::cout << "[VSS] test_dkg_mode (n=5, t=2) ... ";
    VSSTestEnv env(5, 2);

    // Each party is a dealer
    std::map<size_t, VSSDealer> dealers;
    std::map<size_t, std::map<size_t, VSSDis>> all_dis;
    std::map<size_t, Polynomial> polys;

    for (size_t i = 1; i <= 5; i++) {
        polys[i] = random_polynomial(2);
        // one instance per dealer: tag (sid = 0, dealer = i)
        dealers.emplace(i, VSSDealer(
            env.kzg_pk, env.registry, env.committee.ids, 2,
            /*sid*/ 0, /*dealer_id*/ i));
        all_dis[i] = dealers.at(i).distribute(polys[i]);
    }

    std::map<size_t, VSSParty> vss_parties;
    for (size_t i = 1; i <= 5; i++) {
        vss_parties.emplace(i, VSSParty(
            env.kzg_pk, env.registry,
            i, env.parties[i-1].bls_kp.sk,
            env.committee.ids, 2));
    }

    // Each party processes DIS from each dealer
    for (size_t dealer_id = 1; dealer_id <= 5; dealer_id++) {
        for (size_t recv_id = 1; recv_id <= 5; recv_id++) {
            auto ack = vss_parties.at(recv_id)
                           .processDis(all_dis[dealer_id][recv_id]);
            if (ack.has_value())
                dealers.at(dealer_id).receiveAck(ack.value());
        }
    }

    // Build FINs
    std::map<size_t, VSSFin> fins;
    for (size_t i = 1; i <= 5; i++) {
        auto fin = dealers.at(i).buildFin();
        assert(fin.has_value());
        fins[i] = fin.value();
    }

    // Accumulate shares
    std::map<size_t, Fr> acc_shares;
    for (size_t i = 1; i <= 5; i++) acc_shares[i] = int_to_Fr(0);

    for (size_t dealer_id = 1; dealer_id <= 5; dealer_id++) {
        for (size_t recv_id = 1; recv_id <= 5; recv_id++) {
            VSSResult vr = vss_parties.at(recv_id)
                               .processFin(fins[dealer_id]);
            assert(vr.success);
            Fr::add(acc_shares[recv_id], acc_shares[recv_id], vr.share);
        }
    }

    // Compute expected global secret
    Fr global_secret = int_to_Fr(0);
    for (size_t i = 1; i <= 5; i++) {
        Fr s_i = poly_eval(polys[i], int_to_Fr(0));
        Fr::add(global_secret, global_secret, s_i);
    }

    // Reconstruct from 3 shares
    std::vector<Fr> xs, ys;
    for (size_t i = 1; i <= 3; i++) {
        xs.push_back(int_to_Fr((int64_t)i));
        ys.push_back(acc_shares[i]);
    }
    Polynomial recovered = lagrange_interpolate(xs, ys);
    Fr recovered_secret  = poly_eval(recovered, int_to_Fr(0));
    assert(recovered_secret == global_secret);

    std::cout << "PASS\n";
}

// Algorithm 1 certificate semantics: one acknowledged statement per instance
// (sid, dealer), no overwrite by a second statement, and a party outside the
// signer set replenishes its share from the certificate's open set.
void test_vss_instance_lock_and_openset() {
    std::cout << "[VSS] test_instance_lock_and_openset (n=5, t=2) ... ";
    VSSTestEnv env(5, 2);

    Polynomial f1 = random_polynomial(2);
    Polynomial f2 = random_polynomial(2);

    // Two statements for the same instance (sid = 9, dealer = 1)
    VSSDealer d1(env.kzg_pk, env.registry, env.committee.ids, 2, 9, 1);
    VSSDealer d2(env.kzg_pk, env.registry, env.committee.ids, 2, 9, 1);
    auto dis1 = d1.distribute(f1);
    auto dis2 = d2.distribute(f2);

    std::map<size_t, VSSParty> vss_parties;
    for (size_t i = 1; i <= 5; i++) {
        vss_parties.emplace(i, VSSParty(
            env.kzg_pk, env.registry,
            i, env.parties[i-1].bls_kp.sk,
            env.committee.ids, 2));
    }

    // Parties 1..4 acknowledge the first statement; party 5 stays silent
    for (size_t i = 1; i <= 4; i++) {
        auto ack = vss_parties.at(i).processDis(dis1.at(i));
        assert(ack.has_value());
        d1.receiveAck(ack.value());
    }

    // The second statement of the same instance is ignored by every party
    // that already processed one, so the second dealer gets no certificate
    for (size_t i = 1; i <= 4; i++) {
        auto ack = vss_parties.at(i).processDis(dis2.at(i));
        assert(!ack.has_value());
    }
    assert(!d2.buildFin().has_value());

    auto fin1 = d1.buildFin();
    assert(fin1.has_value());
    assert(fin1->I.size() == 1 && fin1->I[0] == 5);

    // A certificate carrying the second statement does not verify
    VSSFin fin2 = fin1.value();
    fin2.lambda = dis2.at(1).lambda;
    assert(!vss_parties.at(2).processFin(fin2).success);

    // Acknowledged parties keep their acknowledged share, the silent party
    // replenishes from the open set; every stored share lies on f1
    for (size_t i = 1; i <= 5; i++) {
        VSSResult vr = vss_parties.at(i).processFin(fin1.value());
        assert(vr.success);
        assert(vr.share == poly_eval(f1, int_to_Fr((int64_t)i)));
        assert(KZG_VerifyEval(env.kzg_pk, vr.C, int_to_Fr((int64_t)i),
                              vr.share, vr.witness));
    }

    std::cout << "PASS\n";
}

int main() {
    mcl_init();
    test_vss_honest_dealer();
    test_vss_missing_parties();
    test_vss_malicious_dealer();
    test_vss_dkg_mode();
    test_vss_instance_lock_and_openset();
    std::cout << "[VSS] All tests passed.\n";
    return 0;
}
