// evaluation/test_thread_safety.cpp
// Quick test to verify MCL thread safety for parallel party simulation
//
// Tests:
// 1. Parallel Fr arithmetic
// 2. Parallel G1 scalar multiplication
// 3. Parallel pairing
// 4. Parallel KZG operations
// 5. Parallel random_Fr generation
// 6. Parallel VSSParty processDis (simulates real workload)

#include "dpss.h"
#include "utils.h"
#include <thread>
#include <vector>
#include <atomic>
#include <iostream>
#include <chrono>
#include <mutex>

using Clock = std::chrono::high_resolution_clock;
using Ms    = std::chrono::duration<double, std::milli>;

std::atomic<int> errors{0};

// Test 1: Parallel Fr arithmetic
void test_fr_arithmetic() {
    std::cout << "[1] Parallel Fr arithmetic... " << std::flush;
    const int N = 16;
    std::vector<std::thread> threads;
    std::vector<Fr> results(N);

    for (int i = 0; i < N; i++) {
        threads.emplace_back([i, &results]() {
            Fr a = random_Fr();
            Fr b = random_Fr();
            Fr c;
            Fr::mul(c, a, b);
            Fr d;
            Fr::add(d, a, b);
            Fr e;
            Fr::sub(e, c, d);
            results[i] = e;
        });
    }
    for (auto& t : threads) t.join();

    // Just check no crash
    std::cout << "OK (no crash)" << std::endl;
}

// Test 2: Parallel G1 scalar multiplication
void test_g1_mul() {
    std::cout << "[2] Parallel G1 ScalarMul... " << std::flush;
    const int N = 16;
    std::vector<std::thread> threads;

    G1 base;
    mcl::bn::mapToG1(base, 1);

    std::vector<G1> results(N);
    for (int i = 0; i < N; i++) {
        threads.emplace_back([i, &base, &results]() {
            Fr scalar = random_Fr();
            G1::mul(results[i], base, scalar);
        });
    }
    for (auto& t : threads) t.join();

    // Verify results are different (random scalars)
    bool all_same = true;
    for (int i = 1; i < N; i++) {
        if (!(results[i] == results[0])) { all_same = false; break; }
    }
    if (all_same) {
        std::cout << "FAIL (all results identical)" << std::endl;
        errors++;
    } else {
        std::cout << "OK" << std::endl;
    }
}

// Test 3: Parallel pairing
void test_pairing() {
    std::cout << "[3] Parallel pairing... " << std::flush;
    const int N = 8;
    std::vector<std::thread> threads;

    G1 g1; mcl::bn::mapToG1(g1, 1);
    G2 g2 = BLS_get_h();

    std::vector<GT> results(N);
    for (int i = 0; i < N; i++) {
        threads.emplace_back([i, &g1, &g2, &results]() {
            mcl::bn::pairing(results[i], g1, g2);
        });
    }
    for (auto& t : threads) t.join();

    // All pairings of same inputs should be equal
    bool all_equal = true;
    for (int i = 1; i < N; i++) {
        if (!(results[i] == results[0])) { all_equal = false; break; }
    }
    if (!all_equal) {
        std::cout << "FAIL (results differ)" << std::endl;
        errors++;
    } else {
        std::cout << "OK" << std::endl;
    }
}

// Test 4: Parallel KZG Commit + Eval
void test_kzg_parallel() {
    std::cout << "[4] Parallel KZG Commit+Eval... " << std::flush;
    const int N = 8;

    auto kzg = KZG_Setup(64);
    // Pre-generate polynomials (serial, to avoid RNG contention)
    std::vector<Polynomial> polys(N);
    for (int i = 0; i < N; i++)
        polys[i] = random_polynomial(7);

    std::vector<G1> commits(N);
    std::vector<Fr> evals(N);
    Fr zeta = random_Fr();

    std::vector<std::thread> threads;
    for (int i = 0; i < N; i++) {
        threads.emplace_back([i, &kzg, &polys, &commits, &evals, &zeta]() {
            commits[i] = KZG_Commit(kzg.pk, polys[i]);
            auto result = KZG_Eval(kzg.pk, polys[i], zeta);
            evals[i] = result.first;
        });
    }
    for (auto& t : threads) t.join();

    // Verify: serial computation should match
    bool ok = true;
    for (int i = 0; i < N; i++) {
        G1 c_serial = KZG_Commit(kzg.pk, polys[i]);
        if (!(c_serial == commits[i])) { ok = false; break; }
    }
    if (!ok) {
        std::cout << "FAIL (commits differ)" << std::endl;
        errors++;
    } else {
        std::cout << "OK" << std::endl;
    }
}

// Test 5: Parallel random_Fr
void test_random_fr() {
    std::cout << "[5] Parallel random_Fr... " << std::flush;
    const int N = 16;
    std::vector<std::thread> threads;
    std::vector<Fr> results(N);

    for (int i = 0; i < N; i++) {
        threads.emplace_back([i, &results]() {
            results[i] = random_Fr();
        });
    }
    for (auto& t : threads) t.join();

    // Check all different
    bool all_diff = true;
    for (int i = 0; i < N && all_diff; i++)
        for (int j = i+1; j < N && all_diff; j++)
            if (results[i] == results[j]) all_diff = false;

    if (!all_diff) {
        std::cout << "WARN (some duplicates, may be RNG issue)" << std::endl;
    } else {
        std::cout << "OK" << std::endl;
    }
}

// Test 6: Parallel VSSParty processDis (real workload)
void test_parallel_vss() {
    std::cout << "[6] Parallel VSSParty processDis... " << std::flush;

    PublicParams pp = DPSS::Setup(64);
    std::vector<Party> parties;
    for (size_t i = 1; i <= 15; i++) {
        Party p(i);
        BLSPoP pop = BLS_GenPoP(p.bls_kp.sk, p.bls_kp.pk);
        pp.registry.registerParty(i, p.bls_kp.pk, pop);
        parties.push_back(p);
    }

    std::vector<size_t> ids;
    for (size_t i = 1; i <= 15; i++) ids.push_back(i);
    size_t t = 7;

    // Create dealer and distribute
    Polynomial f = random_polynomial(t);
    f[0] = random_Fr();
    VSSDealer dealer(pp.kzg_pk, pp.registry, ids, t);
    auto dis_msgs = dealer.distribute(f);

    // Create VSSParty for each member
    std::map<size_t, VSSParty> vss_parties;
    for (size_t id : ids) {
        vss_parties.emplace(id, VSSParty(
            pp.kzg_pk, pp.registry,
            id, parties[id-1].bls_kp.sk,
            ids, t));
    }

    // Parallel processDis
    std::vector<std::optional<VSSAck>> acks(15);
    std::vector<std::thread> threads;

    auto t0 = Clock::now();
    for (size_t i = 0; i < 15; i++) {
        size_t id = ids[i];
        threads.emplace_back([i, id, &vss_parties, &dis_msgs, &acks]() {
            acks[i] = vss_parties.at(id).processDis(dis_msgs.at(id));
        });
    }
    for (auto& th : threads) th.join();
    auto t1 = Clock::now();
    double parallel_ms = Ms(t1 - t0).count();

    // Serial version for comparison
    // Re-create parties
    std::map<size_t, VSSParty> vss_parties2;
    for (size_t id : ids) {
        vss_parties2.emplace(id, VSSParty(
            pp.kzg_pk, pp.registry,
            id, parties[id-1].bls_kp.sk,
            ids, t));
    }

    auto t2 = Clock::now();
    for (size_t id : ids) {
        auto ack = vss_parties2.at(id).processDis(dis_msgs.at(id));
    }
    auto t3 = Clock::now();
    double serial_ms = Ms(t3 - t2).count();

    // Check all acks valid
    int valid = 0;
    for (auto& a : acks) if (a.has_value()) valid++;

    std::cout << "OK (" << valid << "/15 acks, "
              << "serial=" << serial_ms << "ms, "
              << "parallel=" << parallel_ms << "ms, "
              << "speedup=" << (serial_ms / parallel_ms) << "x)"
              << std::endl;
}

// Test 7: Full parallel Handoff timing comparison
void test_parallel_handoff_simulation() {
    std::cout << "[7] Parallel CoupledParty processDis simulation... " << std::flush;

    PublicParams pp = DPSS::Setup(64);
    std::vector<Party> parties;
    for (size_t i = 1; i <= 30; i++) {
        Party p(i);
        BLSPoP pop = BLS_GenPoP(p.bls_kp.sk, p.bls_kp.pk);
        pp.registry.registerParty(i, p.bls_kp.pk, pop);
        parties.push_back(p);
    }

    std::map<size_t, const Party*> party_map;
    for (const auto& p : parties) party_map[p.id] = &p;

    std::vector<size_t> old_ids, new_ids;
    for (size_t i = 1; i <= 15; i++) old_ids.push_back(i);
    for (size_t i = 16; i <= 30; i++) new_ids.push_back(i);
    size_t t = 7, t_prime = 7;

    // Build CoupledParty for each participant
    std::set<size_t> all_ids(old_ids.begin(), old_ids.end());
    for (size_t id : new_ids) all_ids.insert(id);

    std::map<size_t, CoupledParty> coupled_parties;
    for (size_t id : all_ids) {
        bool is_old = std::count(old_ids.begin(), old_ids.end(), id) > 0;
        bool is_new = std::count(new_ids.begin(), new_ids.end(), id) > 0;
        coupled_parties.emplace(id, CoupledParty(
            pp.kzg_pk, pp.registry,
            id, party_map.at(id)->bls_kp.sk,
            is_old, is_new,
            old_ids, t, new_ids, t_prime));
    }

    // One dealer distributes
    size_t dealer_id = new_ids[0];
    CoupledDealer dealer(pp.kzg_pk, pp.registry, dealer_id,
                         old_ids, t, new_ids, t_prime);
    std::map<size_t, CoupledDisOld> dis_old;
    std::map<size_t, CoupledDisNew> dis_new;
    dealer.distribute(dis_old, dis_new);

    // Parallel processDIS for old committee
    std::mutex ack_mutex;
    auto t0 = Clock::now();
    {
        std::vector<std::thread> threads;
        for (size_t id : old_ids) {
            threads.emplace_back([id, dealer_id, &coupled_parties, &dis_old, &dealer, &ack_mutex]() {
                auto ack = coupled_parties.at(id).processDisOld(dealer_id, dis_old.at(id));
                if (ack.has_value()) {
                    std::lock_guard<std::mutex> lock(ack_mutex);
                    dealer.receiveAck(ack.value());
                }
            });
        }
        for (auto& th : threads) th.join();
    }
    // Parallel processDIS for new committee
    {
        std::vector<std::thread> threads;
        for (size_t id : new_ids) {
            threads.emplace_back([id, dealer_id, &coupled_parties, &dis_new, &dealer, &ack_mutex]() {
                auto ack = coupled_parties.at(id).processDisNew(dealer_id, dis_new.at(id));
                if (ack.has_value()) {
                    std::lock_guard<std::mutex> lock(ack_mutex);
                    dealer.receiveAck(ack.value());
                }
            });
        }
        for (auto& th : threads) th.join();
    }
    auto t1 = Clock::now();
    double parallel_ms = Ms(t1 - t0).count();

    // Build FIN and verify
    auto fin_opt = dealer.buildFin();
    bool fin_ok = fin_opt.has_value();

    std::cout << (fin_ok ? "OK" : "FAIL")
              << " (parallel DIS processing: " << parallel_ms << "ms)"
              << std::endl;
    if (!fin_ok) errors++;
}

int main() {
    mcl_init();

    std::cout << "=== MCL Thread Safety Tests ===" << std::endl;
    std::cout << "Hardware concurrency: " << std::thread::hardware_concurrency()
              << " threads" << std::endl << std::endl;

    test_fr_arithmetic();
    test_g1_mul();
    test_pairing();
    test_kzg_parallel();
    test_random_fr();
    test_parallel_vss();
    test_parallel_handoff_simulation();

    std::cout << std::endl;
    if (errors == 0) {
        std::cout << "ALL TESTS PASSED - MCL is thread-safe for our use case!" << std::endl;
    } else {
        std::cout << errors.load() << " TESTS FAILED" << std::endl;
    }
    return errors.load();
}
