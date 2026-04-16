// tests/test_kzg.cpp
#include "kzg.h"
#include "utils.h"
#include <cassert>
#include <iostream>

void test_kzg_commit_eval() {
    std::cout << "[KZG] test_commit_eval ... ";
    KZGParams params = KZG_Setup(16);
    const KZGPublicKey& pk = params.pk;

    Polynomial f = random_polynomial(4);
    G1 C = KZG_Commit(pk, f);

    Fr zeta = int_to_Fr(5);
    auto [eta, w] = KZG_Eval(pk, f, zeta);

    assert(KZG_VerifyEval(pk, C, zeta, eta, w));

    // Wrong eta should fail
    Fr wrong_eta = int_to_Fr(0);
    assert(!KZG_VerifyEval(pk, C, zeta, wrong_eta, w));

    std::cout << "PASS\n";
}

void test_kzg_degree_proof() {
    std::cout << "[KZG] test_degree_proof ... ";
    KZGParams params = KZG_Setup(16);
    const KZGPublicKey& pk = params.pk;

    Polynomial f = random_polynomial(4);
    G1 C      = KZG_Commit(pk, f);
    G1 C_star = KZG_ProveDeg(pk, f, 4);

    assert(KZG_VerifyDeg(pk, C, C_star, 4));

    // Claiming higher degree should also pass (deg 4 <= 8)
    G1 C_star8 = KZG_ProveDeg(pk, f, 8);
    assert(KZG_VerifyDeg(pk, C, C_star8, 8));

    // Wrong degree proof should fail
    Polynomial g = random_polynomial(8);
    G1 C_star_wrong = KZG_ProveDeg(pk, g, 8);
    assert(!KZG_VerifyDeg(pk, C, C_star_wrong, 4));

    std::cout << "PASS\n";
}

void test_kzg_homomorphism() {
    std::cout << "[KZG] test_homomorphism ... ";
    KZGParams params = KZG_Setup(16);
    const KZGPublicKey& pk = params.pk;

    Polynomial f1 = random_polynomial(4);
    Polynomial f2 = random_polynomial(4);
    Fr c1 = int_to_Fr(3);
    Fr c2 = int_to_Fr(7);

    // C(c1*f1 + c2*f2) == C(f1)^c1 * C(f2)^c2
    Polynomial f_combined = poly_add(
        poly_scalar_mul(f1, c1),
        poly_scalar_mul(f2, c2));

    G1 C_direct   = KZG_Commit(pk, f_combined);
    G1 C1         = KZG_Commit(pk, f1);
    G1 C2         = KZG_Commit(pk, f2);
    G1 C_homo     = KZG_CommitLinearComb({C1, C2}, {c1, c2});

    assert(C_direct == C_homo);

    // Verify eval on combined
    Fr zeta = int_to_Fr(3);
    auto [eta, w] = KZG_Eval(pk, f_combined, zeta);
    assert(KZG_VerifyEval(pk, C_homo, zeta, eta, w));

    std::cout << "PASS\n";
}

void test_kzg_coupling_witness() {
    std::cout << "[KZG] test_coupling_witness ... ";
    KZGParams params = KZG_Setup(16);
    const KZGPublicKey& pk = params.pk;

    // Two polys with same constant term
    Fr secret = random_Fr();
    Polynomial f1 = random_polynomial(3);
    f1[0] = secret;
    Polynomial f2 = random_polynomial(5);
    f2[0] = secret;

    G1 C1 = KZG_Commit(pk, f1);
    G1 C2 = KZG_Commit(pk, f2);

    // Coupling witness: eval of (f1 - f2) at 0 should be 0
    Polynomial diff = poly_sub(f1, f2);
    Fr zero = int_to_Fr(0);
    auto [diff_val, W0] = KZG_Eval(pk, diff, zero);

    assert(diff_val.isZero());

    // VerifyEval(C1 * C2^{-1}, 0, 0, W0) should pass
    G1 C2_inv; G1::neg(C2_inv, C2);
    G1 diff_commit; G1::add(diff_commit, C1, C2_inv);
    assert(KZG_VerifyEval(pk, diff_commit, zero, zero, W0));

    // Polys with different constant terms should fail
    Polynomial g1 = random_polynomial(3);
    Polynomial g2 = random_polynomial(3);
    // Ensure g1[0] != g2[0]
    g1[0] = int_to_Fr(1);
    g2[0] = int_to_Fr(2);

    G1 Cg1 = KZG_Commit(pk, g1);
    G1 Cg2 = KZG_Commit(pk, g2);
    Polynomial diff2 = poly_sub(g1, g2);
    auto [dv2, W02] = KZG_Eval(pk, diff2, zero);
    G1 Cg2_inv; G1::neg(Cg2_inv, Cg2);
    G1 dc2; G1::add(dc2, Cg1, Cg2_inv);
    // dv2 != 0, so verification should fail
    assert(!KZG_VerifyEval(pk, dc2, zero, zero, W02));

    std::cout << "PASS\n";
}

void test_kzg_lagrange() {
    std::cout << "[KZG] test_lagrange_interpolation ... ";

    Polynomial f = random_polynomial(4);
    std::vector<Fr> xs, ys;
    for (int i = 1; i <= 5; i++) {
        Fr x = int_to_Fr(i);
        xs.push_back(x);
        ys.push_back(poly_eval(f, x));
    }

    Polynomial recovered = lagrange_interpolate(xs, ys);
    assert(poly_equal(f, recovered));

    std::cout << "PASS\n";
}

void test_kzg_lagrange_eval_at_zero() {
    std::cout << "[KZG] test_lagrange_eval_at_zero ... ";

    // Test 1: result matches poly_eval(lagrange_interpolate(...), 0)
    Polynomial f = random_polynomial(4);
    std::vector<Fr> xs, ys;
    for (int i = 1; i <= 5; i++) {
        xs.push_back(int_to_Fr(i));
        ys.push_back(poly_eval(f, int_to_Fr(i)));
    }

    Fr direct   = lagrange_eval_at_zero(xs, ys);
    Fr expected = poly_eval(f, int_to_Fr(0));  // f[0] = constant term
    assert(direct == expected);

    // Test 2: single point (constant polynomial)
    std::vector<Fr> xs1 = {int_to_Fr(3)};
    std::vector<Fr> ys1 = {int_to_Fr(7)};
    Fr r1 = lagrange_eval_at_zero(xs1, ys1);
    assert(r1 == int_to_Fr(7));

    // Test 3: two points (linear polynomial through (1,a) and (2,b))
    // f(x) = (b-a)*x + (2a-b), so f(0) = 2a - b
    Fr a = int_to_Fr(5), b = int_to_Fr(11);
    std::vector<Fr> xs2 = {int_to_Fr(1), int_to_Fr(2)};
    std::vector<Fr> ys2 = {a, b};
    Fr r2 = lagrange_eval_at_zero(xs2, ys2);
    // f(0) = 2*5 - 11 = -1  (in the field)
    Fr manual; Fr::sub(manual, int_to_Fr(10), int_to_Fr(11));
    assert(r2 == manual);

    std::cout << "PASS\n";
}

int main() {
    mcl_init();
    test_kzg_commit_eval();
    test_kzg_degree_proof();
    test_kzg_homomorphism();
    test_kzg_coupling_witness();
    test_kzg_lagrange();
    test_kzg_lagrange_eval_at_zero();
    std::cout << "[KZG] All tests passed.\n";
    return 0;
}
// ====== END OF FILE: tests/test_kzg.cpp ======
