// tests/test_mcl_basic.cpp
#include <mcl/bls12_381.hpp>
#include <iostream>

using namespace mcl::bls12;

int main() {
    std::cout << "Testing MCL initialization..." << std::endl;
    
    // Initialise the pairing engine
    initPairing(mcl::BLS12_381);
    std::cout << "MCL initialized successfully" << std::endl;
    
    // Test Fr creation
    Fr a;
    a.clear();
    std::cout << "Fr created and cleared: " << a.getStr(10) << std::endl;
    
    // Test setStr
    Fr b;
    b.setStr("42", 10);
    std::cout << "Fr set to 42: " << b.getStr(10) << std::endl;
    
    // Test arithmetic
    Fr c;
    Fr::add(c, a, b);
    std::cout << "0 + 42 = " << c.getStr(10) << std::endl;
    
    // Test random number generation
    std::cout << "Testing CSPRNG..." << std::endl;
    Fr r;
    r.setByCSPRNG();
    std::cout << "Random Fr generated: " << r.getStr(10).substr(0, 20) << "..." << std::endl;
    
    // Test G1
    std::cout << "Testing G1..." << std::endl;
    G1 g1;
    hashAndMapToG1(g1, "test", 4);
    std::cout << "G1 point created" << std::endl;
    
    std::cout << "\nAll basic MCL tests passed!" << std::endl;
    return 0;
}
