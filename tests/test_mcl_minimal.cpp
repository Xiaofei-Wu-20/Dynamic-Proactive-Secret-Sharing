// Minimal MCL test to verify library initialization
#include <mcl/bls12_381.hpp>
#include <iostream>

// Use mcl::bn namespace (same as BBS+ project)
using namespace mcl::bn;

int main() {
    std::cout << "=== MCL Debug Test ===" << std::endl;
    
    // Check Fr::op_ BEFORE initPairing
    std::cout << "[Before initPairing]" << std::endl;
    std::cout << "  Fr::op_.fp_clear = " << (void*)Fr::getOp().fp_clear << std::endl;
    std::cout << "  Fr::op_.N = " << Fr::getOp().N << std::endl;
    std::cout << "  Fr::op_.bitSize = " << Fr::getOp().bitSize << std::endl;
    
    std::cout << "Calling initPairing(BLS12_381)..." << std::endl;
    mcl::bn::initPairing(mcl::BLS12_381);
    std::cout << "initPairing returned successfully!" << std::endl;
    
    // Check Fr::op_ AFTER initPairing
    std::cout << "[After initPairing]" << std::endl;
    std::cout << "  Fr::op_.fp_clear = " << (void*)Fr::getOp().fp_clear << std::endl;
    std::cout << "  Fr::op_.N = " << Fr::getOp().N << std::endl;
    std::cout << "  Fr::op_.bitSize = " << Fr::getOp().bitSize << std::endl;
    
    if (Fr::getOp().fp_clear == nullptr) {
        std::cerr << "ERROR: Fr::op_.fp_clear is still null after initPairing!" << std::endl;
        std::cerr << "This means Fr was NOT initialized by initPairing." << std::endl;
        return 1;
    }
    
    std::cout << "Fr::op_ is initialized. Testing Fr operations..." << std::endl;
    
    // Test Fr creation with integer
    std::cout << "Creating Fr from integer 42..." << std::endl;
    Fr a;
    a = 42;
    std::cout << "Fr a = " << a.getStr(10) << std::endl;
    
    // Test Fr random generation
    std::cout << "Generating random Fr..." << std::endl;
    Fr b;
    b.setByCSPRNG();
    std::cout << "Fr b (random) generated successfully" << std::endl;
    
    // Test G1 point
    std::cout << "Creating G1 point..." << std::endl;
    G1 P;
    hashAndMapToG1(P, "test");
    std::cout << "G1 P created successfully" << std::endl;
    
    // Test G2 point
    std::cout << "Creating G2 point..." << std::endl;
    G2 Q;
    hashAndMapToG2(Q, "test");
    std::cout << "G2 Q created successfully" << std::endl;
    
    // Test pairing
    std::cout << "Testing pairing..." << std::endl;
    GT e;
    pairing(e, P, Q);
    std::cout << "Pairing computed successfully" << std::endl;
    
    std::cout << "\nAll tests passed!" << std::endl;
    return 0;
}
