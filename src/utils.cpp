// utils.cpp
#include "utils.h"
#include <mutex>
#include <unordered_map>

void mcl_init() {
    // Initialize MCL library for BLS12-381 curve
    // Use mcl::bn::initPairing as in BBS+ project
    mcl::bn::initPairing(mcl::BLS12_381);
}

Fr int_to_Fr(int64_t val) {
    Fr r;
    // Use operator= for small integers
    r = val;
    return r;
}

Fr random_Fr() {
    Fr r;
    // Use setRand() as shown in MCL examples
    r.setRand();
    return r;
}

Fr random_nonzero_Fr() {
    Fr r;
    do {
        r.setRand();
    } while (r.isZero());
    return r;
}

// ================================================================
// build_vandermonde
//
// Optimisation: cache the Vandermonde matrix.
// BatchGen_Old and BatchGen_New each call this once per Handoff round
// with the same (rows, cols) parameters; across rounds the parameters
// are constant.  Caching avoids O(rows*cols) Fr::mul on every call.
// ================================================================
std::vector<std::vector<Fr>> build_vandermonde(size_t rows, size_t cols) {
    // Encode (rows, cols) as a 64-bit key (both values are well below 2^32).
    using Key = uint64_t;
    static std::unordered_map<Key, std::vector<std::vector<Fr>>> cache;
    static std::mutex cache_mtx;

    Key key = (static_cast<uint64_t>(rows) << 32) | static_cast<uint64_t>(cols);

    {
        std::lock_guard<std::mutex> lk(cache_mtx);
        auto it = cache.find(key);
        if (it != cache.end()) return it->second;
    }

    // M[i][j] = (i+1)^j, i in [0, rows), j in [0, cols)
    std::vector<std::vector<Fr>> M(rows, std::vector<Fr>(cols));
    for (size_t i = 0; i < rows; i++) {
        Fr alpha_i = int_to_Fr((int64_t)(i + 1));
        Fr pow;
        pow = int_to_Fr(1);
        for (size_t j = 0; j < cols; j++) {
            M[i][j] = pow;
            Fr::mul(pow, pow, alpha_i);
        }
    }

    {
        std::lock_guard<std::mutex> lk(cache_mtx);
        cache.emplace(key, M);
    }
    return M;
}

std::string Fr_to_str(const Fr& x) {
    return x.getStr(10);
}
