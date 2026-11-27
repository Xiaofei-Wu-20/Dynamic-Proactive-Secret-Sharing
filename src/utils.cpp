#include "utils.h"
#include <mutex>
#include <unordered_map>

void mcl_init() {
    mcl::bn::initPairing(mcl::BLS12_381);
}

Fr int_to_Fr(int64_t val) {
    Fr r;
    r = val;
    return r;
}

Fr random_Fr() {
    Fr r;
    r.setByCSPRNG();
    return r;
}

Fr random_nonzero_Fr() {
    Fr r;
    do {
        r.setByCSPRNG();
    } while (r.isZero());
    return r;
}

// The matrix depends only on its dimensions, which are fixed for a committee
// configuration, so it is computed once and cached.
std::vector<std::vector<Fr>> build_vandermonde(size_t rows, size_t cols) {
    static std::unordered_map<uint64_t, std::vector<std::vector<Fr>>> cache;
    static std::mutex cache_mtx;

    const uint64_t key =
        (static_cast<uint64_t>(rows) << 32) | static_cast<uint64_t>(cols);

    {
        std::lock_guard<std::mutex> lk(cache_mtx);
        auto it = cache.find(key);
        if (it != cache.end()) return it->second;
    }

    std::vector<std::vector<Fr>> M(rows, std::vector<Fr>(cols));
    for (size_t i = 0; i < rows; i++) {
        Fr alpha_i = int_to_Fr((int64_t)(i + 1));
        Fr pow = int_to_Fr(1);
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
