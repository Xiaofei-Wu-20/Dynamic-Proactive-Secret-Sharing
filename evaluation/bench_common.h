#pragma once
// Helpers shared by the benchmark programs.
#include "dpss.h"
#include <algorithm>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

// Public parameters and parties 1..max_party_id with registered keys. The
// construction is what the benchmarks time as DPSS.Setup.
struct BenchEnv {
    PublicParams pp;
    std::vector<Party> parties;

    explicit BenchEnv(size_t max_party_id, size_t D = 64) {
        pp = DPSS::Setup(D);
        for (size_t i = 1; i <= max_party_id; i++) {
            Party p(i);
            pp.registry.registerParty(i, p.bls_kp.pk, p.bls_pop);
            parties.push_back(p);
        }
    }
};

inline double median(std::vector<double> v) {
    if (v.empty()) return 0.0;
    std::sort(v.begin(), v.end());
    size_t mid = v.size() / 2;
    if (v.size() % 2 == 0)
        return (v[mid - 1] + v[mid]) / 2.0;
    return v[mid];
}

// Measurement settings are read from environment variables.
inline size_t env_size(const char* name, size_t dflt) {
    const char* v = std::getenv(name);
    return v ? static_cast<size_t>(std::strtoul(v, nullptr, 10)) : dflt;
}

inline std::vector<size_t> env_list(const char* name,
                                    const std::vector<size_t>& dflt) {
    const char* v = std::getenv(name);
    if (!v) return dflt;
    std::vector<size_t> out;
    std::stringstream ss(v);
    std::string tok;
    while (std::getline(ss, tok, ','))
        if (!tok.empty()) out.push_back(std::stoul(tok));
    return out.empty() ? dflt : out;
}

// Label copied into every row of the raw CSV files.
inline std::string env_run_id() {
    const char* v = std::getenv("DPSS_RUN_ID");
    return v ? v : "unset";
}

// Opens a CSV file in evaluation/results of the source tree. The directory
// is set by CMake and created on first use.
inline std::ofstream open_result(const std::string& name) {
    const std::filesystem::path dir = DPSS_RESULTS_DIR;
    std::filesystem::create_directories(dir);
    std::ofstream out(dir / name);
    if (!out)
        throw std::runtime_error("cannot write " + (dir / name).string());
    return out;
}
