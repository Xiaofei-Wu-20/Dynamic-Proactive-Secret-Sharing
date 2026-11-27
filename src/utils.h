#pragma once
#include <mcl/bls12_381.hpp>
#include <cstdint>
#include <stdexcept>
#include <string>
#include <vector>

using namespace mcl::bn;

// Initialise mcl for BLS12-381. Call once before any other function.
void mcl_init();

Fr int_to_Fr(int64_t val);
Fr random_Fr();
Fr random_nonzero_Fr();

// Vandermonde matrix M[i][j] = (i+1)^j with the given dimensions.
std::vector<std::vector<Fr>> build_vandermonde(size_t rows, size_t cols);
