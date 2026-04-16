// utils.h
#pragma once
#include <mcl/bls12_381.hpp>
#include <vector>
#include <string>
#include <stdexcept>
#include <random>

// Use mcl::bn namespace (same as BBS+ project)
using namespace mcl::bn;

// Initialize MCL library (call once at program start)
void mcl_init();

// Convert integer to Fr
Fr int_to_Fr(int64_t val);

// Generate random Fr element
Fr random_Fr();

// Generate random non-zero Fr element  
Fr random_nonzero_Fr();

// Vandermonde matrix: M[i][j] = alpha_i^j, rows=(n'-t'), cols=n'
// We use alpha_i = i+1 (1-indexed) as evaluation points
std::vector<std::vector<Fr>> build_vandermonde(size_t rows, size_t cols);

// Print Fr element (debug)
std::string Fr_to_str(const Fr& x);
