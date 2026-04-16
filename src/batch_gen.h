// batch_gen.h
#pragma once
#include "party.h"

// ----------------------------------------------------------------
// Batch Generation (Algorithm 3)
//
// Input:  n' raw coupled sharings from Algorithm 2
// Output: n'-t' uniformly random coupled sharings
//
// Applies Vandermonde matrix M in F^{(n'-t') x n'} locally.
// Works on G1 elements (commitments/witnesses) via homomorphism.
// ----------------------------------------------------------------

struct BatchInput {
    // Per-party storage after Algorithm 2
    // indexed by dealer id (position in new_ids)
    std::vector<Fr>  U;     // u^{(j)}_i for j=0..n'-1  (old side)
    std::vector<G1>  W;     // witnesses                 (old side)
    std::vector<G1>  C;     // commitments               (old side)

    std::vector<Fr>  Uhat;  // uhat^{(j)}_i             (new side)
    std::vector<G1>  What;  // witnesses                 (new side)
    std::vector<G1>  Chat;  // commitments               (new side)

    size_t n_prime;
    size_t t_prime;
};

struct BatchOutput {
    // n'-t' coupled sharings
    std::vector<Fr>  r;      // r^{(k)}_i for k=0..n'-t'-1  (old side)
    std::vector<G1>  w_r;    // witnesses                     (old side)
    std::vector<G1>  C_r;    // commitments                   (old side)

    std::vector<Fr>  rhat;   // rhat^{(k)}_i                 (new side)
    std::vector<G1>  what_r; // witnesses                     (new side)
    std::vector<G1>  Chat_r; // commitments                   (new side)

    size_t count; // = n' - t'
};

// Run batch generation for a party in old committee
BatchOutput BatchGen_Old(const BatchInput& input);

// Run batch generation for a party in new committee
BatchOutput BatchGen_New(const BatchInput& input);
// ====== END OF FILE: batch_gen.h ======
