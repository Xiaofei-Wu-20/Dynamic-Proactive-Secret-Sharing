#pragma once
#include "party.h"

// ----------------------------------------------------------------
// Batch Generation (Algorithm 3)
//
// Input:  n' coupled sharings from Algorithm 2, one per dealer
// Output: n'-t' uniformly random coupled sharings
//
// Each party applies the Vandermonde matrix M in F^{(n'-t') x n'} locally to
// its shares, and to the witnesses and commitments via their homomorphism.
// ----------------------------------------------------------------

struct BatchInput {
    // Values held by one party, indexed by dealer position in the sorted
    // new committee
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

// Batch generation for a party of the old committee.
BatchOutput BatchGen_Old(const BatchInput& input);

// Batch generation for a party of the new committee. If input.C is given,
// the old-side commitments C_r are derived as well.
BatchOutput BatchGen_New(const BatchInput& input);
