// vss.h
#pragma once
#include "party.h"
#include <functional>

// ----------------------------------------------------------------
// Messages for VSS protocol (Algorithm 1)
// ----------------------------------------------------------------

// Lambda: public commitment info broadcast by dealer
struct VSSLambda {
    G1 C;      // KZG commitment
    G1 C_star; // degree proof
    std::string to_string() const {
        return "VSS_LAMBDA|" + C.getStr(16) + "|" + C_star.getStr(16);
    }
};

struct VSSDis {
    VSSLambda lambda;
    Fr        share;   // f(i)
    G1        witness; // w_i
};

struct VSSAck {
    size_t party_id;
    G1     sigma; // BLS partial signature on lambda
};

struct VSSFin {
    VSSLambda             lambda;
    G1                    sigma;       // aggregated BLS sig
    std::vector<size_t>   I;           // missing party ids
    std::map<size_t, Fr>  open_shares; // f(j) for j in I
    std::map<size_t, G1>  open_witnesses; // w_j for j in I
};

// ----------------------------------------------------------------
// VSS result stored by each party
// ----------------------------------------------------------------
struct VSSResult {
    bool success = false;
    G1   C;       // commitment
    Fr   share;   // s_i = f(i)
    G1   witness; // w_i
};

// ----------------------------------------------------------------
// VSSDealer: runs dealer side of Algorithm 1
// ----------------------------------------------------------------
class VSSDealer {
public:
    VSSDealer(const KZGPublicKey& kzg_pk,
              const BLSRegistry& registry,
              const std::vector<size_t>& committee_ids,
              size_t threshold);

    // Step 1: generate DIS messages for all parties
    std::map<size_t, VSSDis> distribute(const Polynomial& f);

    // Step 2: receive ACK from party j
    void receiveAck(const VSSAck& ack);

    // Step 3: build FIN message once enough ACKs collected
    // Returns nullopt if not enough ACKs yet
    std::optional<VSSFin> buildFin();

    // Access the polynomial (for testing)
    const Polynomial& getPoly() const { return poly_; }

private:
    const KZGPublicKey&        kzg_pk_;
    const BLSRegistry&         registry_;
    std::vector<size_t>        committee_ids_;
    size_t                     n_;
    size_t                     t_;
    Polynomial                 poly_;
    VSSLambda                  lambda_;
    std::map<size_t, Fr>       shares_;
    std::map<size_t, G1>       witnesses_;
    std::map<size_t, G1>       valid_sigs_;  // id -> partial sig
    std::set<size_t>           ack_set_;
};

// ----------------------------------------------------------------
// VSSParty: runs party side of Algorithm 1
// ----------------------------------------------------------------
class VSSParty {
public:
    VSSParty(const KZGPublicKey& kzg_pk,
             const BLSRegistry& registry,
             size_t my_id,
             const Fr& my_sk,
             const std::vector<size_t>& committee_ids,
             size_t threshold);

    // Step 2: process DIS message, return ACK if valid
    std::optional<VSSAck> processDis(const VSSDis& dis);

    // Step 4: process FIN message, store share if valid
    VSSResult processFin(const VSSFin& fin);

private:
    const KZGPublicKey&     kzg_pk_;
    const BLSRegistry&      registry_;
    size_t                  id_;
    Fr                      sk_;
    std::vector<size_t>     committee_ids_;
    size_t                  n_;
    size_t                  t_;
    std::map<std::string, VSSDis> cached_dis_; // commitment_str -> DIS (supports multi-dealer DKG)
};
// ====== END OF FILE: vss.h ======
