#pragma once
#include "party.h"
#include <map>
#include <optional>
#include <set>
#include <string>

// ----------------------------------------------------------------
// Verifiable Secret Sharing (Algorithm 1)
// ----------------------------------------------------------------

// Public statement of the dealer.
struct VSSLambda {
    // Instance tag: session identifier of the secret and dealer identity
    size_t sid       = 0;
    size_t dealer_id = 0;
    G1 C;      // KZG commitment
    G1 C_star; // degree proof
    std::string tag() const {
        return "VSS|sid=" + std::to_string(sid) + "|d=" + std::to_string(dealer_id);
    }
    std::string to_string() const {
        return tag() + "|" + C.getStr(16) + "|" + C_star.getStr(16);
    }
};

struct VSSDis {
    VSSLambda lambda;
    Fr        share;   // f(i)
    G1        witness; // w_i
};

struct VSSAck {
    size_t party_id;
    G1     sigma; // BLS signature on lambda
};

struct VSSFin {
    VSSLambda             lambda;
    G1                    sigma;       // aggregated BLS signature
    std::vector<size_t>   I;           // parties without ACK
    std::map<size_t, Fr>  open_shares; // f(j) for j in I
    std::map<size_t, G1>  open_witnesses; // w_j for j in I
};

// Output of a party.
struct VSSResult {
    bool success = false;
    G1   C;       // commitment
    Fr   share;   // s_i = f(i)
    G1   witness; // w_i
};

// Dealer side of Algorithm 1.
class VSSDealer {
public:
    VSSDealer(const KZGPublicKey& kzg_pk,
              const BLSRegistry& registry,
              const std::vector<size_t>& committee_ids,
              size_t threshold,
              size_t sid = 0,         // session identifier of the secret
              size_t dealer_id = 0);  // identity of the dealer

    // Round 1: DIS messages for all parties.
    std::map<size_t, VSSDis> distribute(const Polynomial& f);

    // Records the ACK if its signature is valid.
    void receiveAck(const VSSAck& ack);

    // Round 3: FIN message, or nullopt with fewer than n-t valid ACKs.
    std::optional<VSSFin> buildFin();

private:
    const KZGPublicKey&        kzg_pk_;
    const BLSRegistry&         registry_;
    std::vector<size_t>        committee_ids_;
    size_t                     n_;
    size_t                     t_;
    size_t                     sid_, dealer_id_;
    Polynomial                 poly_;
    VSSLambda                  lambda_;
    std::map<size_t, Fr>       shares_;
    std::map<size_t, G1>       witnesses_;
    std::map<size_t, G1>       valid_sigs_;  // id -> verified signature
    std::set<size_t>           ack_set_;
};

// Party side of Algorithm 1.
class VSSParty {
public:
    VSSParty(const KZGPublicKey& kzg_pk,
             const BLSRegistry& registry,
             size_t my_id,
             const Fr& my_sk,
             const std::vector<size_t>& committee_ids,
             size_t threshold);

    // Round 2: ACK for a valid DIS message.
    std::optional<VSSAck> processDis(const VSSDis& dis);

    // Outputs the share if the FIN message is valid.
    VSSResult processFin(const VSSFin& fin);

private:
    const KZGPublicKey&     kzg_pk_;
    const BLSRegistry&      registry_;
    size_t                  id_;
    Fr                      sk_;
    std::vector<size_t>     committee_ids_;
    size_t                  n_;
    size_t                  t_;
    // Per instance tag (sid, dealer): only the first DIS is processed, and the
    // acknowledged statement is never overwritten
    std::set<std::string>         seen_tags_;
    std::map<std::string, VSSDis> cached_dis_; // instance tag -> acknowledged DIS
};
