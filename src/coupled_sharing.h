// coupled_sharing.h
#pragma once
#include "party.h"
#include <optional>

// ----------------------------------------------------------------
// Messages for Verifiable Coupled Sharing (Algorithm 2)
// ----------------------------------------------------------------

struct CoupledLambda {
    G1 C;      // commitment to [u]_t  (old committee)
    G1 C_star; // degree proof for [u]_t
    G1 Chat;   // commitment to [uhat]_t' (new committee)
    G1 Chat_star; // degree proof for [uhat]_t'
    G1 W0;     // coupling witness: eval of ([u]_t - [uhat]_t') at 0

    std::string to_string() const {
        return "COUPLED_LAMBDA|"
             + C.getStr(16)      + "|"
             + C_star.getStr(16) + "|"
             + Chat.getStr(16)   + "|"
             + Chat_star.getStr(16) + "|"
             + W0.getStr(16);
    }
};

// DIS message sent to old committee member
struct CoupledDisOld {
    CoupledLambda lambda;
    Fr            share;   // u^{(i)}_j = f(j)
    G1            witness; // w_j for f
};

// DIS message sent to new committee member
struct CoupledDisNew {
    CoupledLambda lambda;
    Fr            share;   // uhat^{(i)}_j = fhat(j)
    G1            witness; // what_j for fhat
};

// ACK from any party
struct CoupledAck {
    size_t party_id;
    bool   is_new_committee; // true if from P', false if from P
    G1     sigma;
};

// FIN broadcast by dealer
struct CoupledFin {
    CoupledLambda           lambda;
    G1                      sigma;      // agg sig from P
    G1                      sigma_hat;  // agg sig from P'
    std::vector<size_t>     I;          // missing from P
    std::vector<size_t>     I_prime;    // missing from P'
    std::map<size_t, Fr>    open_shares_old;
    std::map<size_t, G1>    open_witnesses_old;
    std::map<size_t, Fr>    open_shares_new;
    std::map<size_t, G1>    open_witnesses_new;
};

// ----------------------------------------------------------------
// CoupledDealer: dealer side (each P'_i acts as dealer)
// ----------------------------------------------------------------
class CoupledDealer {
public:
    CoupledDealer(const KZGPublicKey& kzg_pk,
                  const BLSRegistry& registry,
                  size_t dealer_id,
                  const std::vector<size_t>& old_ids,
                  size_t t,
                  const std::vector<size_t>& new_ids,
                  size_t t_prime);

    // Step 1: sample coupled polynomials and generate all DIS messages
    void distribute(
        std::map<size_t, CoupledDisOld>& dis_old,
        std::map<size_t, CoupledDisNew>& dis_new);

    // Step 2: receive ACK
    void receiveAck(const CoupledAck& ack);

    // Step 3: build FIN once enough ACKs
    std::optional<CoupledFin> buildFin();

    const CoupledLambda& getLambda() const { return lambda_; }

private:
    const KZGPublicKey&     kzg_pk_;
    const BLSRegistry&      registry_;
    size_t                  dealer_id_;
    std::vector<size_t>     old_ids_;
    size_t                  n_, t_;
    std::vector<size_t>     new_ids_;
    size_t                  n_prime_, t_prime_;

    Polynomial              poly_old_;  // [u]_t
    Polynomial              poly_new_;  // [uhat]_t'
    CoupledLambda           lambda_;

    std::map<size_t, Fr>    shares_old_;
    std::map<size_t, G1>    witnesses_old_;
    std::map<size_t, Fr>    shares_new_;
    std::map<size_t, G1>    witnesses_new_;

    std::map<size_t, G1>    valid_sigs_old_;
    std::map<size_t, G1>    valid_sigs_new_;
    std::set<size_t>        ack_old_set_;
    std::set<size_t>        ack_new_set_;
};

// ----------------------------------------------------------------
// CoupledParty: party side (members of P or P')
// ----------------------------------------------------------------
class CoupledParty {
public:
    CoupledParty(const KZGPublicKey& kzg_pk,
                 const BLSRegistry& registry,
                 size_t my_id,
                 const Fr& my_sk,
                 bool is_old, // in P?
                 bool is_new, // in P'?
                 const std::vector<size_t>& old_ids,
                 size_t t,
                 const std::vector<size_t>& new_ids,
                 size_t t_prime);

    // Process DIS from old side
    std::optional<CoupledAck> processDisOld(size_t dealer_id,
                                             const CoupledDisOld& dis);

    // Process DIS from new side
    std::optional<CoupledAck> processDisNew(size_t dealer_id,
                                             const CoupledDisNew& dis);

    // Process FIN; updates internal storage
    // Returns true if dealer is valid, false if corrupted
    bool processFin(size_t dealer_id, const CoupledFin& fin,
                    std::map<size_t, Fr>& U_out,
                    std::map<size_t, G1>& W_out,
                    std::map<size_t, G1>& C_out,
                    std::map<size_t, Fr>& Uhat_out,
                    std::map<size_t, G1>& What_out,
                    std::map<size_t, G1>& Chat_out);

private:
    const KZGPublicKey&     kzg_pk_;
    const BLSRegistry&      registry_;
    size_t                  id_;
    Fr                      sk_;
    bool                    is_old_, is_new_;
    std::vector<size_t>     old_ids_;
    size_t                  n_, t_;
    std::vector<size_t>     new_ids_;
    size_t                  n_prime_, t_prime_;

    // Cache DIS messages per dealer
    std::map<size_t, CoupledDisOld> cached_dis_old_;
    std::map<size_t, CoupledDisNew> cached_dis_new_;
};
// ====== END OF FILE: coupled_sharing.h ======
