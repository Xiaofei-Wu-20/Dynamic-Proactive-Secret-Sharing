#pragma once
#include "party.h"
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <unordered_map>

// ----------------------------------------------------------------
// Verifiable Coupled Sharing (Algorithm 2)
// ----------------------------------------------------------------

// Public statement of the dealer.
struct CoupledLambda {
    // Instance tag (e, b, i): epoch of the new committee, batch index within
    // the handoff, dealer index. Parties accept only statements tagged with
    // their current instance and the sending dealer.
    size_t epoch     = 0;
    size_t batch     = 0;
    size_t dealer_id = 0;

    G1 C;      // commitment to [u]_t  (old committee)
    G1 C_star; // degree proof for [u]_t
    G1 Chat;   // commitment to [uhat]_t' (new committee)
    G1 Chat_star; // degree proof for [uhat]_t'
    G1 W0;     // coupling witness: eval of ([u]_t - [uhat]_t') at 0

    std::string to_string() const {
        return "COUPLED_LAMBDA|e=" + std::to_string(epoch)
             + "|b=" + std::to_string(batch)
             + "|d=" + std::to_string(dealer_id) + "|"
             + C.getStr(16)      + "|"
             + C_star.getStr(16) + "|"
             + Chat.getStr(16)   + "|"
             + Chat_star.getStr(16) + "|"
             + W0.getStr(16);
    }

    bool operator==(const CoupledLambda& o) const {
        return epoch == o.epoch && batch == o.batch && dealer_id == o.dealer_id
            && C == o.C && C_star == o.C_star && Chat == o.Chat
            && Chat_star == o.Chat_star && W0 == o.W0;
    }
    bool operator!=(const CoupledLambda& o) const { return !(*this == o); }
};

// Role-separated signing message. A share of [u]_t is acknowledged on
// (Lambda, old) and a share of [uhat]_t' on (Lambda, new), so a signature
// of a party in both committees certifies one role only.
inline std::string coupledAckMessage(const std::string& lambda_str, bool new_role) {
    return lambda_str + (new_role ? "|role=new" : "|role=old");
}
inline std::string coupledAckMessage(const CoupledLambda& lam, bool new_role) {
    return coupledAckMessage(lam.to_string(), new_role);
}

// DIS message to a member of the old committee
struct CoupledDisOld {
    CoupledLambda lambda;
    Fr            share;   // u^{(i)}_j = f(j)
    G1            witness; // w_j for f
};

// DIS message to a member of the new committee
struct CoupledDisNew {
    CoupledLambda lambda;
    Fr            share;   // uhat^{(i)}_j = fhat(j)
    G1            witness; // what_j for fhat
};

struct CoupledAck {
    size_t party_id;
    bool   is_new_committee; // true if from P', false if from P
    G1     sigma;
};

// FIN message broadcast by the dealer
struct CoupledFin {
    CoupledLambda           lambda;
    G1                      sigma;      // aggregated signature from P
    G1                      sigma_hat;  // aggregated signature from P'
    std::vector<size_t>     I;          // members of P without ACK
    std::vector<size_t>     I_prime;    // members of P' without ACK
    std::map<size_t, Fr>    open_shares_old;
    std::map<size_t, G1>    open_witnesses_old;
    std::map<size_t, Fr>    open_shares_new;
    std::map<size_t, G1>    open_witnesses_new;
};

// Dealer side. Every member of the new committee acts as a dealer.
class CoupledDealer {
public:
    CoupledDealer(const KZGPublicKey& kzg_pk,
                  const BLSRegistry& registry,
                  size_t dealer_id,
                  const std::vector<size_t>& old_ids,
                  size_t t,
                  const std::vector<size_t>& new_ids,
                  size_t t_prime,
                  size_t epoch = 0,   // e: epoch index of the new committee
                  size_t batch = 0);  // b: batch index within the handoff

    // Round 1: sample the coupled polynomials and build all DIS messages.
    void distribute(
        std::map<size_t, CoupledDisOld>& dis_old,
        std::map<size_t, CoupledDisNew>& dis_new);

    // Records the ACK if its signature is valid for the acknowledged role.
    void receiveAck(const CoupledAck& ack);

    // Round 3: FIN message, or nullopt with fewer than n-t valid ACKs from P
    // or fewer than n'-t' from P'.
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
    size_t                  epoch_, batch_;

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

// Number of full statement verifications (two degree checks and the
// coupling check) executed by all CoupledParty instances since the last
// reset. The benchmarks use it to confirm that every party verifies every
// statement itself: one batch performs |P u P'| * n' of them.
size_t coupledLambdaVerificationCount();
void   resetCoupledLambdaVerificationCount();

// Party side, for a member of P, of P', or of both.
class CoupledParty {
public:
    CoupledParty(const KZGPublicKey& kzg_pk,
                 const BLSRegistry& registry,
                 size_t my_id,
                 const Fr& my_sk,
                 bool is_old, // member of P
                 bool is_new, // member of P'
                 const std::vector<size_t>& old_ids,
                 size_t t,
                 const std::vector<size_t>& new_ids,
                 size_t t_prime,
                 size_t epoch = 0,   // current epoch index e
                 size_t batch = 0);  // current batch index b

    // Round 2: ACK for a valid DIS message, in the old or the new role.
    std::optional<CoupledAck> processDisOld(size_t dealer_id,
                                             const CoupledDisOld& dis);
    std::optional<CoupledAck> processDisNew(size_t dealer_id,
                                             const CoupledDisNew& dis);

    // Outputs the party's shares, witnesses and the commitments under key
    // dealer_id if the FIN message is valid; returns false otherwise.
    bool processFin(size_t dealer_id, const CoupledFin& fin,
                    std::map<size_t, Fr>& U_out,
                    std::map<size_t, G1>& W_out,
                    std::map<size_t, G1>& C_out,
                    std::map<size_t, Fr>& Uhat_out,
                    std::map<size_t, G1>& What_out,
                    std::map<size_t, G1>& Chat_out);

    // Full statement verifications this party has executed itself
    size_t lambdaVerifications() const { return lambda_verifications_; }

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
    size_t                  epoch_, batch_;

    // Per (instance, dealer, role) slot: only the first DIS is processed, and
    // an acknowledged statement is never overwritten by a later one.
    std::set<size_t>                seen_dis_old_;
    std::set<size_t>                seen_dis_new_;
    std::map<size_t, CoupledDisOld> cached_dis_old_;
    std::map<size_t, CoupledDisNew> cached_dis_new_;

    // Public checks on a statement (both degree proofs and the coupling
    // check), executed once per statement by this party. The result is
    // reused only when the same statement returns to this same party, in
    // the DIS of its other role or in the FIN. Results are never shared
    // between parties, so every party pays its own verification cost. The
    // mutex only matters if one instance is driven from several threads.
    bool checkLambda(const CoupledLambda& lam);

    std::unique_ptr<std::mutex>           lambda_memo_mtx_;
    std::unordered_map<std::string, bool> lambda_memo_;
    size_t                                lambda_verifications_ = 0;
};
