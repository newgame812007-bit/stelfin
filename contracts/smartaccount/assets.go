package smartaccount

import (
	"fmt"
	"slices"

	"github.com/stellar/go-stellar-sdk/strkey"

	"github.com/stelfin/stelfin/chat"
	"github.com/stelfin/stelfin/internal/money"
	"github.com/stelfin/stelfin/ledger/store"
)

// DayLedgers is about a day, at the five seconds a ledger OpenZeppelin's own
// example assumes (src/policies/spending_limit.rs). It is the window AssetRules
// uses when it is given none.
const DayLedgers = 17_280

// SpendingLimit is a spending_limit policy: the most a rule may pay out, in
// total, over any PeriodLedgers ledgers (src/policies/spending_limit.rs). It
// is not a cap on one payment. See Rule.CapSentence for how to say so.
type SpendingLimit struct {
	Amount        money.Stroops
	PeriodLedgers uint32
}

// PayeeList is a policy that lets a rule pay only the addresses on it. Nothing
// in OpenZeppelin v0.8.0 does this: the contract is a separate piece of work,
// and until one is deployed a rule with a PayeeList cannot be written.
type PayeeList struct {
	Addresses []string
}

// AssetRules compiles a policy's payee list and first amount into rules that
// let small payments through on fewer signatures than the Default rule asks
// for: one CallContract rule for each of assets, in their order. An asset is
// the address of its contract, C and not G. period is the spending window in
// ledgers, or 0 for DayLedgers.
//
// Each rule covers the payments under the policy's first amount. Its signers
// are all of the treasury's, and it asks for:
//
//   - one signature, because below the first tier the policy asks for nobody
//     in particular;
//   - or, when the first tier starts at zero and so there is nothing below it,
//     that tier's signers, up to where the next tier starts.
//
// docs/architecture.md leaves open what a smart account should ask for below
// every tier ("The base", in its open questions). One signature is this
// function's answer, not a settled one: a classic treasury asks for its
// account's medium threshold there.
//
// A payee list goes on each rule when the policy has payees and treats anyone
// else differently. A payment the rules refuse can still be made under the
// Default rule, so that is where a payment to somebody unlisted goes, and
// AssetRules cannot stop it there.
//
// There are no rules, and no error, when the policy has no payment these
// could cover without being looser than it is, and then every payment takes
// the Default rule:
//
//   - it has no tiers, or one that starts at zero and no other, so there is no
//     amount to cap a rule at;
//   - its first tier starts at zero and asks for a role, which these rules
//     cannot check;
//   - it refuses everyone not listed, and lists nobody.
//
// Things to know about the result:
//
//   - The limit is a rolling total and a tier is per payment. A single payment
//     never gets through on fewer signatures than the policy asks of it, but
//     many small ones can need more.
//   - The limit is per asset, and the same number for each. Two assets are two
//     allowances, so a treasury can pay out that much of each.
//   - A hold on new payees is not on chain. Every payee in rules is listed, so
//     leave out one still on hold until the hold is over.
//
// IDs are 1 and up, leaving 0 for the Default rule. The same input always
// gives the same output, whatever order the signers, tiers and payees are in.
func AssetRules(rules store.ApprovalRules, signers []TreasurySigner, assets []string, period uint32) ([]Rule, error) {
	if period == 0 {
		period = DayLedgers
	}
	seen := map[string]bool{}
	for _, a := range assets {
		if !strkey.IsValidContractAddress(a) {
			return nil, refuse(ErrMalformed, "%q is not the address of an asset's contract", a)
		}
		if seen[a] {
			return nil, refuse(ErrMalformed, "the asset %s is given twice", a)
		}
		seen[a] = true
	}
	payees, err := payeeList(rules)
	if err != nil {
		return nil, err
	}
	need, limit, ok, err := smallest(rules)
	if err != nil || !ok {
		return nil, err
	}

	c := checker{names: map[string]string{}}
	members := make([]string, len(signers))
	for i, s := range signers {
		members[i] = s.Address
		c.names[s.Address] = s.Name
	}
	slices.Sort(members)

	out := make([]Rule, 0, len(assets))
	for i, a := range assets {
		r := Rule{
			ID:       uint32(i) + 1,
			Name:     "pay " + a[:4] + ".." + a[len(a)-4:],
			Scope:    ScopeCallContract,
			Contract: a,
			Signers:  members,
			Simple:   need,
			Spending: &SpendingLimit{Amount: limit, PeriodLedgers: period},
			Payees:   payees,
		}
		// Cloned, so that no two rules share a list a caller might change.
		out = append(out, clone(r))
	}

	// The treasury has its Default rule as well, which counts towards how many
	// it may have.
	all := append([]Rule{{Name: "default", Signers: members}}, out...)
	if err := c.limits(all); err != nil {
		return nil, err
	}
	if err := c.shapes(nil, out); err != nil {
		return nil, err
	}
	for _, r := range out {
		if err := c.reachable(r); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// payeeList is the list a policy's rules carry, or nil for none.
func payeeList(rules store.ApprovalRules) (*PayeeList, error) {
	switch rules.Outside {
	case "", store.OutsideAllow:
		return nil, nil
	case store.OutsideExtra, store.OutsideRefuse:
	default:
		return nil, refuse(ErrMalformed, "the policy treats a payment to anyone not listed as %q, which is not something it can do", rules.Outside)
	}
	if len(rules.Payees) == 0 {
		return nil, nil
	}
	addresses := make([]string, len(rules.Payees))
	for i, p := range rules.Payees {
		addresses[i] = p.Address
	}
	slices.Sort(addresses)
	for i := 1; i < len(addresses); i++ {
		if addresses[i] == addresses[i-1] {
			return nil, refuse(ErrMalformed, "the payee %s is listed twice", addresses[i])
		}
	}
	return &PayeeList{Addresses: addresses}, nil
}

// smallest is what the policy's smallest payments need, and the amount up to
// which that is all they need. ok is false when there are no such payments a
// rule could cover.
func smallest(rules store.ApprovalRules) (need uint32, limit money.Stroops, ok bool, err error) {
	if len(rules.Payees) == 0 && rules.Outside == store.OutsideRefuse {
		return 0, 0, false, nil
	}
	tiers := slices.Clone(rules.Tiers)
	slices.SortStableFunc(tiers, func(a, b store.PolicyTier) int {
		switch {
		case a.Above < b.Above:
			return -1
		case a.Above > b.Above:
			return 1
		}
		return 0
	})
	for i, t := range tiers {
		if t.Above < 0 || t.Signers < 0 {
			return 0, 0, false, refuse(ErrMalformed, "a tier over %s asking for %d signers cannot be written", t.Above.Display(), t.Signers)
		}
		if i > 0 && t.Above == tiers[i-1].Above {
			return 0, 0, false, refuse(ErrMalformed, "two tiers start at %s", t.Above.Display())
		}
	}
	if len(tiers) == 0 {
		return 0, 0, false, nil
	}

	need, limit = 1, tiers[0].Above
	if limit == 0 {
		if len(tiers) == 1 || tiers[0].Role != chat.RoleNone {
			return 0, 0, false, nil
		}
		need, limit = max(1, uint32(tiers[0].Signers)), tiers[1].Above
	}
	// With nobody listed, everybody is outside the list, and evaluatePolicy
	// (api/policy.go) asks one more signer of every payment.
	if len(rules.Payees) == 0 && rules.Outside == store.OutsideExtra {
		need++
	}
	return need, limit, true, nil
}

// CapSentence says what a rule with a spending limit lets through, for the
// signers who are asked to agree to it, and "" for a rule with none. asset is
// the asset's code. For example:
//
//	up to 500.00 USDC in total per day without a second signer
//
// "In total" is the part that must not be lost: a tier says what each payment
// needs, and this counts every payment the rule has made in the window. The
// window moves with each ledger and does not start over at midnight.
func (r Rule) CapSentence(asset string) string {
	if r.Spending == nil {
		return ""
	}
	said := fmt.Sprintf("up to %s %s in total %s", r.Spending.Amount.Display(), asset, window(r.Spending.PeriodLedgers))
	switch {
	case r.Simple == 1:
		said += " without a second signer"
	case r.Simple > 1:
		said += fmt.Sprintf(" with only %d signers", r.Simple)
	}
	if r.Payees != nil {
		said += ", and only to listed payees"
	}
	return said
}

// window says a number of ledgers as days when it is some, and as ledgers when
// it is not: how long one takes is not fixed, so no other length is claimed.
func window(ledgers uint32) string {
	switch {
	case ledgers == DayLedgers:
		return "per day"
	case ledgers > 0 && ledgers%DayLedgers == 0:
		return fmt.Sprintf("in any %d days", ledgers/DayLedgers)
	case ledgers == 1:
		return "per ledger"
	default:
		return fmt.Sprintf("in any %d ledgers", ledgers)
	}
}
