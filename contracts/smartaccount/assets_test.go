package smartaccount

import (
	"errors"
	"fmt"
	"reflect"
	"slices"
	"testing"

	"github.com/stellar/go-stellar-sdk/strkey"

	"github.com/stelfin/stelfin/chat"
	"github.com/stelfin/stelfin/internal/money"
	"github.com/stelfin/stelfin/ledger/store"
)

// contractAddress is the nth of a run of valid contract addresses.
func contractAddress(n byte) string {
	return strkey.MustEncode(strkey.VersionByteContract, slices.Repeat([]byte{n}, 32))
}

func tier(above string, signers int) store.PolicyTier {
	return store.PolicyTier{Above: money.MustParse(above), Signers: signers}
}

var (
	usdc = contractAddress(1)
	xlm  = contractAddress(2)

	// Named so that the order of the names is not the order of the addresses.
	listed = []store.PolicyPayee{{Name: "ann", Address: "GZED"}, {Name: "zed", Address: "GANN"}}
)

func TestAssetRules(t *testing.T) {
	all := []string{ada, bo, cy, dee}
	slices.Sort(all)
	// rule is what is expected of the nth asset.
	rule := func(n uint32, asset string, need uint32, limit string, payees ...string) Rule {
		r := Rule{
			ID: n, Name: "pay " + asset[:4] + ".." + asset[52:], Scope: ScopeCallContract, Contract: asset,
			Signers: all, Simple: need,
			Spending: &SpendingLimit{Amount: money.MustParse(limit), PeriodLedgers: 17_280},
		}
		if payees != nil {
			r.Payees = &PayeeList{Addresses: payees}
		}
		return r
	}
	over500 := []store.PolicyTier{tier("500", 2), tier("5000", 3)}

	tests := []struct {
		name   string
		rules  store.ApprovalRules
		assets []string
		want   []Rule
	}{
		{
			name:   "one asset, no payees",
			rules:  store.ApprovalRules{Tiers: over500},
			assets: []string{usdc},
			want:   []Rule{rule(1, usdc, 1, "500")},
		},
		{
			name:   "several assets, in the order given",
			rules:  store.ApprovalRules{Tiers: over500},
			assets: []string{xlm, usdc},
			want:   []Rule{rule(1, xlm, 1, "500"), rule(2, usdc, 1, "500")},
		},
		{
			name:   "tiers out of order",
			rules:  store.ApprovalRules{Tiers: []store.PolicyTier{tier("5000", 3), tier("500", 2)}},
			assets: []string{usdc},
			want:   []Rule{rule(1, usdc, 1, "500")},
		},
		{
			name:   "payees, and anyone else allowed",
			rules:  store.ApprovalRules{Tiers: over500, Payees: listed, Outside: store.OutsideAllow},
			assets: []string{usdc},
			want:   []Rule{rule(1, usdc, 1, "500")},
		},
		{
			name:   "payees, and nothing said of anyone else, which allows them",
			rules:  store.ApprovalRules{Tiers: over500, Payees: listed},
			assets: []string{usdc},
			want:   []Rule{rule(1, usdc, 1, "500")},
		},
		{
			name:   "payees, and an extra signer for anyone else",
			rules:  store.ApprovalRules{Tiers: over500, Payees: listed, Outside: store.OutsideExtra},
			assets: []string{usdc},
			want:   []Rule{rule(1, usdc, 1, "500", "GANN", "GZED")},
		},
		{
			name:   "payees, and anyone else refused, on every asset",
			rules:  store.ApprovalRules{Tiers: over500, Payees: listed, Outside: store.OutsideRefuse},
			assets: []string{usdc, xlm},
			want:   []Rule{rule(1, usdc, 1, "500", "GANN", "GZED"), rule(2, xlm, 1, "500", "GANN", "GZED")},
		},
		{
			name:   "no payees, and an extra signer for anyone else: that is everybody",
			rules:  store.ApprovalRules{Tiers: over500, Outside: store.OutsideExtra},
			assets: []string{usdc},
			want:   []Rule{rule(1, usdc, 2, "500")},
		},
		{
			name:   "no payees, and anyone else refused: nobody can be paid",
			rules:  store.ApprovalRules{Tiers: over500, Outside: store.OutsideRefuse},
			assets: []string{usdc},
		},
		{
			name:   "a first tier for every payment: its signers, up to the next",
			rules:  store.ApprovalRules{Tiers: []store.PolicyTier{tier("0", 2), tier("5000", 3)}},
			assets: []string{usdc},
			want:   []Rule{rule(1, usdc, 2, "5000")},
		},
		{
			name: "a first tier for every payment that asks for a role",
			rules: store.ApprovalRules{Tiers: []store.PolicyTier{
				{Signers: 1, Role: chat.RoleAdmin}, tier("5000", 3),
			}},
			assets: []string{usdc},
		},
		{
			name: "a role asked for only over the cap is the Default rule's concern",
			rules: store.ApprovalRules{Tiers: []store.PolicyTier{
				{Above: money.MustParse("500"), Role: chat.RoleAdmin},
			}},
			assets: []string{usdc},
			want:   []Rule{rule(1, usdc, 1, "500")},
		},
		{
			name:   "one tier for every payment: nothing to cap a rule at",
			rules:  store.ApprovalRules{Tiers: []store.PolicyTier{tier("0", 2)}},
			assets: []string{usdc},
		},
		{
			name:   "no tiers",
			rules:  store.ApprovalRules{Payees: listed, Outside: store.OutsideRefuse},
			assets: []string{usdc},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := AssetRules(tt.rules, treasurySigners, tt.assets, 0)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("got\n%#v\nwant\n%#v", got, tt.want)
			}
			if got == nil {
				return
			}
			// What it writes has to be a change the treasury could make.
			before := []Rule{members()}
			if _, err := Plan(before, append(before, got...), treasurySigners, 100); err != nil {
				t.Fatalf("the rules cannot be added: %v", err)
			}
		})
	}
}

func TestAssetRulesTakesAPeriod(t *testing.T) {
	got, err := AssetRules(store.ApprovalRules{Tiers: []store.PolicyTier{tier("500", 2)}}, treasurySigners, []string{usdc}, 720)
	if err != nil {
		t.Fatal(err)
	}
	if got[0].Spending.PeriodLedgers != 720 {
		t.Fatalf("a window of %d ledgers, want 720", got[0].Spending.PeriodLedgers)
	}
}

func TestAssetRulesRefuses(t *testing.T) {
	ok := store.ApprovalRules{Tiers: []store.PolicyTier{tier("500", 2)}}
	run := func(n int) (out []string) {
		for i := range n {
			out = append(out, contractAddress(byte(i)))
		}
		return out
	}
	many := make([]TreasurySigner, 16)
	for i := range many {
		many[i].Address = fmt.Sprintf("GMEMBER%02d", i)
	}

	tests := []struct {
		name    string
		rules   store.ApprovalRules
		signers []TreasurySigner
		assets  []string
		kind    error
		reason  string
	}{
		{
			name: "more than 15 rules with the default one", rules: ok, signers: treasurySigners, assets: run(15),
			kind: ErrTooMany, reason: "a treasury may have at most 15 rules, and this change leaves 16",
		},
		{
			name: "an asset given twice", rules: ok, signers: treasurySigners, assets: []string{usdc, xlm, usdc},
			kind: ErrMalformed, reason: "the asset " + usdc + " is given twice",
		},
		{
			name: "an asset that is not a contract", rules: ok, signers: treasurySigners, assets: []string{"USDC"},
			kind: ErrMalformed, reason: `"USDC" is not the address of an asset's contract`,
		},
		{
			name: "more than 15 signers", rules: ok, signers: many, assets: []string{usdc},
			kind: ErrTooMany, reason: `"default" would have 16 signers, and a rule may have at most 15`,
		},
		{
			name: "a signer named twice", rules: ok, signers: []TreasurySigner{{Address: ada, Name: "ada"}, {Address: ada, Name: "ada"}}, assets: []string{usdc},
			kind: ErrMalformed, reason: `"pay CAAQ..` + usdc[52:] + `" names ada twice`,
		},
		{
			name: "no signers", rules: ok, assets: []string{usdc},
			kind: ErrUnreachable, reason: `"pay CAAQ..` + usdc[52:] + `" needs 1 signatures but has only 0 signers`,
		},
		{
			name:    "more signatures than signers",
			rules:   store.ApprovalRules{Tiers: []store.PolicyTier{tier("0", 5), tier("9", 6)}},
			signers: treasurySigners, assets: []string{usdc},
			kind: ErrUnreachable, reason: `"pay CAAQ..` + usdc[52:] + `" needs 5 signatures but has only 4 signers`,
		},
		{
			name:    "a payee listed twice",
			rules:   store.ApprovalRules{Tiers: ok.Tiers, Outside: store.OutsideRefuse, Payees: []store.PolicyPayee{{Name: "a", Address: "GANN"}, {Name: "b", Address: "GANN"}}},
			signers: treasurySigners, assets: []string{usdc},
			kind: ErrMalformed, reason: "the payee GANN is listed twice",
		},
		{
			name:    "an Outside this does not know",
			rules:   store.ApprovalRules{Tiers: ok.Tiers, Outside: "maybe"},
			signers: treasurySigners, assets: []string{usdc},
			kind: ErrMalformed, reason: `the policy treats a payment to anyone not listed as "maybe", which is not something it can do`,
		},
		{
			name:    "two tiers at one amount",
			rules:   store.ApprovalRules{Tiers: []store.PolicyTier{tier("500", 2), tier("500", 3)}},
			signers: treasurySigners, assets: []string{usdc},
			kind: ErrMalformed, reason: "two tiers start at 500.00",
		},
		{
			name:    "a tier below zero",
			rules:   store.ApprovalRules{Tiers: []store.PolicyTier{{Above: -1, Signers: 2}}},
			signers: treasurySigners, assets: []string{usdc},
			kind: ErrMalformed, reason: "a tier over -0.0000001 asking for 2 signers cannot be written",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := AssetRules(tt.rules, tt.signers, tt.assets, 0)
			if !errors.Is(err, tt.kind) || err.Error() != tt.reason {
				t.Fatalf("got %v, want %q", err, tt.reason)
			}
			if got != nil {
				t.Fatalf("refused, and still gave %v", got)
			}
		})
	}

	// Fourteen assets and the default rule are exactly 15.
	if got, err := AssetRules(ok, treasurySigners, run(14), 0); err != nil || len(got) != 14 {
		t.Fatalf("14 assets: %d rules, %v", len(got), err)
	}
}

// The same policy in any order, and the same call twice, give the same rules.
// The input is left as it was, and no two rules share a list.
func TestAssetRulesIsDeterministic(t *testing.T) {
	policy := store.ApprovalRules{
		Tiers:  []store.PolicyTier{tier("5000", 3), tier("500", 2)},
		Payees: slices.Clone(listed), Outside: store.OutsideRefuse,
	}
	signers, assets := slices.Clone(treasurySigners), []string{xlm, usdc}
	compile := func() []Rule {
		t.Helper()
		got, err := AssetRules(policy, signers, assets, 0)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	first := compile()
	for range 20 {
		if again := compile(); !reflect.DeepEqual(again, first) {
			t.Fatalf("a second run gave\n%#v\nand the first\n%#v", again, first)
		}
	}
	if policy.Tiers[0].Signers != 3 || !slices.Equal(policy.Payees, listed) || !slices.Equal(signers, treasurySigners) {
		t.Fatal("the input was reordered")
	}
	slices.Reverse(policy.Tiers)
	slices.Reverse(policy.Payees)
	slices.Reverse(signers)
	if again := compile(); !reflect.DeepEqual(again, first) {
		t.Fatalf("the same policy in another order gave\n%#v\nand not\n%#v", again, first)
	}

	want := first[1].Payees.Addresses[0]
	first[0].Payees.Addresses[0], first[0].Signers[0], first[0].Spending.Amount = "changed", "changed", 1
	if first[1].Payees.Addresses[0] != want || first[1].Signers[0] == "changed" || first[1].Spending.Amount == 1 {
		t.Fatal("two rules share what one of them changed")
	}
}

func TestCapSentence(t *testing.T) {
	rule := func(signers uint32, amount string, period uint32) Rule {
		return Rule{Simple: signers, Spending: &SpendingLimit{Amount: money.MustParse(amount), PeriodLedgers: period}}
	}
	toListed := rule(1, "500", DayLedgers)
	toListed.Payees = &PayeeList{Addresses: []string{"GANN"}}

	tests := []struct {
		rule Rule
		want string
	}{
		{rule(1, "500", DayLedgers), "up to 500.00 USDC in total per day without a second signer"},
		{rule(2, "12500.5", DayLedgers), "up to 12,500.50 USDC in total per day with only 2 signers"},
		{rule(1, "500", 7*DayLedgers), "up to 500.00 USDC in total in any 7 days without a second signer"},
		{rule(1, "500", 720), "up to 500.00 USDC in total in any 720 ledgers without a second signer"},
		{rule(1, "0.0000001", 1), "up to 0.0000001 USDC in total per ledger without a second signer"},
		{toListed, "up to 500.00 USDC in total per day without a second signer, and only to listed payees"},
		{rule(0, "500", DayLedgers), "up to 500.00 USDC in total per day"},
		{Rule{Simple: 2}, ""},
	}
	for _, tt := range tests {
		if got := tt.rule.CapSentence("USDC"); got != tt.want {
			t.Errorf("got  %q\nwant %q", got, tt.want)
		}
	}
}

// The checks a change goes through know about both policies: they count towards
// the five a rule may have, keep a rule from being trusted with the rules, and
// are never changed without the plan saying so.
func TestCheckChangeKnowsTheCaps(t *testing.T) {
	limit := &SpendingLimit{Amount: money.MustParse("500"), PeriodLedgers: DayLedgers}
	capped := with(payments(), func(r *Rule) {
		r.Other = nil
		r.Spending, r.Payees = limit, &PayeeList{Addresses: []string{"GANN"}}
	})

	tests := []struct {
		name          string
		before, after []Rule
		kind          error
		reason        string
	}{
		{
			name: "more than five policies",
			after: []Rule{members(), with(capped, func(r *Rule) {
				r.Other = []string{"CONE", "CTWO", "CTHREE"}
			})},
			kind: ErrTooMany, reason: `"payments" would have 6 policies, and a rule may have at most 5`,
		},
		{
			name: "another limit", before: []Rule{members(), capped},
			after: []Rule{members(), with(capped, func(r *Rule) { r.Spending.Amount++ })},
			kind:  ErrMalformed, reason: `"payments" cannot change its spending limit or its payees: remove it and add a new rule`,
		},
		{
			name: "another payee", before: []Rule{members(), capped},
			after: []Rule{members(), with(capped, func(r *Rule) { r.Payees.Addresses = append(r.Payees.Addresses, "GZED") })},
			kind:  ErrMalformed, reason: `"payments" cannot change its spending limit or its payees: remove it and add a new rule`,
		},
		{
			name: "the payee list dropped", before: []Rule{members(), capped},
			after: []Rule{members(), with(capped, func(r *Rule) { r.Payees = nil })},
			kind:  ErrMalformed, reason: `"payments" cannot change its spending limit or its payees: remove it and add a new rule`,
		},
		{
			name:  "a limit on the default rule",
			after: []Rule{with(members(), func(r *Rule) { r.Spending = limit })},
			kind:  ErrMalformed, reason: `"members" has a spending limit or a payee list, which only a rule for calls to one asset's contract can have`,
		},
		{
			name:  "a limit of nothing",
			after: []Rule{members(), with(capped, func(r *Rule) { r.Spending = &SpendingLimit{PeriodLedgers: 1} })},
			kind:  ErrMalformed, reason: `"payments" needs a spending limit above zero, over at least one ledger`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			before := tt.before
			if before == nil {
				before = []Rule{members()}
			}
			err := CheckChange(before, tt.after, treasurySigners, 100)
			if !errors.Is(err, tt.kind) || err.Error() != tt.reason {
				t.Fatalf("got %v, want %q", err, tt.reason)
			}
		})
	}

	// Left alone, or replaced by a new rule, they are no obstacle.
	if err := CheckChange([]Rule{members(), capped}, []Rule{members(), capped}, treasurySigners, 100); err != nil {
		t.Fatal(err)
	}
	next := with(capped, func(r *Rule) { r.ID = 2; r.Spending.Amount++ })
	steps, err := Plan([]Rule{members(), capped}, []Rule{members(), next}, treasurySigners, 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(steps) != 2 || steps[0].Call != CallAddRule || steps[1].Call != CallRemoveRule {
		t.Fatalf("got %v", steps)
	}
}
