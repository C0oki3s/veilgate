package main

import "testing"

func TestEvaluateFailsOnErrorsAndMissingEvents(t *testing.T) {
	mk := func(sent int, errs ...string) Scenario {
		return Scenario{ID: "X", IPs: []string{"1.1.1.1"}, Expect: Expect{MaxDecision: "real"},
			stats: &runStats{sent: sent, errors: errs}}
	}
	one := []event{{Client: "1.1.1.1", Decision: "real"}}

	if rep := evaluate([]Scenario{mk(1)}, one); rep.Passed != 1 {
		t.Fatalf("complete run should pass: %+v", rep.Results)
	}
	if rep := evaluate([]Scenario{mk(20, "timeout")}, one); rep.Failed != 1 {
		t.Fatal("request errors must fail the scenario")
	}
	if rep := evaluate([]Scenario{mk(20)}, one); rep.Failed != 1 {
		t.Fatal("1 event for 20 sent requests must fail the scenario")
	}
	sc := mk(1)
	sc.Expect.WantSignals = []string{"verified_bot"}
	if rep := evaluate([]Scenario{sc}, one); rep.Failed != 1 {
		t.Fatal("missing required signal must fail")
	}
}
