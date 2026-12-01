package main

import "testing"

func TestAgentFilter(t *testing.T) {
	cases := []struct {
		name    string
		src     pullSource
		wantNil bool
		wantErr bool
	}{
		{"all", pullSource{mapping: "all"}, true, false},
		{"ids", pullSource{mapping: "ids", agentIDs: []string{"001"}}, false, false},
		{"group belum resolve", pullSource{mapping: "group"}, true, true},
		{"group kosong", pullSource{mapping: "group", agentIDs: []string{}}, true, true},
		{"konflik menang atas all", pullSource{mapping: "all", conflicts: []string{"lain"}}, true, true},
		{"konflik menang atas ids", pullSource{mapping: "ids", agentIDs: []string{"001"}, conflicts: []string{"lain"}}, true, true},
	}
	for _, c := range cases {
		got, err := c.src.agentFilter()
		if (err != nil) != c.wantErr || (got == nil) != c.wantNil {
			t.Errorf("%s: got=%v err=%v", c.name, got, err)
		}
	}
}
