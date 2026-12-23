package clashapi

import (
	"slices"
	"testing"
)

func TestNormalizeServerModes(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name              string
		rawList           []string
		configuredDefault string
		wantModes         []string
		wantMode          string
	}{
		{
			name:              "lowercase rules with global default keep rule",
			rawList:           []string{"direct", "global"},
			configuredDefault: "global",
			wantModes:         []string{"rule", "direct", "global"},
			wantMode:          "global",
		},
		{
			name:              "lowercase rules with direct default keep rule",
			rawList:           []string{"direct", "global"},
			configuredDefault: "direct",
			wantModes:         []string{"rule", "direct", "global"},
			wantMode:          "direct",
		},
		{
			name:              "lowercase rules with rule default keep single rule",
			rawList:           []string{"direct", "global"},
			configuredDefault: "rule",
			wantModes:         []string{"rule", "direct", "global"},
			wantMode:          "rule",
		},
		{
			name:              "titlecase rules with lowercase global default preserve canonical casing",
			rawList:           []string{"Global", "Direct"},
			configuredDefault: "global",
			wantModes:         []string{"Rule", "Global", "Direct"},
			wantMode:          "Global",
		},
		{
			name:              "empty rules and default fall back to Rule",
			rawList:           nil,
			configuredDefault: "",
			wantModes:         []string{"Rule"},
			wantMode:          "Rule",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			gotModes, gotMode := normalizeServerModes(tc.rawList, tc.configuredDefault)
			if !slices.Equal(gotModes, tc.wantModes) {
				t.Fatalf("modes = %v, want %v", gotModes, tc.wantModes)
			}
			if gotMode != tc.wantMode {
				t.Fatalf("mode = %q, want %q", gotMode, tc.wantMode)
			}
		})
	}
}
