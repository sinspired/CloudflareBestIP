package engine

import "testing"

func TestLocationPassesCountryAndPOPFilters(t *testing.T) {
	jpNRT := location{Iata: "NRT", Cca2: "JP", City: "Tokyo"}
	hkHKG := location{Iata: "HKG", Cca2: "HK", City: "Hong Kong"}
	usSJC := location{Iata: "SJC", Cca2: "US", City: "San Jose"}

	tests := []struct {
		name    string
		colo    string
		loc     location
		known   bool
		include string
		exclude string
		want    bool
	}{
		{name: "keep by country code", colo: "NRT", loc: jpNRT, known: true, include: "JP", want: true},
		{name: "keep by POP code", colo: "NRT", loc: jpNRT, known: true, include: "nrt", want: true},
		{name: "keep mixed country and POP code", colo: "HKG", loc: hkHKG, known: true, include: "JP,HKG,US", want: true},
		{name: "mixed keep list still matches any item", colo: "SJC", loc: usSJC, known: true, include: "JP,NRT,US", want: true},
		{name: "keep list rejects unmatched country and POP", colo: "HKG", loc: hkHKG, known: true, include: "JP,NRT", want: false},
		{name: "exclude by country code", colo: "NRT", loc: jpNRT, known: true, exclude: "JP", want: false},
		{name: "exclude by POP code", colo: "NRT", loc: jpNRT, known: true, exclude: "NRT", want: false},
		{name: "exclude takes priority over keep", colo: "NRT", loc: jpNRT, known: true, include: "JP,NRT", exclude: "JP", want: false},
		{name: "unknown location can match POP-only include", colo: "NRT", known: false, include: "NRT", want: true},
		{name: "unknown location can match explicit POP in mixed keep list", colo: "NRT", known: false, include: "JP,NRT", want: true},
		{name: "unknown location cannot satisfy country include", colo: "NRT", known: false, include: "JP", want: false},
		{name: "unknown location remains fail-closed for country exclusion", colo: "NRT", known: false, exclude: "JP", want: false},
		{name: "unknown location rejects excluded POP", colo: "NRT", known: false, exclude: "NRT", want: false},
		{name: "unknown location passes non-excluded POP when only excluding POPs", colo: "NRT", known: false, exclude: "HKG", want: true},
		{name: "unknown location allows POP include and exclude together", colo: "NRT", known: false, include: "NRT,HKG", exclude: "HKG", want: true},
		{name: "no filters allow unknown location", colo: "XXX", known: false, want: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := locationPassesFilters(tt.colo, tt.loc, tt.known, parseLocationFilterCodes(tt.include), parseLocationFilterCodes(tt.exclude))
			if got != tt.want {
				t.Fatalf("locationPassesFilters(%q, known=%v, include=%q, exclude=%q) = %v, want %v", tt.colo, tt.known, tt.include, tt.exclude, got, tt.want)
			}
		})
	}
}

func TestEmbeddedLocationDatabaseContainsExamplePOPs(t *testing.T) {
	locations, err := parseLocations(embeddedLocationsJSON)
	if err != nil {
		t.Fatalf("parse embedded locations: %v", err)
	}
	for colo, wantCountry := range map[string]string{"NRT": "JP", "HKG": "HK"} {
		loc, ok := locations[colo]
		if !ok {
			t.Fatalf("embedded location database missing %s", colo)
		}
		if loc.Cca2 != wantCountry {
			t.Fatalf("embedded location %s country = %q, want %q", colo, loc.Cca2, wantCountry)
		}
	}
}
