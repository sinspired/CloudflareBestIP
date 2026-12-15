package routeinfo

// PremiumRouteSegment is a carrier network observed in one or more responding
// traceroute hops. It is an observed-hop annotation, not a guarantee of the
// complete forward/return path or of a specific retail service tier.
type PremiumRouteSegment struct {
	ASN      string `json:"asn"`
	Provider string `json:"provider"`
	Line     string `json:"line"`
	Color    string `json:"color"`
	HopStart int    `json:"hopStart"`
	HopEnd   int    `json:"hopEnd"`
}

// PremiumRouteEvidence is attached to a scan result after optional route
// tracing. ASNDataReady only becomes true when all target ASN prefix caches are
// current and validated. Empty Segments never proves the route avoids those networks.
type PremiumRouteEvidence struct {
	Status         string                `json:"status,omitempty"`
	Error          string                `json:"error,omitempty"`
	Reached        bool                  `json:"reached,omitempty"`
	Hops           int                   `json:"hops,omitempty"`
	UnknownHops    int                   `json:"unknownHops,omitempty"`
	ASNPrefixCount int                   `json:"asnPrefixCount,omitempty"`
	ASNDataReady   bool                  `json:"asnDataReady"`
	PathASNs       []string              `json:"pathAsns,omitempty"`
	MatchedASNs    []string              `json:"matchedAsns,omitempty"`
	Segments       []PremiumRouteSegment `json:"segments,omitempty"`
}
