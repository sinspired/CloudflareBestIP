package routeinfo

// PremiumRouteSegment is a local BGP-prefix candidate associated with one or
// more responding Time Exceeded hops. It is not an independently verified
// global route origin, a complete AS_PATH, or a specific retail service tier.
type PremiumRouteSegment struct {
	ASN               string `json:"asn"`
	Provider          string `json:"provider"`
	Line              string `json:"line"`
	Color             string `json:"color"`
	RouteType         string `json:"routeType,omitempty"` // legacy route family label; not used as a route-grade assertion
	RouteTier         string `json:"routeTier,omitempty"` // premium or egress
	HopStart          int    `json:"hopStart"`
	HopEnd            int    `json:"hopEnd"`
	HopCount          int    `json:"hopCount"`             // distinct TTL positions; multiple responders at one TTL count once
	ResponderCount    int    `json:"responderCount"`       // unique responding router IPs in this segment
	RIPEConfirmedHops int    `json:"ripeConfirmedHops"`    // distinct TTL positions independently corroborated
	RIPEStatus        string `json:"ripeStatus,omitempty"` // confirmed, partial, conflict, unverified, not_public
	Position          string `json:"position,omitempty"`   // access_side, transit, unknown (relative heuristic)
}

// PremiumRouteHop is one TTL position observed by the traceroute probe.
// Multiple records may share a TTL when ECMP or multiple probes return
// different responders. TimedOut records preserve silent TTL positions.
type PremiumRouteHop struct {
	TTL         int     `json:"ttl"`
	IP          string  `json:"ip,omitempty"`
	ASN         string  `json:"asn,omitempty"`
	Org         string  `json:"org,omitempty"`
	Line        string  `json:"line,omitempty"`
	Provider    string  `json:"provider,omitempty"`
	Color       string  `json:"color,omitempty"`
	RouteType   string  `json:"routeType,omitempty"`
	RouteTier   string  `json:"routeTier,omitempty"`
	ReplyKind   string  `json:"replyKind,omitempty"`
	RIPEStatus  string  `json:"ripeStatus,omitempty"`
	RTTMillis   float64 `json:"rttMillis,omitempty"`
	TimedOut    bool    `json:"timedOut,omitempty"`
	Destination bool    `json:"destination,omitempty"`
}

// PremiumRouteEvidence is attached to a scan result after optional route
// tracing. Segments are local BGP-prefix candidates observed on Time Exceeded
// hops, not globally verified origin-ASN or end-to-end route proof. ASNDataReady
// only means the target-ASN prefix caches are current and validated.
type PremiumRouteEvidence struct {
	Status                string                `json:"status,omitempty"`
	Error                 string                `json:"error,omitempty"`
	Reached               bool                  `json:"reached,omitempty"`
	DestinationTTL        int                   `json:"destinationTtl,omitempty"`
	Hops                  int                   `json:"hops,omitempty"` // ICMP Time Exceeded transit-router replies only
	DestinationReplies    int                   `json:"destinationReplies,omitempty"`
	NonTransitReplies     int                   `json:"nonTransitReplies,omitempty"`
	MatchedHops           int                   `json:"matchedHops,omitempty"`
	UnknownHops           int                   `json:"unknownHops,omitempty"`
	ASNPrefixCount        int                   `json:"asnPrefixCount,omitempty"`
	ASNDataReady          bool                  `json:"asnDataReady"`
	PathASNs              []string              `json:"pathAsns,omitempty"`
	MatchedASNs           []string              `json:"matchedAsns,omitempty"`
	RIPEConfirmedHops     int                   `json:"ripeConfirmedHops,omitempty"`
	RIPEMismatchHops      int                   `json:"ripeMismatchHops,omitempty"`
	RIPEAmbiguousHops     int                   `json:"ripeAmbiguousHops,omitempty"`
	RIPEUnroutedHops      int                   `json:"ripeUnroutedHops,omitempty"`
	RIPEUnavailableHops   int                   `json:"ripeUnavailableHops,omitempty"`
	RIPENotPublicHops     int                   `json:"ripeNotPublicHops,omitempty"`
	MatchedTTLCount       int                   `json:"matchedTTLCount,omitempty"`
	MatchedResponderCount int                   `json:"matchedResponderCount,omitempty"`
	RIPEConfirmedTTLCount int                   `json:"ripeConfirmedTTLCount,omitempty"`
	EvidenceLevel         string                `json:"evidenceLevel,omitempty"` // single_hop, multi_hop
	Verification          string                `json:"verification,omitempty"`  // confirmed, partial, conflict, unverified, not_public
	Position              string                `json:"position,omitempty"`      // access_side, transit, mixed, unknown
	Segments              []PremiumRouteSegment `json:"segments,omitempty"`
	HopDetails            []PremiumRouteHop     `json:"hopDetails,omitempty"`
	MaxHops               int                   `json:"maxHops,omitempty"`
}
