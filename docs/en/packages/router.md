# Package `router`

`import "github.com/baibeicha/trectacore/router"`

Package `router` evaluates zero-trust subject egress policies and routes outbound requests to named transports, proxy pools, or multi-hop DAG graphs.

## Variables

```go
var ErrPolicyDenied = errors.New("router: access denied by egress policy")
```

Returned when a request violates a `Subject`'s egress policy.

## Types

### `PortRange`

```go
type PortRange struct {
	Min uint16
	Max uint16
}
```

Inclusive TCP/UDP port range `[Min, Max]`.

### `SubjectPolicy`

```go
type SubjectPolicy struct {
	ID           string
	AllowDomains []string
	AllowPorts   []uint16
	AllowMethods []string
}
```

Defines zero-trust restrictions for a specific caller `Subject.ID`.

### `RuleSpec`

```go
type RuleSpec struct {
	Subjects       []string
	SubjectTags    map[string]string
	Protocols      []string
	Networks       []string
	ExactDomains   []string
	DomainSuffix   []string
	DomainKeywords []string
	DomainRegex    []string
	GeoIP          []string
	GeoSite        []string
	DestCIDRs      []string
	ClientCIDRs    []string
	Ports          []uint16
	PortRanges     []PortRange
	Methods        []string
	URLRegex       []string
	PathPrefixes   []string
	Headers        map[string]string
	QueryParams    map[string]string
	ProcessNames   []string
	ProcessPaths   []string
	AllOf          []RuleSpec
	AnyOf          []RuleSpec
	Not            *RuleSpec
	Outbound       string
	Next           string
	// unexported fields
}
```

Pairs matching predicates (including boolean combinators `AllOf`, `AnyOf`, `Not`) with a target `Outbound` name and optional `Next` DAG node transition.

### `ProcessInfo`

```go
type ProcessInfo struct {
	PID  uint32
	Name string
	Path string
}
```

Describes the OS process owning a network socket.

### `Input`

```go
type Input struct {
	Subject       pipeline.Subject
	Host          string
	Port          uint16
	Method        string
	Protocol      string
	Network       string
	DestIP        netip.Addr
	ResolveDestIP func() netip.Addr `json:"-" yaml:"-"`
	URL           string
	Path          string
	Headers       http.Header
	ClientIP      netip.Addr
	Process       ProcessInfo
}
```

Holds normalized attributes used for authorization and routing.

### `GraphNode`

```go
type GraphNode struct {
	Name    string
	Rules   []RuleSpec
	Default string
	Next    string
}
```

Represents a single routing decision node in a routing DAG.

### `Graph`

```go
type Graph struct {
	Entry       string
	Nodes       map[string]GraphNode
	Geo         geo.Matcher
	// unexported fields
}
```

Evaluates a directed acyclic graph of `GraphNode`s to resolve an ordered list of outbound hops.

#### `(*Graph).SetGeoMatcher`

```go
func (g *Graph) SetGeoMatcher(m geo.Matcher)
```

Attaches or replaces the `geo.Matcher` used when evaluating GeoIP and GeoSite predicates inside `g`.

#### `(*Graph).NeedsDestIP`

```go
func (g *Graph) NeedsDestIP() bool
```

Returns `true` if any rule in the graph requires destination IP resolution (e.g., `GeoIP` or `DestCIDRs`).

#### `(*Graph).Compile`

```go
func (g *Graph) Compile()
```

Pre-compiles all rules in the graph.

#### `(*Graph).Resolve`

```go
func (g *Graph) Resolve(in Input, validOutbounds map[string]struct{}) ([]string, error)
```

Traverses the DAG starting at `Entry` (up to depth 64) and returns the ordered list of outbound hops.

### `Router`

```go
type Router struct {
	// unexported fields
}
```

Evaluates `SubjectPolicy` authorization and `RuleSpec` routing.

#### `New`

```go
func New(subjects []SubjectPolicy, rules []RuleSpec, defaultOutbound string) *Router
```

Constructs a `Router` without a `geo.Matcher`.

#### `NewWithGeo`

```go
func NewWithGeo(subjects []SubjectPolicy, rules []RuleSpec, defaultOutbound string, geoMatcher geo.Matcher) *Router
```

Constructs a `Router` with a `geo.Matcher`.

#### `(*Router).SetGeoMatcher`

```go
func (r *Router) SetGeoMatcher(m geo.Matcher)
```

Attaches or replaces the `geo.Matcher` used by `r`.

#### `(*Router).NeedsDestIP`

```go
func (r *Router) NeedsDestIP() bool
```

Returns `true` if any rule in `r` requires destination IP resolution.

#### `(*Router).Authorize`

```go
func (r *Router) Authorize(in Input) error
```

Checks `in` against any matching `SubjectPolicy`, returning `ErrPolicyDenied` on violation.

#### `(*Router).Compile`

```go
func (r *Router) Compile()
```

Pre-compiles all rules in `r`.

#### `(*Router).Match`

```go
func (r *Router) Match(in Input, validOutbounds map[string]struct{}) string
```

Returns the selected outbound name for `in`, falling back to `defaultOutbound`.

#### `(*Router).MatchWithDetail`

```go
func (r *Router) MatchWithDetail(in Input, validOutbounds map[string]struct{}) (outbound string, ruleIdx int, source string)
```

Returns the matched outbound name, the 0-based rule index (`-1` if no rule matched), and the decision source (`"rule"`, `"subject_pool"`, or `"default"`).
