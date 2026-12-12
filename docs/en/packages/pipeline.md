# Package `pipeline`

`import "github.com/baibeicha/trectacore/pipeline"`

Package `pipeline` defines request metadata, caller identity (`Subject`), traffic telemetry events, thread-safe ring buffering, and live event broadcasting.

## Constants

```go
const (
	EventStateOpen   = "open"
	EventStateClosed = "closed"
)
```

- `EventStateOpen`: Indicates an active connection that just opened (before close stats arrive).
- `EventStateClosed`: Indicates a completed connection carrying final byte/duration totals.

## Types

### `Subject`

```go
type Subject struct {
	ID         string            `json:"id"`
	Profile    string            `json:"profile,omitempty"`
	Pool       string            `json:"pool,omitempty"`
	StickyKey  string            `json:"sticky_key,omitempty"`
	AuthMethod string            `json:"auth_method,omitempty"`
	Tags       map[string]string `json:"tags,omitempty"`
}
```

Represents an authenticated or tagged caller identity.

- `ID`: Primary caller identifier.
- `Profile`: Profile name associated with the caller.
- `Pool`: Target proxy pool name.
- `StickyKey`: Sticky session key for pool selection.
- `AuthMethod`: Authentication method used (e.g., `"username"`, `"username-tags"`).
- `Tags`: Arbitrary key-value tags extracted from credentials.

### `RequestMeta`

```go
type RequestMeta struct {
	ID          string    `json:"id"`
	Protocol    string    `json:"protocol"`
	Method      string    `json:"method,omitempty"`
	Host        string    `json:"host"`
	Port        uint16    `json:"port"`
	Path        string    `json:"path,omitempty"`
	Subject     Subject   `json:"subject"`
	ClientAddr  string    `json:"client_addr,omitempty"`
	ProcessPID  uint32    `json:"process_pid,omitempty"`
	ProcessName string    `json:"process_name,omitempty"`
	ProcessPath string    `json:"process_path,omitempty"`
	StartedAt   time.Time `json:"started_at"`
}
```

Describes the inbound request or connection entering `trectacore`.

### `TrafficEvent`

```go
type TrafficEvent struct {
	Request       RequestMeta   `json:"request"`
	Outbound      string        `json:"outbound"`
	TargetIP      string        `json:"target_ip,omitempty"`
	StatusCode    int           `json:"status_code,omitempty"`
	Duration      time.Duration `json:"duration"`
	BytesIn       int64         `json:"bytes_in"`
	BytesOut      int64         `json:"bytes_out"`
	Error         string        `json:"error,omitempty"`
	BlockedReason string        `json:"blocked_reason,omitempty"`
	State         string        `json:"state,omitempty"`
}
```

Captures the state or final outcome of a proxied request or connection.

### `RingBuffer`

```go
type RingBuffer struct {
	// unexported fields
}
```

Thread-safe in-memory ring buffer storing the most recent `TrafficEvent` entries with fixed capacity.

#### `NewRingBuffer`

```go
func NewRingBuffer(capacity int) *RingBuffer
```

Creates a `RingBuffer` holding up to `capacity` events. When `capacity <= 0`, events are discarded without allocating storage.

#### `(*RingBuffer).Push`

```go
func (rb *RingBuffer) Push(ev TrafficEvent)
```

Records a copy of `ev` into the ring buffer. If `ev.Request.ID` is non-empty and matches an existing entry, it updates that entry in place (e.g., transitioning `"open"` to `"closed"`); otherwise it appends or overwrites the oldest entry when full.

#### `(*RingBuffer).List`

```go
func (rb *RingBuffer) List(limit int) []TrafficEvent
```

Returns up to `limit` events in chronological order (oldest first). If `limit <= 0`, all stored events are returned.

#### `(*RingBuffer).Len`

```go
func (rb *RingBuffer) Len() int
```

Returns the number of events currently stored.

### `EventHub`

```go
type EventHub struct {
	// unexported fields
}
```

Broadcasts `TrafficEvent` values to live subscribers without blocking callers.

#### `NewEventHub`

```go
func NewEventHub() *EventHub
```

Initializes a broadcast hub for live `TrafficEvent` streams.

#### `(*EventHub).Subscribe`

```go
func (h *EventHub) Subscribe(ctx context.Context, bufSize int) <-chan TrafficEvent
```

Returns a buffered channel receiving future `TrafficEvent`s until `ctx` is canceled. Defaults `bufSize` to `64` if `bufSize <= 0`.

#### `(*EventHub).Publish`

```go
func (h *EventHub) Publish(ev TrafficEvent)
```

Sends `ev` to all active subscribers, dropping for slow consumers so data paths never stall.

#### `(*EventHub).Dropped`

```go
func (h *EventHub) Dropped() uint64
```

Returns the cumulative count of events dropped due to full subscriber channels.

#### `(*EventHub).Close`

```go
func (h *EventHub) Close()
```

Disconnects and closes all active subscriber channels.

## Functions

### `ParseUsernameRouting`

```go
func ParseUsernameRouting(raw string) Subject
```

Extracts structured routing directives from a proxy username string such as `"profile~work.pool~de.sticky~tab7"` while staying backwards-compatible with plain usernames like `"billing-service"`.
