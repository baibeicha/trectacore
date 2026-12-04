# Package `process`

`import "github.com/baibeicha/trectacore/process"`

Package `process` resolves local socket endpoints to owning OS process metadata (PID, executable name, and full path) without CGO.

Platform support:
- **Linux**: Reads `/proc/net/{tcp,tcp6,udp,udp6}` and `/proc/<pid>/fd` / `/proc/<pid>/exe`.
- **Windows**: Uses `iphlpapi.dll` (`GetExtendedTcpTable`, `GetExtendedUdpTable`) and `kernel32.dll` (`CreateToolhelp32Snapshot`, `QueryFullProcessImageNameW`).
- **Other OS**: Stub implementations returning `(Info{}, false)` and `(nil, nil)`.

## Types

### `Info`

```go
type Info struct {
	PID  uint32
	Name string
	Path string
}
```

Describes the OS process owning a network socket.

## Functions

### `LookupByConn`

```go
func LookupByConn(localAddr, remoteAddr netip.AddrPort, network string) (Info, bool)
```

Resolves the local process owning the socket identified by `localAddr`, `remoteAddr`, and `network` (`"tcp"`, `"tcp4"`, `"tcp6"`, `"udp"`, `"udp4"`, `"udp6"`). Unmaps IPv4-mapped IPv6 addresses and caches PID-to-process metadata for 5 seconds.

### `ListRunning`

```go
func ListRunning() ([]Info, error)
```

Returns a deduplicated, case-insensitively sorted list of currently running OS processes.
