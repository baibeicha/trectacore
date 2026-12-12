# Пакет `ssrf`

`import "github.com/baibeicha/trectacore/ssrf"`

Пакет `ssrf` применяет политики фильтрации IP-адресов после DNS-резолвинга для предотвращения атак SSRF (Server-Side Request Forgery) и DNS-rebinding против локальных и частных сетей.

## Переменные

### `ErrBlocked`

```go
var ErrBlocked = errors.New("ssrf: target address blocked by policy")
```

Возвращается, когда целевой IP-адрес сокета нарушает активную политику SSRF.

## Типы

### `Policy`

```go
type Policy struct {
	DenyPrivateNetworks bool
	AllowCIDRs          []string
	DenyCIDRs           []string
	DenyPorts           []uint16
}
```

Определяет разрешённые и заблокированные диапазоны IP-адресов и портов назначения.

- `DenyPrivateNetworks` (`bool`): Блокирует loopback, частные адреса, link-local unicast/multicast, multicast, interface-local multicast, unspecified, CGNAT (`100.64.0.0/10`), зарезервированные IPv4 (`240.0.0.0/4`), IPv4 «this network» (`0.0.0.0/8`) и IPv6 unique local (`fc00::/7`).
- `AllowCIDRs` (`[]string`): Префиксы CIDR, явно разрешённые даже при включённом `DenyPrivateNetworks`.
- `DenyCIDRs` (`[]string`): Префиксы CIDR, явно заблокированные. Проверяются до `AllowCIDRs`.
- `DenyPorts` (`[]uint16`): TCP/UDP-порты назначения, явно заблокированные политикой (например, SMTP или порты амплификации).

### `Guard`

```go
type Guard struct {
	// unexported fields
}
```

Проверяет разрешённые IP-адреса до и во время установки сокетного соединения.

#### `NewGuard`

```go
func NewGuard(p Policy) (*Guard, error)
```

Компилирует `Policy` в неизменяемый `Guard`. Возвращает ошибку, если какой-либо CIDR в `AllowCIDRs` или `DenyCIDRs` не удаётся разобрать.

#### `(*Guard).HasDeniedPort`

```go
func (g *Guard) HasDeniedPort(port uint16) bool
```

Возвращает `true`, если `port` явно заблокирован в `DenyPorts`.

#### `(*Guard).CheckAddrPort`

```go
func (g *Guard) CheckAddrPort(ap netip.AddrPort) error
```

Проверяет `ap` по списку запрещённых портов (`HasDeniedPort`) и правилам IP-адресов (`CheckAddr`).

#### `(*Guard).CheckAddr`

```go
func (g *Guard) CheckAddr(addr netip.Addr) error
```

Проверяет `addr` по явным правилам запрета/разрешения и правилам частных сетей. Возвращает `nil`, если `g == nil`. Преобразует IPv4-mapped IPv6-адреса (например, `::ffff:127.0.0.1`) к IPv4 перед проверкой.

Порядок проверки:
1. Если `!addr.IsValid()`, возвращает `ErrBlocked`.
2. Если `addr` попадает в `DenyCIDRs`, возвращает `ErrBlocked`.
3. Если `addr` попадает в `AllowCIDRs`, возвращает `nil`.
4. Если `DenyPrivateNetworks` включён и `addr` не является публичным, возвращает `ErrBlocked`.

#### `(*Guard).DialerControl`

```go
func (g *Guard) DialerControl() func(network, address string, c syscall.RawConn) error
```

Возвращает хук `net.Dialer.Control`, который проверяет разрешённый адрес сокета непосредственно перед `connect(2)` через `CheckAddrPort`, предотвращая DNS-rebinding. Возвращает `nil`, если `g == nil`.

#### `(*Guard).PacketControl`

```go
func (g *Guard) PacketControl() func(network, address string, c syscall.RawConn) error
```

Возвращает сокет-хук `Control`, проверяющий адреса UDP-сокетов по политике SSRF через `CheckAddrPort`. Возвращает `nil`, если `g == nil`.

## Пример использования

```go
guard, err := ssrf.NewGuard(ssrf.Policy{
	DenyPrivateNetworks: true,
	AllowCIDRs:          []string{"10.0.0.0/8"},
	DenyCIDRs:           []string{"10.0.0.1/32"},
})
if err != nil {
	log.Fatal(err)
}

dialer := &net.Dialer{
	Control: guard.DialerControl(),
}
```
