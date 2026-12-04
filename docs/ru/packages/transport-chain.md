# Пакет `transport/chain`

`import "github.com/baibeicha/trectacore/transport/chain"`

Пакет `chain` реализует составной `transport.Dialer`, последовательно туннелирующий соединения через упорядоченный список прокси-хопов.

## Типы

### `ConnDialer`

```go
type ConnDialer interface {
	DialOnConn(ctx context.Context, conn net.Conn, network, addr string) (net.Conn, error)
}
```

Обновляет или туннелирует существующее соединение `net.Conn` до целевого адреса.

### `Hop`

```go
type Hop struct {
	Addr       string
	Dialer     transport.Dialer
	ConnDialer ConnDialer
}
```

Представляет один прокси-хоп в цепочке `Chain`.

- `Addr`: Адрес данного хопа при подключении с предыдущего хопа (опционален для первого хопа).
- `Dialer`: Используется для первого хопа; также проверяется на реализацию `ConnDialer`, если `ConnDialer == nil`.
- `ConnDialer`: Используется для наложения данного хопа поверх существующего соединения.

### `Chain`

```go
type Chain struct {
	// unexported fields
}
```

Последовательно устанавливает соединение через цепочку хопов.

- `New(hops ...Hop) (*Chain, error)`: Проверяет `hops` и возвращает составной `Chain`.
- `(*Chain).DialContext(ctx context.Context, network, addr string) (net.Conn, error)`: Подключается к `addr` через все хопы последовательно.
- `(*Chain).DialOnConn(ctx context.Context, conn net.Conn, network, addr string) (net.Conn, error)`: Туннелирует `addr` поверх существующего `conn` через все хопы.
