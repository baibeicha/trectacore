# Пакет `process`

`import "github.com/baibeicha/trectacore/process"`

Пакет `process` определяет метаданные процесса ОС (PID, имя исполняемого файла и полный путь), владеющего локальным сокетом, без использования CGO.

Поддержка платформ:
- **Linux**: Читает `/proc/net/{tcp,tcp6,udp,udp6}` и `/proc/<pid>/fd` / `/proc/<pid>/exe`.
- **Windows**: Использует `iphlpapi.dll` (`GetExtendedTcpTable`, `GetExtendedUdpTable`) и `kernel32.dll` (`CreateToolhelp32Snapshot`, `QueryFullProcessImageNameW`).
- **Другие ОС**: Заглушки, возвращающие `(Info{}, false)` и `(nil, nil)`.

## Типы

### `Info`

```go
type Info struct {
	PID  uint32
	Name string
	Path string
}
```

Описывает процесс ОС, владеющий сетевым сокетом.

## Функции

### `LookupByConn`

```go
func LookupByConn(localAddr, remoteAddr netip.AddrPort, network string) (Info, bool)
```

Определяет локальный процесс, владеющий сокетом с заданными `localAddr`, `remoteAddr` и `network` (`"tcp"`, `"tcp4"`, `"tcp6"`, `"udp"`, `"udp4"`, `"udp6"`). Преобразует IPv4-mapped IPv6-адреса и кэширует метаданные PID на 5 секунд.

### `ListRunning`

```go
func ListRunning() ([]Info, error)
```

Возвращает дедуплицированный, отсортированный без учёта регистра список запущенных процессов ОС.
