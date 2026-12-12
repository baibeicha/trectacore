# Пакет `pipeline`

`import "github.com/baibeicha/trectacore/pipeline"`

Пакет `pipeline` определяет метаданные запросов, идентификатор вызывающей стороны (`Subject`), события телеметрии трафика, потокобезопасный кольцевой буфер и брокер событий.

## Константы

```go
const (
	EventStateOpen   = "open"
	EventStateClosed = "closed"
)
```

- `EventStateOpen`: Активное соединение, которое только что открылось (до получения итоговой статистики закрытия).
- `EventStateClosed`: Завершённое соединение с итоговыми счётчиками байтов и длительностью.

## Типы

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

Представляет аутентифицированного или помеченного тегами клиента.

- `ID`: Основной идентификатор клиента.
- `Profile`: Имя профиля, связанного с клиентом.
- `Pool`: Имя целевого пула прокси.
- `StickyKey`: Ключ sticky-сессии для выбора узла в пуле.
- `AuthMethod`: Метод аутентификации (например, `"username"`, `"username-tags"`).
- `Tags`: Произвольные пары ключ-значение, извлечённые из учётных данных.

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

Описывает входящий запрос или соединение, поступающее в `trectacore`.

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

Фиксирует состояние или итоговый результат проксированного запроса или соединения.

### `RingBuffer`

```go
type RingBuffer struct {
	// unexported fields
}
```

Потокобезопасный кольцевой буфер в памяти фиксированной ёмкости для хранения последних `TrafficEvent`.

#### `NewRingBuffer`

```go
func NewRingBuffer(capacity int) *RingBuffer
```

Создаёт `RingBuffer` на `capacity` событий. При `capacity <= 0` события отбрасываются без выделения памяти.

#### `(*RingBuffer).Push`

```go
func (rb *RingBuffer) Push(ev TrafficEvent)
```

Сохраняет копию `ev` в буфер. Если `ev.Request.ID` не пуст и совпадает с существующей записью, обновляет её на месте (например, перевод `"open"` в `"closed"`); иначе добавляет или перезаписывает самую старую запись при заполнении.

#### `(*RingBuffer).List`

```go
func (rb *RingBuffer) List(limit int) []TrafficEvent
```

Возвращает до `limit` событий в хронологическом порядке (сначала старые). При `limit <= 0` возвращаются все сохранённые события.

#### `(*RingBuffer).Len`

```go
func (rb *RingBuffer) Len() int
```

Возвращает текущее количество событий в буфере.

### `EventHub`

```go
type EventHub struct {
	// unexported fields
}
```

Рассылает `TrafficEvent` активным подписчикам без блокировки вызывающего кода.

#### `NewEventHub`

```go
func NewEventHub() *EventHub
```

Инициализирует брокер для потоков `TrafficEvent`.

#### `(*EventHub).Subscribe`

```go
func (h *EventHub) Subscribe(ctx context.Context, bufSize int) <-chan TrafficEvent
```

Возвращает буферизованный канал, получающий будущие `TrafficEvent` до отмены `ctx`. При `bufSize <= 0` используется размер `64`.

#### `(*EventHub).Publish`

```go
func (h *EventHub) Publish(ev TrafficEvent)
```

Отправляет `ev` всем активным подписчикам, отбрасывая события для медленных получателей, чтобы не блокировать обработку трафика.

#### `(*EventHub).Dropped`

```go
func (h *EventHub) Dropped() uint64
```

Возвращает суммарное количество событий, отброшенных из-за переполнения каналов подписчиков.

#### `(*EventHub).Close`

```go
func (h *EventHub) Close()
```

Отключает и закрывает каналы всех активных подписчиков.

## Функции

### `ParseUsernameRouting`

```go
func ParseUsernameRouting(raw string) Subject
```

Извлекает структурированные директивы маршрутизации из имени пользователя прокси, например `"profile~work.pool~de.sticky~tab7"`, сохраняя обратную совместимость с обычными именами вроде `"billing-service"`.
