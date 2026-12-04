package pipeline

import (
	"context"
	"testing"
	"time"
)

func TestParseUsernameRouting(t *testing.T) {
	plain := ParseUsernameRouting("billing-service")
	if plain.ID != "billing-service" || plain.Profile != "billing-service" || plain.AuthMethod != "username" {
		t.Fatalf("unexpected plain parse: %+v", plain)
	}

	tagged := ParseUsernameRouting("profile~work.pool~de.sticky~tab7.env~prod")
	if tagged.ID != "work" || tagged.Profile != "work" || tagged.Pool != "de" || tagged.StickyKey != "tab7" {
		t.Fatalf("unexpected tagged parse: %+v", tagged)
	}
	if tagged.Tags["env"] != "prod" {
		t.Fatalf("expected custom tag env=prod, got %v", tagged.Tags)
	}
}

func TestRingBufferWrapAndLimit(t *testing.T) {
	rb := NewRingBuffer(3)
	for i := range 5 {
		rb.Push(TrafficEvent{
			Request: RequestMeta{Host: string(rune('a' + i))},
		})
	}
	if rb.Len() != 3 {
		t.Fatalf("expected len 3, got %d", rb.Len())
	}

	all := rb.List(0)
	if len(all) != 3 || all[0].Request.Host != "c" || all[1].Request.Host != "d" || all[2].Request.Host != "e" {
		t.Fatalf("unexpected ring contents: %+v", all)
	}

	lastTwo := rb.List(2)
	if len(lastTwo) != 2 || lastTwo[0].Request.Host != "d" || lastTwo[1].Request.Host != "e" {
		t.Fatalf("unexpected limited ring contents: %+v", lastTwo)
	}

	// Verify Push updates matching non-empty Request.ID in place without duplicating rows.
	rbUpd := NewRingBuffer(4)
	rbUpd.Push(TrafficEvent{
		Request:  RequestMeta{ID: "req-1", Host: "example.com"},
		Outbound: "Proxy",
		State:    EventStateOpen,
	})
	rbUpd.Push(TrafficEvent{
		Request:  RequestMeta{ID: "req-2", Host: "other.com"},
		Outbound: "direct",
		State:    EventStateOpen,
	})
	rbUpd.Push(TrafficEvent{
		Request:  RequestMeta{ID: "req-1", Host: "example.com"},
		Outbound: "Proxy",
		BytesIn:  512,
		BytesOut: 128,
		State:    EventStateClosed,
	})
	if rbUpd.Len() != 2 {
		t.Fatalf("expected ring len 2 after in-place ID update, got %d", rbUpd.Len())
	}
	items := rbUpd.List(0)
	if items[0].Request.ID != "req-1" || items[0].State != EventStateClosed || items[0].BytesIn != 512 {
		t.Fatalf("expected req-1 updated in place, got %+v", items)
	}
}

func TestEventHubSubscribeAndCancel(t *testing.T) {
	hub := NewEventHub()
	defer hub.Close()

	ctx, cancel := context.WithCancel(context.Background())
	ch := hub.Subscribe(ctx, 4)

	hub.Publish(TrafficEvent{Outbound: "direct", StatusCode: 200})

	select {
	case ev := <-ch:
		if ev.Outbound != "direct" || ev.StatusCode != 200 {
			t.Fatalf("unexpected event: %+v", ev)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for event")
	}

	cancel()
	select {
	case _, ok := <-ch:
		if ok {
			t.Fatal("expected channel to close after context cancel")
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for subscriber close")
	}
}
