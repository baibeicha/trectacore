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
