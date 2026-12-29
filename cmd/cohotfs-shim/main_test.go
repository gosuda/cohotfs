package main

import (
	"testing"
)

func TestRunDispatchErrorsAndNoOps(t *testing.T) {
	if err := run(nil); err == nil {
		t.Fatalf("expected error for empty args")
	}
	if err := run([]string{"unknown"}); err == nil {
		t.Fatalf("expected error for unknown subcommand")
	}
	if err := run([]string{"init", "extra"}); err == nil {
		t.Fatalf("expected error for init with extra args")
	}
	if err := run([]string{"credential-helper"}); err == nil {
		t.Fatalf("expected error for credential-helper missing op")
	}
	if err := run([]string{"credential-helper", "store"}); err != nil {
		t.Fatalf("credential-helper store failed: %v", err)
	}
	if err := run([]string{"credential-helper", "erase"}); err != nil {
		t.Fatalf("credential-helper erase failed: %v", err)
	}
	if err := run([]string{"-Y", "disallowed"}); err == nil {
		t.Fatalf("expected error for disallowed -Y action")
	}
}
