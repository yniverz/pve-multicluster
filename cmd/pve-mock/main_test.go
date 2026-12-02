package main

import (
	"strings"
	"testing"
)

func TestRunRejectsBadOptions(t *testing.T) {
	cases := map[string][]string{
		"unknown scenario": {"--scenario", "huge", "--listen", "127.0.0.1:0"},
		"unknown version":  {"--version", "7.4", "--listen", "127.0.0.1:0"},
		"missing schema":   {"--schema", "/nonexistent/schema.json", "--listen", "127.0.0.1:0"},
		"unknown flag":     {"--frobnicate"},
	}
	for name, args := range cases {
		t.Run(name, func(t *testing.T) {
			if err := run(args); err == nil {
				t.Fatalf("run(%s) succeeded", strings.Join(args, " "))
			}
		})
	}
}
