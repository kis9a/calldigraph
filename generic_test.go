package main

import (
	"strings"
	"testing"
)

func genericOutput(t *testing.T, symbol, outputType string, excludes ...string) string {
	t.Helper()
	return strings.ReplaceAll(output(t, config{
		symbol: "example.com/generic." + symbol, root: "testdata/generic", outputType: outputType, excludes: excludes,
	}), "example.com/generic.", "")
}

// These crashed: a type that refers to itself, and a call of a type parameter.
func TestGeneric_DoesNotCrash(t *testing.T) {
	if got := genericOutput(t, "Recursive", "f"); !strings.Contains(got, "Recursive -> Keep[") {
		t.Errorf("Recursive:\n%s", got)
	}
	if got := genericOutput(t, "Recursive", "s"); !strings.Contains(got, "Recursive -> Tree\n") {
		t.Errorf("Recursive, types:\n%s", got)
	}
	genericOutput(t, "Outer", "f")
	if got := genericOutput(t, "Ranges", "s"); !strings.Contains(got, "Ranges -> Forest\n") || !strings.Contains(got, "Ranges -> Item\n") {
		t.Errorf("Ranges:\n%s", got)
	}
}

func TestGeneric_MethodPromotedFromAnotherModule(t *testing.T) {
	// A Service can hold another Service, so its Read may call itself.
	want := "(*Service).Read -> (*Service).Read\nRead -> (*Service).Read\n"
	if got := genericOutput(t, "Read", "f"); got != want {
		t.Errorf("got:\n%s\nwant:\n%s", got, want)
	}
}

func TestGeneric_ExcludeIgnoresTypeArguments(t *testing.T) {
	for _, pattern := range []string{
		"example.com/generic.Keep", "example.com/generic.Kee*", "example.com/generic.Keep[example.com/generic.Item]",
	} {
		if got := genericOutput(t, "Items", "f", pattern); strings.Contains(got, "Keep[example.com/generic.Item]") || strings.Contains(got, "Keep[Item]") {
			t.Errorf("-exclude %s:\n%s", pattern, got)
		}
	}
}

func TestGeneric_TypeEdgesAreSortedAndUnique(t *testing.T) {
	want := "Items -> Item\nItems -> Part\nKeep[*Part] -> Part\nKeep[Item] -> Item\nItem -> Part\nPart -> Leaf\n"
	for range 5 {
		if got := genericOutput(t, "Items", "s"); got != want {
			t.Fatalf("got:\n%s\nwant:\n%s", got, want)
		}
	}
	want = "Item -> Part\nPart -> Leaf\n"
	if got := genericOutput(t, "Item", "s"); got != want {
		t.Errorf("Item:\n%s", got)
	}
}

func TestGeneric_MethodExpression(t *testing.T) {
	if got := genericOutput(t, "Expr", "f"); !strings.Contains(got, "Expr -> (*Service).Read$thunk\n") {
		t.Errorf("Expr:\n%s", got)
	}
	if got := genericOutput(t, "Expr", "f", "(*example.com/generic.Service).Read"); got != "" {
		t.Errorf("Expr without Read:\n%s", got)
	}
}

func TestGeneric_EdgesOfOneSourceAreSortedAndUnique(t *testing.T) {
	if got, want := genericOutput(t, "Two", "s"), "Part -> Leaf\nTwo -> Leaf\nTwo -> Part\n"; got != want {
		t.Errorf("Two:\n%s\nwant:\n%s", got, want)
	}
	got := genericOutput(t, "Items", "f") // it calls Keep[Item] twice
	if n := strings.Count(got, "Items -> Keep[example.com/generic.Item]") + strings.Count(got, "Items -> Keep[Item]"); n != 1 {
		t.Errorf("%d lines for Items -> Keep[Item], want 1:\n%s", n, got)
	}
}
