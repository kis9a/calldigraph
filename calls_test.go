package main

import (
	"context"
	"io"
	"log/slog"
	"os"
	"strings"
	"testing"
)

func output(t *testing.T, conf config) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout := os.Stdout
	os.Stdout = w
	runErr := (&command{conf: conf, logger: slog.New(slog.NewTextHandler(io.Discard, nil))}).Run(context.Background())
	os.Stdout = stdout
	w.Close()
	out, _ := io.ReadAll(r)
	if runErr != nil {
		t.Fatal(runErr)
	}
	return strings.ReplaceAll(strings.ReplaceAll(string(out), "example.com/calls.", ""), `"`, "")
}

// SSA makes the functions of these calls itself and gives them no package.
func TestCalls_FollowsGenericAndPromoted(t *testing.T) {
	for symbol, want := range map[string]string{
		"Start": `(*Base).Run -> leaf
(*Svc).Run -> (*Base).Run
Start -> (*Base).Run
Start -> (*Svc).Run
`,
		"Use": `(*Box[int]).Put[int] -> stored
Each[int] -> Each[int]$1
Each[int]$1 -> stored
Use -> (*Box[int]).Put[int]
Use -> Each[int]
`,
		"Value": `(*Base).Run -> leaf
(*Base).Run$bound -> (*Base).Run
Value -> (*Base).Run$bound
`,
	} {
		conf := config{symbol: "example.com/calls." + symbol, root: "testdata/calls", outputType: "f"}
		for range 3 { // the order must not change between runs
			if got := output(t, conf); got != want {
				t.Fatalf("%s:\n got:\n%s\nwant:\n%s", symbol, got, want)
			}
		}
	}
}
