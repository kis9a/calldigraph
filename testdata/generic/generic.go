package generic

import "io"

// The types refer to themselves.
type List []List
type NF func() NF
type Tree[T any] map[string]Tree[T]

func Recursive(l List, f NF, t Tree[int]) { Keep(l); Keep(f); Keep(t) }
func Keep[T any](v T)                     {}

func Call[F ~func()](f F)  { f() }
func Outer[F ~func()](f F) { Call(f) }

// The method comes from another module, the type does not.
type Service struct{ io.Reader }

func Read(r io.Reader) { r.Read(nil) }

type Item struct{ Part Part }
type Part struct{ Leaf Leaf }
type Leaf struct{}

func Items() { Keep(Item{}); Keep(Item{}); Keep(&Part{}) }

type Forest[T any] []map[string]*Forest[T]

// SSA has a type of its own for the iterator of a range over a map or a string.
func Ranges(m map[string]Item, f Forest[Item]) {
	for k := range m {
		for range k {
			Keep(f)
		}
	}
}

func Expr(s *Service) { (*Service).Read(s, nil) }

type Two struct {
	Z Part
	A Leaf
}
