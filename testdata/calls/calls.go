package calls

type Runner interface{ Run() }
type Base struct{}

func (b *Base) Run() { leaf() }
func leaf()          {}

type Svc struct{ *Base }

func Start(r Runner) { r.Run() }

type Box[T any] struct{ v T }

func (b *Box[T]) Put(v T) { b.v = v; stored() }
func stored()             {}
func Use()                { b := &Box[int]{}; b.Put(1); Each([]int{1}, func(int) { leaf() }) }
func Each[T any](x []T, f func(T)) {
	for _, v := range x {
		f(v)
	}
	done := func() { stored() }
	done()
}
func Value() { f := (&Base{}).Run; f() }
