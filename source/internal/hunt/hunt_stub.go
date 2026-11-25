//go:build !windows

package hunt

func Run(opts Options) (Result, error) {
	_ = opts
	return Result{Errors: []string{"windows only"}}, nil
}
