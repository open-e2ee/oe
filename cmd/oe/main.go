package main

import (
	"context"
	"os"

	"github.com/open-e2ee/oe/internal/app"
	"github.com/open-e2ee/oe/internal/envvar"
)

var version = "0.0.0-development"

func main() {
	app.Version = version
	access := os.Getenv(envvar.AccessServiceToken)
	_ = os.Unsetenv(envvar.AccessServiceToken)
	os.Exit(app.Run(context.Background(), os.Args[1:], app.Dependencies{
		Getenv: func(name string) string {
			if name == envvar.AccessServiceToken {
				return access
			}
			return os.Getenv(name)
		},
	}))
}
