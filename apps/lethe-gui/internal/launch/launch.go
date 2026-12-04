// Package launch is lethe-gui's main without the graphics driver: it parses the flags and wires
// the UI, so the tests compile everything the binary runs except fyne's GL driver (cgo).
package launch

import (
	"context"
	"errors"
	"flag"
	"os"
	"os/user"
	"time"

	"fyne.io/fyne/v2"

	"lethe/apps/lethe-gui/internal/gui"
	"lethe/apps/lethe-gui/internal/sysd"
	"lethe/internal/buildinfo"
)

// Setup builds the UI on a: the flags, the daemon client (the portable socket, then the
// service's), the first-use home and the service start for this operator.
func Setup(a fyne.App, args []string) (*gui.UI, error) {
	fs := flag.NewFlagSet("lethe-gui", flag.ContinueOnError)
	sock := fs.String("socket", "", "daemon socket (default: the portable daemon's, then the service's)")
	lang := fs.String("lang", os.Getenv("LETHE_LANG"), "en-US (default) or pt-BR")
	if err := fs.Parse(args); err != nil {
		return nil, err
	}
	a.Settings().SetTheme(gui.Theme())
	a.SetIcon(gui.AppIcon())
	x11 := os.Getenv("XDG_SESSION_TYPE") == "x11" || (os.Getenv("WAYLAND_DISPLAY") == "" && os.Getenv("DISPLAY") != "")
	opt := gui.Options{Lang: *lang, X11: x11}
	opt.Home, _ = os.UserHomeDir()
	if me, err := user.Current(); err == nil {
		if _, err := sysd.Unit(me.Username); err == nil {
			name := me.Username
			opt.StartService = func(ctx context.Context) error { return authErr(sysd.Start(ctx, name)) }
			opt.RestartService = func(ctx context.Context) error { return authErr(sysd.Restart(ctx, name)) }
		}
	}
	opt.Cleanup = func(ctx context.Context) error { return authErr(sysd.Cleanup(ctx)) }
	opt.Build = buildinfo.Commit()
	tctx, tcancel := context.WithTimeout(context.Background(), 2*time.Second)
	opt.NoTray = !sysd.TrayHost(tctx)
	tcancel()
	u := gui.New(a, gui.Client{Socket: *sock, Others: gui.Sockets(os.Getuid())}, opt)
	u.Build()
	return u, nil
}

// authErr turns systemd's authorization errors into the panel's, which it words for the operator.
func authErr(err error) error {
	switch {
	case errors.Is(err, sysd.ErrAuthTimeout):
		return gui.ErrAuthTimeout
	case errors.Is(err, sysd.ErrAuthDenied):
		return gui.ErrAuthDenied
	}
	return err
}

// Main runs the GUI until the app quits.
func Main(a fyne.App, args []string) int {
	u, err := Setup(a, args)
	if err != nil {
		return 2
	}
	u.ShowPanel()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go u.Run(ctx)
	a.Run()
	return 0
}
