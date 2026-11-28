// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

// Command rahyab is the Rahyab desktop app (Windows first; the same code is
// meant for Linux and macOS builds). Go side: the core, system proxy, TUN
// helper client and tray. UI: Svelte in WebView2 (frontend/).
package main

import (
	"embed"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"slices"

	"github.com/wailsapp/wails/v3/pkg/application"
	"github.com/wailsapp/wails/v3/pkg/events"

	"github.com/rahyab/rahyab-core/desktop/internal/autostart"
	"github.com/rahyab/rahyab-core/desktop/internal/helperctl"
	"github.com/rahyab/rahyab-core/desktop/internal/sysproxy"
)

//go:embed all:frontend/dist
var assets embed.FS

//go:embed icons/appicon.png
var appIcon []byte

//go:embed icons/tray-on.png
var trayOn []byte

//go:embed icons/tray-off.png
var trayOff []byte

//go:embed icons/tray-busy.png
var trayBusy []byte

func dataDir() string {
	if d := os.Getenv("RAHYAB_DATA_DIR"); d != "" {
		return d
	}
	base, err := os.UserConfigDir() // %APPDATA% on Windows
	if err != nil {
		base = "."
	}
	return filepath.Join(base, "Rahyab")
}

func webviewDir() string {
	base, err := os.UserCacheDir() // %LOCALAPPDATA%
	if err != nil {
		return ""
	}
	return filepath.Join(base, "Rahyab", "WebView2")
}

// tr returns the tray text in the UI language.
func tr(lang, fa, en string) string {
	if lang == "en" {
		return en
	}
	return fa
}

// cleanupArg is run by the uninstaller (as the user, after the app was
// closed): undo everything that outlives the process.
const cleanupArg = "--cleanup"

// quitArg asks a running instance to quit cleanly (the installer uses it
// before replacing files, so the system proxy is restored first).
const quitArg = "--quit"

const instanceID = "app.rahyab.desktop"

func cleanup() {
	if err := sysproxy.New(dataDir()).Restore(); err != nil {
		log.Printf("system proxy: %v", err)
	}
	if autostart.Enabled() {
		_ = autostart.Set(false)
	}
	// The privileged helper lives under %ProgramFiles%; removing it needs the
	// same single UAC prompt that installed it.
	if sid, err := helperctl.UserSID(); err == nil && helperctl.Installed(sid) {
		if err := helperctl.Uninstall(sid); err != nil {
			log.Printf("TUN helper: %v", err)
		}
	}
}

func main() {
	if slices.Contains(os.Args[1:], quitArg) && !slices.Contains(os.Args[1:], cleanupArg) {
		// Handled by the running instance (OnSecondInstanceLaunch). If none
		// runs, Wails would start a full app; avoid that.
		if !instanceRunning() {
			return
		}
	}
	if slices.Contains(os.Args[1:], cleanupArg) {
		cleanup()
		return
	}
	hidden := slices.Contains(os.Args[1:], autostart.Arg)

	backend, err := NewBackend(dataDir())
	if err != nil {
		log.Fatal(err)
	}
	dist, err := fs.Sub(assets, "frontend/dist")
	if err != nil {
		log.Fatal(err)
	}

	var window *application.WebviewWindow
	var quit func()
	showWindow := func() {
		if window == nil {
			return
		}
		if window.IsMinimised() {
			window.UnMinimise()
		}
		window.Show()
		window.Focus()
	}

	app := application.New(application.Options{
		Name:        "Rahyab",
		Description: "Rahyab — WARP with anti-censorship techniques",
		Icon:        appIcon,
		Services:    []application.Service{application.NewService(backend)},
		Assets:      application.AssetOptions{Handler: application.AssetFileServerFS(dist)},
		Windows: application.WindowsOptions{
			DisableQuitOnLastWindowClosed: true,
			WebviewUserDataPath:           webviewDir(),
		},
		Linux: application.LinuxOptions{
			DisableQuitOnLastWindowClosed: true,
			ProgramName:                   "rahyab", // matches rahyab.desktop (icon, window grouping)
		},
		Mac: application.MacOptions{
			ApplicationShouldTerminateAfterLastWindowClosed: false,
		},
		SingleInstance: &application.SingleInstanceOptions{
			UniqueID: instanceID,
			OnSecondInstanceLaunch: func(d application.SecondInstanceData) {
				if slices.Contains(d.Args, quitArg) {
					if quit != nil {
						quit()
					}
					return
				}
				showWindow()
			},
		},
		OnShutdown: backend.Shutdown,
	})
	quit = app.Quit
	backend.emit = func(name string, data any) { app.Event.Emit(name, data) }
	backend.openPath = func(p string) error { return app.Env.OpenFileManager(p, true) }

	window = app.Window.NewWithOptions(application.WebviewWindowOptions{
		Name:             "main",
		Title:            "Rahyab",
		Width:            980,
		Height:           680,
		MinWidth:         760,
		MinHeight:        560,
		URL:              "/",
		Hidden:           hidden,
		BackgroundType:   application.BackgroundTypeTranslucent,
		BackgroundColour: application.NewRGBA(0, 0, 0, 0),
		Windows: application.WindowsWindow{
			BackdropType: application.Mica,
			Theme:        application.SystemDefault,
		},
		DevToolsEnabled:            Version == "dev",
		DefaultContextMenuDisabled: Version != "dev",
	})
	// Closing the window keeps Rahyab running in the tray.
	window.RegisterHook(events.Common.WindowClosing, func(e *application.WindowEvent) {
		e.Cancel()
		window.Hide()
	})

	// macOS: clicking the Dock icon brings the hidden window back.
	app.Event.OnApplicationEvent(events.Mac.ApplicationShouldHandleReopen, func(*application.ApplicationEvent) {
		showWindow()
	})

	// ---- tray ----
	lang := backend.GetSettings().Lang
	tray := app.SystemTray.New()
	tray.SetIcon(trayOff)
	tray.SetTooltip("Rahyab")
	menu := application.NewMenu()
	showItem := menu.Add(tr(lang, "نمایش رهیاب", "Show Rahyab"))
	showItem.OnClick(func(*application.Context) { showWindow() })
	toggleItem := menu.Add(tr(lang, "اتصال", "Connect"))
	toggleItem.OnClick(func(*application.Context) { backend.Toggle() })
	menu.AddSeparator()
	quitItem := menu.Add(tr(lang, "خروج", "Quit"))
	quitItem.OnClick(func(*application.Context) { app.Quit() })
	tray.SetMenu(menu)
	tray.OnClick(showWindow)

	onStateChange = func(s State) {
		lang := backend.GetSettings().Lang
		switch s.State {
		case "connected":
			tray.SetIcon(trayOn)
			tray.SetTooltip(tr(lang, "رهیاب — متصل", "Rahyab — connected"))
			toggleItem.SetLabel(tr(lang, "قطع اتصال", "Disconnect"))
		case "stopped":
			tray.SetIcon(trayOff)
			tray.SetTooltip(tr(lang, "رهیاب — قطع", "Rahyab — disconnected"))
			toggleItem.SetLabel(tr(lang, "اتصال", "Connect"))
		default:
			tray.SetIcon(trayBusy)
			tray.SetTooltip(tr(lang, "رهیاب — در حال اتصال…", "Rahyab — connecting…"))
			toggleItem.SetLabel(tr(lang, "لغو", "Cancel"))
		}
		showItem.SetLabel(tr(lang, "نمایش رهیاب", "Show Rahyab"))
		quitItem.SetLabel(tr(lang, "خروج", "Quit"))
		menu.Update()
	}

	if backend.GetSettings().ConnectOnStart {
		go func() { _ = backend.Connect() }()
	}

	if err := app.Run(); err != nil {
		backend.Shutdown()
		log.Fatal(err)
	}
}
