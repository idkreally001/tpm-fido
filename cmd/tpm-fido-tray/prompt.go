package main

import (
	"flag"
	"fmt"
	"html"
	"os"

	"github.com/gotk3/gotk3/gdk"
	"github.com/gotk3/gotk3/gtk"
)

func runPINPrompt(args []string) {
	fs := flag.NewFlagSet("prompt-pin", flag.ExitOnError)
	rpID := fs.String("rp", "", "relying party ID")
	pinLen := fs.Int("pin-len", 0, "auto-submit when PIN reaches this rune length")
	errMsg := fs.String("error", "", "error message to display")
	_ = fs.Parse(args)

	gtk.Init(nil)
	loadCSS()

	win, err := gtk.WindowNew(gtk.WINDOW_TOPLEVEL)
	if err != nil {
		os.Exit(2)
	}
	win.SetTitle("Windows Hello")
	win.SetResizable(false)
	win.SetPosition(gtk.WIN_POS_CENTER)
	win.SetKeepAbove(true)
	win.SetDefaultSize(340, -1)

	submitted := false
	win.Connect("destroy", func() {
		gtk.MainQuit()
	})

	box, _ := gtk.BoxNew(gtk.ORIENTATION_VERTICAL, 10)
	box.SetMarginTop(18)
	box.SetMarginBottom(18)
	box.SetMarginStart(22)
	box.SetMarginEnd(22)

	icon, _ := gtk.ImageNewFromIconName("dialog-password-symbolic", gtk.ICON_SIZE_DIALOG)
	box.PackStart(icon, false, false, 0)

	title, _ := gtk.LabelNew("")
	title.SetMarkup("<b>Verify your identity</b>")
	box.PackStart(title, false, false, 0)

	subText := "Enter your tpm-fido PIN"
	if *rpID != "" {
		subText = fmt.Sprintf("Sign in to <b>%s</b>", html.EscapeString(*rpID))
	}
	sub, _ := gtk.LabelNew("")
	sub.SetMarkup(subText)
	if sc, err := sub.GetStyleContext(); err == nil {
		sc.AddClass("dim-label")
	}
	box.PackStart(sub, false, false, 0)

	if *errMsg != "" {
		errLbl, _ := gtk.LabelNew(*errMsg)
		if sc, err := errLbl.GetStyleContext(); err == nil {
			sc.AddClass("badge-danger")
		}
		box.PackStart(errLbl, false, false, 0)
	}

	entry, _ := gtk.EntryNew()
	entry.SetVisibility(false)
	entry.SetAlignment(0.5)
	entry.SetPlaceholderText("PIN")

	submit := func() {
		if submitted {
			return
		}
		text, _ := entry.GetText()
		if text == "" {
			return
		}
		submitted = true
		fmt.Fprintln(os.Stdout, text)
		gtk.MainQuit()
	}

	entry.Connect("changed", func() {
		if *pinLen <= 0 || submitted {
			return
		}
		text, _ := entry.GetText()
		if len([]rune(text)) == *pinLen {
			submit()
		}
	})
	entry.Connect("activate", submit)
	box.PackStart(entry, false, false, 4)

	btnRow, _ := gtk.BoxNew(gtk.ORIENTATION_HORIZONTAL, 8)
	btnRow.SetHomogeneous(true)
	cancelBtn, _ := gtk.ButtonNewWithLabel("Cancel")
	cancelBtn.Connect("clicked", func() {
		gtk.MainQuit()
	})
	okBtn, _ := gtk.ButtonNewWithLabel("Continue")
	if sc, err := okBtn.GetStyleContext(); err == nil {
		sc.AddClass("suggested-action")
	}
	okBtn.Connect("clicked", submit)
	btnRow.PackStart(cancelBtn, true, true, 0)
	btnRow.PackStart(okBtn, true, true, 0)
	box.PackStart(btnRow, false, false, 4)

	win.Connect("key-press-event", func(_ *gtk.Window, ev *gdk.Event) bool {
		keyEv := gdk.EventKeyNewFromEvent(ev)
		if keyEv.KeyVal() == gdk.KEY_Escape {
			gtk.MainQuit()
			return true
		}
		return false
	})

	win.Add(box)
	win.ShowAll()
	entry.GrabFocus()
	win.Present()
	gtk.Main()

	if !submitted {
		os.Exit(1)
	}
}
