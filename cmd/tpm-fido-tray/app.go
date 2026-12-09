package main

import (
	"encoding/json"
	"fmt"
	"html"
	"strings"

	"github.com/getlantern/systray"
	"github.com/gotk3/gotk3/gtk"
)

// credentialInfo mirrors the daemon's ctlapi.CredentialInfo JSON shape.
type credentialInfo struct {
	CredentialID    string `json:"credential_id"`
	RPID            string `json:"rp_id"`
	UserName        string `json:"user_name"`
	UserDisplayName string `json:"user_display_name,omitempty"`
	CredProtect     int    `json:"cred_protect,omitempty"`
	SignCount       uint32 `json:"sign_count"`
}

type daemonStatus struct {
	Backend         string `json:"backend"`
	UVMethod        string `json:"uv_method"`
	InternalUV      bool   `json:"internal_uv"`
	PINSet          bool   `json:"pin_set"`
	PINRetriesLeft  int    `json:"pin_retries_left"`
	CredentialCount int    `json:"credential_count"`
}

type app struct {
	win        *gtk.Window
	headerBar  *gtk.HeaderBar
	root       *gtk.Box
	trayStatus *systray.MenuItem

	statusLabel  *gtk.Label
	statusBadge  *gtk.Label
	uvSubLabel   *gtk.Label
	pinButton    *gtk.Button
	unlockButton *gtk.Button
	helloSwitch  *gtk.Switch
	searchEntry  *gtk.SearchEntry
	rpList       *gtk.ListBox
	credList     *gtk.ListBox
	deleteBtn    *gtk.Button
	resetBtn     *gtk.Button

	rpIDs            []string
	filteredRPs      []string
	selectedRPID     string
	creds            []credentialInfo
	selectedCred     string // base64 credential_id
	selectedCredInfo *credentialInfo
	lastStatus       daemonStatus
	hasLastStatus    bool

	// suppressHelloSignal is set while programmatically syncing helloSwitch
	// so refresh-driven SetActive doesn't re-fire onHelloSwitchToggled and
	// bounce a redundant write back to the daemon.
	suppressHelloSignal bool
}

func newApp(win *gtk.Window, trayStatus *systray.MenuItem) *app {
	a := &app{
		win:        win,
		trayStatus: trayStatus,
	}

	hb, _ := gtk.HeaderBarNew()
	hb.SetShowCloseButton(true)
	hb.SetTitle("tpm-fido")
	hb.SetSubtitle("Connecting...")
	refreshBtn, _ := gtk.ButtonNewFromIconName("view-refresh-symbolic", gtk.ICON_SIZE_BUTTON)
	refreshBtn.SetTooltipText("Refresh status and passkeys")
	refreshBtn.Connect("clicked", func() { a.refresh() })
	hb.PackStart(refreshBtn)
	a.headerBar = hb

	root, _ := gtk.BoxNew(gtk.ORIENTATION_VERTICAL, 12)
	root.SetMarginTop(14)
	root.SetMarginBottom(14)
	root.SetMarginStart(14)
	root.SetMarginEnd(14)
	a.root = root

	// Top status card.
	card, _ := gtk.BoxNew(gtk.ORIENTATION_VERTICAL, 10)
	if sc, err := card.GetStyleContext(); err == nil {
		sc.AddClass("card")
	}

	// PIN status row.
	pinRow, _ := gtk.BoxNew(gtk.ORIENTATION_HORIZONTAL, 8)
	a.statusLabel, _ = gtk.LabelNew("PIN status: checking...")
	a.statusLabel.SetHAlign(gtk.ALIGN_START)
	a.statusBadge, _ = gtk.LabelNew("...")
	a.statusBadge.SetVAlign(gtk.ALIGN_CENTER)

	// Unlock button: only shown when the PIN is locked out (retries==0).
	a.unlockButton, _ = gtk.ButtonNewWithLabel("Unlock")
	a.unlockButton.SetTooltipText("Clear the failed-attempt lockout without changing your PIN or credentials")
	a.unlockButton.SetNoShowAll(true)
	a.unlockButton.Connect("clicked", a.onUnlockClicked)

	a.pinButton, _ = gtk.ButtonNewWithLabel("Set PIN")
	a.pinButton.Connect("clicked", a.onPINButtonClicked)

	pinRow.PackStart(a.statusLabel, true, true, 0)
	pinRow.PackStart(a.statusBadge, false, false, 0)
	pinRow.PackStart(a.unlockButton, false, false, 0)
	pinRow.PackStart(a.pinButton, false, false, 0)
	card.PackStart(pinRow, false, false, 0)

	cardSep, _ := gtk.SeparatorNew(gtk.ORIENTATION_HORIZONTAL)
	card.PackStart(cardSep, false, false, 0)

	// Windows Hello mode row.
	helloRow, _ := gtk.BoxNew(gtk.ORIENTATION_HORIZONTAL, 8)
	helloTextBox, _ := gtk.BoxNew(gtk.ORIENTATION_VERTICAL, 2)
	helloLabel, _ := gtk.LabelNew("Windows Hello mode")
	helloLabel.SetHAlign(gtk.ALIGN_START)
	helloLabel.SetTooltipText("When on, tpm-fido verifies you in its own system dialog instead of the browser's PIN box")
	a.uvSubLabel, _ = gtk.LabelNew("System prompt")
	a.uvSubLabel.SetHAlign(gtk.ALIGN_START)
	if sc, err := a.uvSubLabel.GetStyleContext(); err == nil {
		sc.AddClass("dim-label")
	}
	helloTextBox.PackStart(helloLabel, false, false, 0)
	helloTextBox.PackStart(a.uvSubLabel, false, false, 0)

	a.helloSwitch, _ = gtk.SwitchNew()
	a.helloSwitch.SetHAlign(gtk.ALIGN_END)
	a.helloSwitch.SetVAlign(gtk.ALIGN_CENTER)
	a.helloSwitch.Connect("state-set", a.onHelloSwitchToggled)
	helloRow.PackStart(helloTextBox, true, true, 0)
	helloRow.PackStart(a.helloSwitch, false, false, 0)
	card.PackStart(helloRow, false, false, 0)

	root.PackStart(card, false, false, 0)

	// Main content: Sites (with search) on the left, Credentials on the right.
	content, _ := gtk.BoxNew(gtk.ORIENTATION_HORIZONTAL, 12)
	root.PackStart(content, true, true, 0)

	rpBox, _ := gtk.BoxNew(gtk.ORIENTATION_VERTICAL, 6)
	rpLabel, _ := gtk.LabelNew("Sites")
	rpLabel.SetHAlign(gtk.ALIGN_START)
	if sc, err := rpLabel.GetStyleContext(); err == nil {
		sc.AddClass("section-title")
	}
	rpBox.PackStart(rpLabel, false, false, 0)

	a.searchEntry, _ = gtk.SearchEntryNew()
	a.searchEntry.SetPlaceholderText("Filter sites...")
	a.searchEntry.Connect("search-changed", func() { a.renderRPList() })
	rpBox.PackStart(a.searchEntry, false, false, 0)

	rpScroll, _ := gtk.ScrolledWindowNew(nil, nil)
	rpScroll.SetSizeRequest(210, -1)
	rpScroll.SetShadowType(gtk.SHADOW_IN)
	a.rpList, _ = gtk.ListBoxNew()
	a.rpList.Connect("row-selected", a.onRPSelected)
	rpPlaceholder, _ := gtk.LabelNew("No passkeys stored")
	if sc, err := rpPlaceholder.GetStyleContext(); err == nil {
		sc.AddClass("dim-label")
	}
	rpPlaceholder.Show()
	a.rpList.SetPlaceholder(rpPlaceholder)
	rpScroll.Add(a.rpList)
	rpBox.PackStart(rpScroll, true, true, 0)
	content.PackStart(rpBox, false, false, 0)

	credBox, _ := gtk.BoxNew(gtk.ORIENTATION_VERTICAL, 6)
	credLabel, _ := gtk.LabelNew("Credentials")
	credLabel.SetHAlign(gtk.ALIGN_START)
	if sc, err := credLabel.GetStyleContext(); err == nil {
		sc.AddClass("section-title")
	}
	credBox.PackStart(credLabel, false, false, 0)

	credScroll, _ := gtk.ScrolledWindowNew(nil, nil)
	credScroll.SetShadowType(gtk.SHADOW_IN)
	a.credList, _ = gtk.ListBoxNew()
	a.credList.Connect("row-selected", a.onCredSelected)
	credPlaceholder, _ := gtk.LabelNew("Select a site to view passkeys")
	if sc, err := credPlaceholder.GetStyleContext(); err == nil {
		sc.AddClass("dim-label")
	}
	credPlaceholder.Show()
	a.credList.SetPlaceholder(credPlaceholder)
	credScroll.Add(a.credList)
	credBox.PackStart(credScroll, true, true, 0)
	content.PackStart(credBox, true, true, 0)

	// Bottom action row.
	actionRow, _ := gtk.BoxNew(gtk.ORIENTATION_HORIZONTAL, 8)
	a.resetBtn, _ = gtk.ButtonNewWithLabel("Factory Reset")
	a.resetBtn.SetTooltipText("Wipe PIN and cryptographically invalidate all credentials")
	if sc, err := a.resetBtn.GetStyleContext(); err == nil {
		sc.AddClass("destructive-action")
	}
	a.resetBtn.Connect("clicked", a.onFactoryResetClicked)

	a.deleteBtn, _ = gtk.ButtonNewWithLabel("Delete Credential")
	a.deleteBtn.SetSensitive(false)
	if sc, err := a.deleteBtn.GetStyleContext(); err == nil {
		sc.AddClass("destructive-action")
	}
	a.deleteBtn.Connect("clicked", a.onDeleteClicked)

	actionRow.PackStart(a.resetBtn, false, false, 0)
	actionRow.PackEnd(a.deleteBtn, false, false, 0)
	root.PackStart(actionRow, false, false, 0)

	return a
}

func (a *app) refresh() error {
	if err := a.refreshStatusOnly(); err != nil {
		return err
	}
	return a.refreshRPs()
}

func (a *app) pollRefresh() {
	prev := a.lastStatus
	hadPrev := a.hasLastStatus
	if err := a.refreshStatusOnly(); err != nil {
		return
	}
	if !hadPrev || a.lastStatus != prev {
		_ = a.refreshRPs()
	}
}

func (a *app) refreshStatusOnly() error {
	resp, err := call(methodStatus, nil)
	if err != nil {
		a.statusLabel.SetText("PIN status: unavailable")
		a.setBadge("Offline", "badge-danger")
		a.headerBar.SetSubtitle("Daemon unavailable")
		if a.trayStatus != nil {
			a.trayStatus.SetTitle("Status: daemon unavailable")
		}
		return err
	}
	var st daemonStatus
	if err := json.Unmarshal(resp.Result, &st); err != nil {
		return err
	}
	a.lastStatus = st
	a.hasLastStatus = true

	locked := st.PINSet && st.PINRetriesLeft <= 0
	pinStateShort := "Not set"
	if st.PINSet {
		if locked {
			a.statusLabel.SetText("PIN is LOCKED (too many wrong attempts)")
			a.setBadge("Locked", "badge-danger")
			pinStateShort = "Locked"
		} else {
			a.statusLabel.SetText(fmt.Sprintf("PIN is set (%d retries left)", st.PINRetriesLeft))
			a.setBadge("Set", "badge-ok")
			pinStateShort = "Set"
		}
		a.pinButton.SetLabel("Change PIN")
	} else {
		a.statusLabel.SetText("No PIN set")
		a.setBadge("Not set", "badge-warn")
		a.pinButton.SetLabel("Set PIN")
	}
	a.unlockButton.SetVisible(locked)

	a.suppressHelloSignal = true
	a.helloSwitch.SetActive(st.InternalUV)
	a.suppressHelloSignal = false

	uvName := st.UVMethod
	if uvName == "" {
		uvName = "pin"
	}
	a.uvSubLabel.SetText(fmt.Sprintf("System prompt via %s", uvName))

	backendLabel := strings.ToUpper(st.Backend)
	if backendLabel == "" {
		backendLabel = "TPM"
	}
	a.headerBar.SetSubtitle(fmt.Sprintf("%s  •  %d passkeys", backendLabel, st.CredentialCount))

	if a.trayStatus != nil {
		helloState := "Off"
		if st.InternalUV {
			helloState = "On"
		}
		a.trayStatus.SetTitle(fmt.Sprintf("PIN: %s • Hello: %s • %d passkeys", pinStateShort, helloState, st.CredentialCount))
	}
	return nil
}

func (a *app) setBadge(text, className string) {
	a.statusBadge.SetText(text)
	if sc, err := a.statusBadge.GetStyleContext(); err == nil {
		sc.RemoveClass("badge-ok")
		sc.RemoveClass("badge-warn")
		sc.RemoveClass("badge-danger")
		sc.AddClass(className)
	}
}

func (a *app) refreshRPs() error {
	resp, err := call(methodListRPs, nil)
	if err != nil {
		return err
	}
	var rpIDs []string
	if err := json.Unmarshal(resp.Result, &rpIDs); err != nil {
		return err
	}
	a.rpIDs = rpIDs
	a.renderRPList()
	return nil
}

func (a *app) renderRPList() {
	prevSelected := a.selectedRPID
	query := ""
	if a.searchEntry != nil {
		q, _ := a.searchEntry.GetText()
		query = strings.ToLower(strings.TrimSpace(q))
	}

	a.filteredRPs = a.filteredRPs[:0]
	for _, rpID := range a.rpIDs {
		if query == "" || strings.Contains(strings.ToLower(rpID), query) {
			a.filteredRPs = append(a.filteredRPs, rpID)
		}
	}

	clearListBox(a.rpList)
	reselectIdx := -1
	for i, rpID := range a.filteredRPs {
		if rpID == prevSelected {
			reselectIdx = i
		}
		row, _ := gtk.LabelNew(rpID)
		row.SetHAlign(gtk.ALIGN_START)
		row.SetMarginStart(6)
		row.SetMarginEnd(6)
		a.rpList.Add(row)
	}
	a.rpList.ShowAll()

	if reselectIdx >= 0 {
		if row := a.rpList.GetRowAtIndex(reselectIdx); row != nil {
			a.rpList.SelectRow(row)
			return
		}
	}

	clearListBox(a.credList)
	a.creds = nil
	a.selectedRPID = ""
	a.selectedCred = ""
	a.selectedCredInfo = nil
	a.deleteBtn.SetSensitive(false)
}

func (a *app) onRPSelected() {
	row := a.rpList.GetSelectedRow()
	if row == nil {
		return
	}
	idx := row.GetIndex()
	if idx < 0 || idx >= len(a.filteredRPs) {
		return
	}
	a.selectedRPID = a.filteredRPs[idx]
	a.refreshCreds()
}

func (a *app) refreshCreds() {
	if a.selectedRPID == "" {
		return
	}

	resp, err := call(methodListCreds, map[string]string{"rp_id": a.selectedRPID})
	if err != nil {
		a.showError(fmt.Sprintf("List credentials failed: %s", err))
		return
	}
	var creds []credentialInfo
	if err := json.Unmarshal(resp.Result, &creds); err != nil {
		a.showError(fmt.Sprintf("Parse credentials failed: %s", err))
		return
	}
	a.creds = creds

	clearListBox(a.credList)
	for _, c := range creds {
		primary := c.UserDisplayName
		if primary == "" {
			primary = c.UserName
		}
		if primary == "" {
			primary = "(no username)"
		}

		var subParts []string
		if c.UserName != "" && c.UserName != primary {
			subParts = append(subParts, c.UserName)
		}
		subParts = append(subParts, fmt.Sprintf("used %d times", c.SignCount))
		switch c.CredProtect {
		case 2:
			subParts = append(subParts, "UV for passkey")
		case 3:
			subParts = append(subParts, "UV required")
		}

		rowBox, _ := gtk.BoxNew(gtk.ORIENTATION_VERTICAL, 2)
		if sc, err := rowBox.GetStyleContext(); err == nil {
			sc.AddClass("cred-row")
		}
		titleLbl, _ := gtk.LabelNew("")
		titleLbl.SetMarkup(fmt.Sprintf("<b>%s</b>", html.EscapeString(primary)))
		titleLbl.SetHAlign(gtk.ALIGN_START)

		subLbl, _ := gtk.LabelNew(strings.Join(subParts, "  •  "))
		subLbl.SetHAlign(gtk.ALIGN_START)
		if sc, err := subLbl.GetStyleContext(); err == nil {
			sc.AddClass("dim-label")
		}

		rowBox.PackStart(titleLbl, false, false, 0)
		rowBox.PackStart(subLbl, false, false, 0)
		a.credList.Add(rowBox)
	}
	a.credList.ShowAll()
	a.selectedCred = ""
	a.selectedCredInfo = nil
	a.deleteBtn.SetSensitive(false)
}

func (a *app) onCredSelected() {
	row := a.credList.GetSelectedRow()
	if row == nil {
		a.deleteBtn.SetSensitive(false)
		return
	}
	idx := row.GetIndex()
	if idx < 0 || idx >= len(a.creds) {
		return
	}
	c := a.creds[idx]
	a.selectedCred = c.CredentialID
	a.selectedCredInfo = &c
	a.deleteBtn.SetSensitive(true)
}

func (a *app) onDeleteClicked() {
	if a.selectedRPID == "" || a.selectedCred == "" {
		return
	}

	who := a.selectedRPID
	if a.selectedCredInfo != nil {
		name := a.selectedCredInfo.UserDisplayName
		if name == "" {
			name = a.selectedCredInfo.UserName
		}
		if name != "" {
			who = fmt.Sprintf("%s on %s", name, a.selectedRPID)
		}
	}

	confirm := gtk.MessageDialogNew(a.win, gtk.DIALOG_MODAL, gtk.MESSAGE_QUESTION, gtk.BUTTONS_YES_NO,
		"Delete passkey for %s?\n\nThis cannot be undone from this side; the site will still show it as registered until you remove it there too.", who)
	resp := confirm.Run()
	confirm.Destroy()
	if resp != gtk.RESPONSE_YES {
		return
	}

	_, err := call(methodDeleteCred, map[string]string{
		"rp_id":         a.selectedRPID,
		"credential_id": a.selectedCred,
	})
	if err != nil {
		a.showError(fmt.Sprintf("Delete failed: %s", err))
		return
	}

	a.refresh()
}

func (a *app) onFactoryResetClicked() {
	confirm := gtk.MessageDialogNew(a.win, gtk.DIALOG_MODAL, gtk.MESSAGE_WARNING, gtk.BUTTONS_YES_NO,
		"Factory Reset tpm-fido?\n\nThis will permanently wipe your PIN, delete all resident passkeys, and rotate the TPM epoch so all existing keys stop working.")
	resp := confirm.Run()
	confirm.Destroy()
	if resp != gtk.RESPONSE_YES {
		return
	}

	if _, err := call(methodFactoryReset, nil); err != nil {
		a.showError(fmt.Sprintf("Factory reset failed: %s", err))
		return
	}
	a.refresh()
}

func (a *app) onHelloSwitchToggled(_ *gtk.Switch, state bool) bool {
	if a.suppressHelloSignal {
		return false
	}
	if _, err := setInternalUV(state); err != nil {
		a.showError(fmt.Sprintf("Could not change Windows Hello mode: %s", err))
	}
	a.refreshStatusOnly()
	return false
}

func (a *app) onUnlockClicked() {
	confirm := gtk.MessageDialogNew(a.win, gtk.DIALOG_MODAL, gtk.MESSAGE_QUESTION, gtk.BUTTONS_YES_NO,
		"Clear the PIN lockout?\n\nThis resets the failed-attempt counter so you can use your PIN again. Your PIN and credentials are kept unchanged. Only do this if you're sure the earlier failed attempts were your own.")
	resp := confirm.Run()
	confirm.Destroy()
	if resp != gtk.RESPONSE_YES {
		return
	}

	if _, err := call(methodResetPINRetries, nil); err != nil {
		a.showError(fmt.Sprintf("Unlock failed: %s", err))
		return
	}
	a.refreshStatusOnly()
}

func (a *app) onPINButtonClicked() {
	resp, err := call(methodPINStatus, nil)
	if err != nil {
		a.showError(fmt.Sprintf("Could not check PIN status: %s", err))
		return
	}
	var status struct {
		IsSet bool `json:"is_set"`
	}
	if err := json.Unmarshal(resp.Result, &status); err != nil {
		a.showError(err.Error())
		return
	}

	if status.IsSet {
		a.runChangePINDialog()
	} else {
		a.runSetPINDialog()
	}
}

func (a *app) runSetPINDialog() {
	dlg := gtk.MessageDialogNew(a.win, gtk.DIALOG_MODAL, gtk.MESSAGE_OTHER, gtk.BUTTONS_OK_CANCEL, "Set a new PIN")
	box, _ := dlg.GetContentArea()

	entry, _ := gtk.EntryNew()
	entry.SetVisibility(false)
	entry.SetPlaceholderText("New PIN (4-63 characters)")
	box.PackStart(entry, false, false, 4)

	confirmEntry, _ := gtk.EntryNew()
	confirmEntry.SetVisibility(false)
	confirmEntry.SetPlaceholderText("Confirm new PIN")
	box.PackStart(confirmEntry, false, false, 4)

	dlg.ShowAll()
	resp := dlg.Run()
	pin, _ := entry.GetText()
	confirm, _ := confirmEntry.GetText()
	dlg.Destroy()

	if resp != gtk.RESPONSE_OK || pin == "" {
		return
	}
	if pin != confirm {
		a.showError("New PINs do not match.")
		return
	}
	if len([]rune(pin)) < 4 || len(pin) > 63 {
		a.showError("PIN must be between 4 characters and 63 bytes.")
		return
	}

	if _, err := call(methodSetPIN, map[string]string{"new_pin": pin}); err != nil {
		a.showError(fmt.Sprintf("Set PIN failed: %s", err))
		return
	}
	a.refreshStatusOnly()
}

func (a *app) runChangePINDialog() {
	dlg := gtk.MessageDialogNew(a.win, gtk.DIALOG_MODAL, gtk.MESSAGE_OTHER, gtk.BUTTONS_OK_CANCEL, "Change PIN")
	box, _ := dlg.GetContentArea()

	oldEntry, _ := gtk.EntryNew()
	oldEntry.SetVisibility(false)
	oldEntry.SetPlaceholderText("Current PIN")
	box.PackStart(oldEntry, false, false, 4)

	newEntry, _ := gtk.EntryNew()
	newEntry.SetVisibility(false)
	newEntry.SetPlaceholderText("New PIN (4-63 characters)")
	box.PackStart(newEntry, false, false, 4)

	confirmEntry, _ := gtk.EntryNew()
	confirmEntry.SetVisibility(false)
	confirmEntry.SetPlaceholderText("Confirm new PIN")
	box.PackStart(confirmEntry, false, false, 4)

	dlg.ShowAll()
	resp := dlg.Run()
	oldPin, _ := oldEntry.GetText()
	newPin, _ := newEntry.GetText()
	confirmPin, _ := confirmEntry.GetText()
	dlg.Destroy()

	if resp != gtk.RESPONSE_OK || oldPin == "" || newPin == "" {
		return
	}
	if newPin != confirmPin {
		a.showError("New PINs do not match.")
		return
	}
	if len([]rune(newPin)) < 4 || len(newPin) > 63 {
		a.showError("PIN must be between 4 characters and 63 bytes.")
		return
	}

	if _, err := call(methodChangePIN, map[string]string{"old_pin": oldPin, "new_pin": newPin}); err != nil {
		a.showError(fmt.Sprintf("Change PIN failed: %s", err))
		return
	}
	a.refreshStatusOnly()
}

func (a *app) showError(msg string) {
	dlg := gtk.MessageDialogNew(a.win, gtk.DIALOG_MODAL, gtk.MESSAGE_ERROR, gtk.BUTTONS_OK, "%s", msg)
	dlg.Run()
	dlg.Destroy()
}

func clearListBox(lb *gtk.ListBox) {
	children := lb.GetChildren()
	children.Foreach(func(item interface{}) {
		if w, ok := item.(interface{ Destroy() }); ok {
			w.Destroy()
		}
	})
}

const (
	methodListRPs         = "ListRPs"
	methodListCreds       = "ListCreds"
	methodDeleteCred      = "DeleteCred"
	methodPINStatus       = "PINStatus"
	methodSetPIN          = "SetPIN"
	methodChangePIN       = "ChangePIN"
	methodResetPINRetries = "ResetPINRetries"
	methodStatus          = "Status"
	methodFactoryReset    = "FactoryReset"
)
