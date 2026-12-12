package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func writeTempService(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "org.example.Daemon.service")
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write temp service: %v", err)
	}
	return path
}

func TestParseServiceFileUpstream(t *testing.T) {
	path := writeTempService(t, `[D-BUS Service]
Name=org.example.Daemon
Exec=/usr/bin/example-daemon --replace --flag
`)

	svc, err := parseServiceFile(path)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if svc.name != "org.example.Daemon" {
		t.Errorf("name = %q", svc.name)
	}
	if svc.execPath != "/usr/bin/example-daemon" {
		t.Errorf("execPath = %q", svc.execPath)
	}
	if svc.bin != "example-daemon" {
		t.Errorf("bin = %q", svc.bin)
	}
}

func TestParseServiceFileShim(t *testing.T) {
	path := writeTempService(t, `[D-BUS Service]
Name=org.example.Daemon
Exec=/usr/libexec/dinit/dbus-activate org.example.Daemon.user -- /usr/bin/example-daemon --flag
`)

	svc, err := parseServiceFile(path)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if got := shimUnit(svc.exec); got != "org.example.Daemon.user" {
		t.Errorf("shimUnit = %q", got)
	}
	if got := binFromExec(svc.exec); got != "dbus-activate" {
		// bin from a shim Exec is the shim itself — irrelevant for resolution
		// because the override-aware unit check uses shimUnit instead.
		t.Errorf("binFromExec = %q", got)
	}
}

func TestParseServiceFileMissingName(t *testing.T) {
	path := writeTempService(t, `[D-BUS Service]
Exec=/usr/bin/example-daemon
`)
	if _, err := parseServiceFile(path); err == nil {
		t.Fatal("expected error for missing Name=")
	}
}

func TestExecPathFromExecQuotes(t *testing.T) {
	if got := execPathFromExec(`"/usr/bin/plain" --arg`); got != "/usr/bin/plain" {
		t.Errorf("quoted path = %q", got)
	}
	if got := execPathFromExec("/usr/bin/plain --x"); got != "/usr/bin/plain" {
		t.Errorf("plain path = %q", got)
	}
	if got := execPathFromExec(""); got != "" {
		t.Errorf("empty = %q", got)
	}
}

func TestIsPlaceholderExec(t *testing.T) {
	cases := map[string]bool{
		"/bin/false":        true,
		"/bin/true":         true,
		":":                 true,
		"":                  true,
		"/usr/bin/daemon":   false,
		"/usr/bin/false -x": true, // basename = false → placeholder
	}
	for exec, want := range cases {
		if got := isPlaceholderExec(exec); got != want {
			t.Errorf("isPlaceholderExec(%q) = %v, want %v", exec, got, want)
		}
	}
}

func TestStripPkgVersion(t *testing.T) {
	cases := map[string]string{
		"gnome-keyring-42.0-r0":   "gnome-keyring",
		"wpa_supplicant-2.11-r1":  "wpa_supplicant",
		"oo7-server-0.6.0-r4":     "oo7-server",
		"kactivitymanagerd-6.2.0": "kactivitymanagerd",
		"a-b-c-1.2.3_pre-r0":      "a-b-c",
		"plainpkg":                "plainpkg",
	}
	for in, want := range cases {
		if got := stripPkgVersion(in); got != want {
			t.Errorf("stripPkgVersion(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestUnitPathsForSession(t *testing.T) {
	target := dbusService{scope: scopeSession, name: "org.example.Daemon", bin: "example-daemon"}
	got := unitPathsFor(&target, "org.example.Alias.user")
	want := []string{
		"/etc/dinit.d/user/org.example.Daemon.user",
		"/etc/dinit.d/user/example-daemon.user",
		"/etc/dinit.d/user/org.example.Alias.user",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("unitPathsFor = %v, want %v", got, want)
	}
}

func TestUnitPathsForSystem(t *testing.T) {
	target := dbusService{scope: scopeSystem, name: "org.example.Daemon", bin: "example-daemon"}
	got := unitPathsFor(&target, "elogind")
	want := []string{
		"/lib/dinit.d/org.example.Daemon",
		"/usr/lib/dinit.d/org.example.Daemon",
		"/etc/dinit.d/org.example.Daemon",
		"/lib/dinit.d/example-daemon",
		"/usr/lib/dinit.d/example-daemon",
		"/etc/dinit.d/example-daemon",
		"/lib/dinit.d/elogind",
		"/usr/lib/dinit.d/elogind",
		"/etc/dinit.d/elogind",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("unitPathsFor = %v, want %v", got, want)
	}
}

func TestCandidateNames(t *testing.T) {
	session := dbusService{scope: scopeSession, name: "org.example.Daemon", execPath: "/usr/bin/example-daemon"}
	if got := candidateNames(&session); !reflect.DeepEqual(got, []string{"example-daemon-user-dinit", "org.example.Daemon-user-dinit"}) {
		// packageOwner shells out to apk — absent on the dev host it returns
		// "", so only the bus-name candidate is expected there.
		if len(got) != 1 || got[0] != "org.example.Daemon-user-dinit" {
			t.Errorf("candidateNames(session) = %v", got)
		}
	}
	system := dbusService{scope: scopeSystem, name: "org.freedesktop.UPower"}
	got := candidateNames(&system)
	if len(got) == 0 || got[len(got)-1] != "org.freedesktop.UPower-dinit" {
		t.Errorf("candidateNames(system) last = %v", got)
	}
}

func TestUpstreamExecFromOverride(t *testing.T) {
	dir := t.TempDir()
	shim := `[D-BUS Service]
Name=org.freedesktop.secrets
Exec=/usr/libexec/dinit/dbus-activate org.freedesktop.secrets.user -- /usr/bin/oo7-daemon --replace
`
	if err := os.WriteFile(filepath.Join(dir, "org.freedesktop.secrets.service"), []byte(shim), 0o644); err != nil {
		t.Fatalf("write: %v", err)
	}
	if got := upstreamExecFromOverride(dir, "org.freedesktop.secrets"); got != "/usr/bin/oo7-daemon --replace" {
		t.Errorf("upstreamExecFromOverride = %q", got)
	}
	if got := upstreamExecFromOverride(dir, "org.example.Missing"); got != "" {
		t.Errorf("missing override = %q", got)
	}
	noSep := `[D-BUS Service]
Name=org.example.Plain
Exec=/usr/bin/plain-daemon
`
	if err := os.WriteFile(filepath.Join(dir, "org.example.Plain.service"), []byte(noSep), 0o644); err != nil {
		t.Fatalf("write: %v", err)
	}
	if got := upstreamExecFromOverride(dir, "org.example.Plain"); got != "" {
		t.Errorf("non-shim override = %q", got)
	}
}

func TestScopeSuffix(t *testing.T) {
	if scopeSession.suffix() != "-user-dinit" {
		t.Errorf("session suffix = %q", scopeSession.suffix())
	}
	if scopeSystem.suffix() != "-dinit" {
		t.Errorf("system suffix = %q", scopeSystem.suffix())
	}
	session := dbusService{scope: scopeSession}
	if unitSuffix(&session) != ".user" {
		t.Error("session unit suffix should be .user")
	}
	system := dbusService{scope: scopeSystem}
	if unitSuffix(&system) != "" {
		t.Error("system unit suffix should be empty")
	}
}

func TestFlatpakAppID(t *testing.T) {
	cases := map[string]string{
		// the real exported Exec shapes (flathub, 2026-12)
		"/usr/bin/flatpak run --branch=stable --arch=x86_64 --command=/app/bin/snapshot org.gnome.Snapshot --gapplication-service": "org.gnome.Snapshot",
		"/usr/bin/flatpak run --branch=stable --arch=x86_64 --command=/app/bin/key-rack app.drey.KeyRack --gapplication-service":   "app.drey.KeyRack",
		"/usr/bin/flatpak run --branch=stable --arch=x86_64 --command=/app/libexec/epiphany-search-provider org.gnome.Epiphany":    "org.gnome.Epiphany",
		// the exports bin launcher shape
		"/var/lib/flatpak/exports/bin/org.example.App --foo": "org.example.App",
		// non-flatpak shapes: no derivation
		"/usr/libexec/dconf-service":              "",
		"/usr/libexec/dinit/dbus-activate x -- y": "",
		// flatpak run without a dotted first argument: no derivation
		"/usr/bin/flatpak run --command=/app/bin/tool": "",
	}
	for exec, want := range cases {
		if got := flatpakAppID(exec); got != want {
			t.Errorf("flatpakAppID(%q) = %q, want %q", exec, got, want)
		}
	}
}

func TestFlatpakCompanionBase(t *testing.T) {
	cases := map[string]string{
		"org.gnome.Snapshot":         "org-gnome-snapshot",
		"com.github.tchx84.Flatseal": "com-github-tchx84-flatseal",
		"app.drey.KeyRack":           "app-drey-keyrack",
		"org.gnome.Epiphany":         "org-gnome-epiphany",
		"Org.Example.App":            "org-example-app", // CamelCase app portion normalizes
		"org.example_site.Foo":       "org-example-site-foo",
		"org._7_zip.Archiver":        "org-7-zip-archiver", // digit-start workaround → apk-legal leading digit
	}
	for in, want := range cases {
		if got := flatpakCompanionBase(in); got != want {
			t.Errorf("flatpakCompanionBase(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestCandidateNamesFlatpakFirst(t *testing.T) {
	// The flatpak-sourced target derives the companion from the app ID and
	// must NOT carry the who-owns candidate (owner of /usr/bin/flatpak) —
	// on a dev host without apk, packageOwner returns "" either way, so the
	// assertion is about the FIRST candidate being the derived companion.
	tgt := dbusService{
		scope:    scopeSession,
		name:     "org.gnome.Snapshot",
		exec:     "/usr/bin/flatpak run --branch=stable --arch=x86_64 --command=/app/bin/snapshot org.gnome.Snapshot --gapplication-service",
		execPath: "/usr/bin/flatpak",
	}
	got := candidateNames(&tgt)
	if len(got) == 0 || got[0] != "org-gnome-snapshot-flatpak-user-dinit" {
		t.Errorf("candidateNames(flatpak) = %v, first must be the derived companion", got)
	}
	for _, c := range got {
		if c == "flatpak-user-dinit" {
			t.Errorf("candidateNames(flatpak) = %v: the launcher owner must not be a candidate", got)
		}
	}
	// apk-sourced targets keep the R1b order untouched (no flatpak derivation).
	plain := dbusService{scope: scopeSession, name: "org.example.Daemon", exec: "/usr/bin/example-daemon"}
	if got := candidateNames(&plain); len(got) == 0 || got[len(got)-1] != "org.example.Daemon-user-dinit" {
		t.Errorf("candidateNames(apk) = %v", got)
	}
}

func TestCandidateNamesNix(t *testing.T) {
	// A nix target: the store Exec carries no app identity — the candidate =
	// the bus name with the -nix- infix (the per-app companion declares the
	// VERSIONED provides= of its bus names in that form); who-owns returns ""
	// for store paths naturally.
	tgt := dbusService{
		scope:    scopeSession,
		name:     "org.gnome.Epiphany.SearchProvider",
		exec:     "/nix/store/abc0123-def456/libexec/epiphany-search-provider",
		execPath: "/nix/store/abc0123-def456/libexec/epiphany-search-provider",
	}
	got := candidateNames(&tgt)
	if len(got) == 0 || got[0] != "org.gnome.Epiphany.SearchProvider-nix-user-dinit" {
		t.Errorf("candidateNames(nix) = %v, first must be the -nix- bus-name candidate", got)
	}
	if got[len(got)-1] != "org.gnome.Epiphany.SearchProvider-user-dinit" {
		t.Errorf("candidateNames(nix) = %v: the plain bus-name candidate must stay last", got)
	}
}

func TestIsNixExec(t *testing.T) {
	if !isNixExec("/nix/store/abc0123/bin/app --gapplication-service") {
		t.Error("a store Exec must be nix-sourced")
	}
	for _, exec := range []string{
		"/usr/bin/flatpak run --command=/app/bin/snapshot org.gnome.Snapshot",
		"/usr/libexec/dconf-service",
		"",
	} {
		if isNixExec(exec) {
			t.Errorf("isNixExec(%q) = true, want false", exec)
		}
	}
}

func TestCompanionCollisionLines(t *testing.T) {
	a := dbusService{scope: scopeSession, name: "org.example_site.Foo", exec: "/usr/bin/flatpak run --command=/app/bin/a org.example_site.Foo"}
	b := dbusService{scope: scopeSession, name: "org.example-site.Foo", exec: "/usr/bin/flatpak run --command=/app/bin/b org.example-site.Foo"}
	got := companionCollisionLines([]dbusService{a, b})
	if len(got) != 1 || !strings.Contains(got[0], "companion name collision") {
		t.Fatalf("expected a collision line for '_'/'-' equivalence, got %v", got)
	}
	// distinct IDs never collide
	c := dbusService{scope: scopeSession, name: "org.example.Bar", exec: "/usr/bin/flatpak run --command=/app/bin/c org.example.Bar"}
	if got := companionCollisionLines([]dbusService{a, c}); len(got) != 0 {
		t.Errorf("distinct IDs must not collide, got %v", got)
	}
	// the same target scanned twice (dedup upstream) is not a collision
	if got := companionCollisionLines([]dbusService{a, a}); len(got) != 0 {
		t.Errorf("duplicate scan must not collide, got %v", got)
	}
}

func TestUnitLogfile(t *testing.T) {
	dir := t.TempDir()
	withLog := filepath.Join(dir, "with.user")
	if err := os.WriteFile(withLog, []byte("type = process\ncommand = /usr/bin/x\nlogfile = /var/log/dinit/$USER/org.example.App.log\ndepends-on = dbus.user\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := unitLogfile(withLog); got != "/var/log/dinit/$USER/org.example.App.log" {
		t.Errorf("unitLogfile = %q", got)
	}
	withoutLog := filepath.Join(dir, "without")
	if err := os.WriteFile(withoutLog, []byte("type = process\ncommand = /usr/bin/y\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := unitLogfile(withoutLog); got != "" {
		t.Errorf("unitLogfile(no logfile) = %q, want empty", got)
	}
	if got := unitLogfile(filepath.Join(dir, "missing")); got != "" {
		t.Errorf("unitLogfile(missing) = %q, want empty", got)
	}
}

func TestProbeTargetJSON(t *testing.T) {
	targets := []probeTarget{{Name: "org.example.App", Scope: "session", Unit: "/etc/dinit.d/user/org.example.App.user", Logfile: "/var/log/dinit/$USER/org.example.App.log"}}
	b, err := json.Marshal(targets)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if !strings.Contains(string(b), `"scope":"session"`) || !strings.Contains(string(b), `"name":"org.example.App"`) {
		t.Errorf("json = %s", b)
	}
}
