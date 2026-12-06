package flags

import "testing"

func TestStoredDashboardIsolation(t *testing.T) {
	oldListen, oldPanel, oldPanelOrigin, oldPublicOrigin, oldStored := Listen, PanelListen, PanelOrigin, PublicOrigin, StoredDashboardIsolation
	t.Cleanup(func() {
		Listen, PanelListen, PanelOrigin, PublicOrigin, StoredDashboardIsolation = oldListen, oldPanel, oldPanelOrigin, oldPublicOrigin, oldStored
	})
	for _, key := range []string{"KOMARI_PANEL_LISTEN", "KOMARI_PANEL_ORIGIN", "KOMARI_PUBLIC_ORIGIN"} {
		t.Setenv(key, "")
	}
	Listen, PanelListen, PanelOrigin, PublicOrigin = "0.0.0.0:25774", "", "", ""
	StoredDashboardIsolation = DashboardIsolation{}
	input := DashboardIsolation{
		PanelListen: "127.0.0.1:25775", PanelOrigin: "https://Panel.Example.com:443/", PublicOrigin: "https://status.example.com",
	}
	saved, err := NormalizeStoredDashboardIsolation(input)
	if err != nil {
		t.Fatal(err)
	}
	if SplitPanelEnabled() || EffectivePanelOrigin() != "" {
		t.Fatal("validating a pending configuration changed the running settings")
	}
	StoredDashboardIsolation = saved
	if err := ValidateListenerConfig(); err != nil {
		t.Fatal(err)
	}
	if !SplitPanelEnabled() || EffectivePanelOrigin() != "https://panel.example.com" || EffectivePublicOrigin() != input.PublicOrigin {
		t.Fatalf("unexpected active settings: %+v", effectiveDashboardIsolation())
	}

	for _, invalid := range []DashboardIsolation{
		{PanelListen: "127.0.0.1:25774", PanelOrigin: input.PanelOrigin, PublicOrigin: input.PublicOrigin},
		{PanelListen: "127.0.0.1:0", PanelOrigin: input.PanelOrigin, PublicOrigin: input.PublicOrigin},
		{PanelListen: input.PanelListen, PanelOrigin: "https://status.example.com.:443", PublicOrigin: input.PublicOrigin},
		{PanelListen: input.PanelListen, PanelOrigin: "https://panel.example.com/path", PublicOrigin: input.PublicOrigin},
	} {
		if _, err := NormalizeStoredDashboardIsolation(invalid); err == nil {
			t.Errorf("accepted invalid configuration %+v", invalid)
		}
	}

	t.Setenv("KOMARI_PANEL_ORIGIN", "https://fixed.example.com")
	if got := EffectivePanelOrigin(); got != "https://fixed.example.com" {
		t.Fatalf("startup origin lost precedence: %q", got)
	}
	t.Setenv("KOMARI_PANEL_LISTEN", "127.0.0.1:25776")
	t.Setenv("KOMARI_PUBLIC_ORIGIN", "https://fixed-status.example.com")
	if _, err := NormalizeStoredDashboardIsolation(DashboardIsolation{}); err == nil {
		t.Fatal("accepted changes to a startup-managed listener")
	}
	if got := EffectivePanelListen(); got != "127.0.0.1:25776" || EffectivePublicOrigin() != "https://fixed-status.example.com" {
		t.Fatalf("startup listeners lost precedence: %+v", effectiveDashboardIsolation())
	}
}
