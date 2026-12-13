package cli

import "testing"

func TestPseudoVersionReportsItsSource(t *testing.T) {
	for _, tc := range []struct{ version, rev, date string }{
		{"v0.0.0-20260111030405-123456789abc", "123456789abc", "2026-01-11T03:04:05Z"},
		{"v1.2.4-0.20260111030405-123456789abc", "123456789abc", "2026-01-11T03:04:05Z"},
		{"v0.2.0", "unknown", "unknown"},
	} {
		info := map[string]string{"version": tc.version, "commit": "unknown", "date": "unknown"}
		stamp(info)
		if info["commit"] != tc.rev || info["date"] != tc.date {
			t.Fatal(info)
		}
		info["commit"] = "full-revision"
		stamp(info)
		if info["commit"] != "full-revision" {
			t.Fatal(info)
		}
	}
}
