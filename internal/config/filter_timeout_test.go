package config

import (
	"strings"
	"testing"
	"time"
)

func TestSpamFilterTimeouts(t *testing.T) {
	t.Run("Vorgaben", func(t *testing.T) {
		t.Setenv("SPAMASSASSIN_TIMEOUT", "")
		t.Setenv("RSPAMD_TIMEOUT", "")
		cfg, err := Load()
		if err != nil {
			t.Fatal(err)
		}
		if cfg.SpamAssassinTimeout != 5*time.Second || cfg.RspamdTimeout != 6*time.Second {
			t.Errorf("Vorgaben = %s und %s, erwartet 5s und 6s", cfg.SpamAssassinTimeout, cfg.RspamdTimeout)
		}
	})
	t.Run("eigene Werte", func(t *testing.T) {
		t.Setenv("SPAMASSASSIN_TIMEOUT", "20s")
		t.Setenv("RSPAMD_TIMEOUT", "1500ms")
		cfg, err := Load()
		if err != nil {
			t.Fatal(err)
		}
		if cfg.SpamAssassinTimeout != 20*time.Second || cfg.RspamdTimeout != 1500*time.Millisecond {
			t.Errorf("Werte = %s und %s", cfg.SpamAssassinTimeout, cfg.RspamdTimeout)
		}
	})
	for _, key := range []string{"SPAMASSASSIN_TIMEOUT", "RSPAMD_TIMEOUT"} {
		for value, want := range map[string]string{"bald": "not a duration", "500ms": "outside", "40s": "outside"} {
			t.Run(key+"="+value, func(t *testing.T) {
				t.Setenv(key, value)
				if _, err := Load(); err == nil || !strings.Contains(err.Error(), key) || !strings.Contains(err.Error(), want) {
					t.Errorf("Fehler = %v, erwartet %s mit %q", err, key, want)
				}
			})
		}
	}
}
