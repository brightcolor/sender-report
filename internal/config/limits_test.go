package config

import (
	"strings"
	"testing"
)

func TestReceptionAndContentLimits(t *testing.T) {
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.SMTPMaxCommandLength != 4096 || cfg.SMTPMaxRecipients != 100 || cfg.HiddenHTMLMax != 3 {
		t.Errorf("defaults: %d %d %d", cfg.SMTPMaxCommandLength, cfg.SMTPMaxRecipients, cfg.HiddenHTMLMax)
	}
	t.Setenv("SMTP_MAX_COMMAND_LENGTH", "1000")
	t.Setenv("SMTP_MAX_RECIPIENTS", "7")
	t.Setenv("HIDDEN_HTML_MAX", "8")
	if cfg, err = Load(); err != nil || cfg.SMTPMaxCommandLength != 1000 || cfg.SMTPMaxRecipients != 7 || cfg.HiddenHTMLMax != 8 {
		t.Errorf("set values: %v %d %d %d", err, cfg.SMTPMaxCommandLength, cfg.SMTPMaxRecipients, cfg.HiddenHTMLMax)
	}
	for name, value := range map[string]string{"SMTP_MAX_COMMAND_LENGTH": "10", "SMTP_MAX_RECIPIENTS": "0", "HIDDEN_HTML_MAX": "viele"} {
		t.Run(name, func(t *testing.T) {
			t.Setenv(name, value)
			if _, err := Load(); err == nil || !strings.Contains(err.Error(), name) {
				t.Errorf("%s=%s: %v, want an error naming the setting", name, value, err)
			}
		})
	}
}
